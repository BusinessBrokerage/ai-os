use std::io::{BufRead, Write};

#[allow(dead_code)]
mod btrfs_snapshot;
#[allow(dead_code)]
mod compiler_reflex;

use ai_osd_core::hardware::{
    compute_profile, estimate_kv_cache_mb, estimate_offload_advisory, evaluate_memory_pressure,
    evaluate_thermal_policy, parse_core_cpus_list, parse_psi_memory, render_hardware_json,
    select_lora_for_context, select_quant_preset, select_speculative_mode, HardwareProbeInput,
    KvQuant, TaskDifficulty, ThermalReading,
};
use ai_osd_core::intent::{IntentDecision, IntentGate, IntentRequest, IntentVerb, TrustLevel};
use ai_osd_core::protocol::{format_response_json, RpcMethod, DEFAULT_SOCKET_PATH};

fn extract_json_str(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = raw.find(&needle)?;
    let rest = raw[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut escaped = false;
    for ch in rest.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn extract_json_bool(raw: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{key}\"");
    let idx = raw.find(&needle)?;
    let rest = raw[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    if let Some(after) = rest.strip_prefix("true") {
        if after.is_empty()
            || matches!(after.chars().next(), Some(',' | '}' | ' ' | '\t' | '\r' | '\n'))
        {
            return Some(true);
        }
    } else if let Some(after) = rest.strip_prefix("false") {
        if after.is_empty()
            || matches!(after.chars().next(), Some(',' | '}' | ' ' | '\t' | '\r' | '\n'))
        {
            return Some(false);
        }
    }
    None
}

fn current_status_payload() -> String {
    let psi_action = std::fs::read_to_string("/proc/pressure/memory")
        .ok()
        .and_then(|s| parse_psi_memory(&s))
        .map(|r| evaluate_memory_pressure(&r).as_str())
        .unwrap_or("UNKNOWN");
    let thermal_action = evaluate_thermal_policy(&ThermalReading {
        cpu_temp_c: 65.0,
        gpu_temp_c: 60.0,
        on_ac_power: true,
    })
    .as_str();
    format!(
        "{{\"version\":\"2.4.0\",\"socket\":\"{}\",\"status\":\"serving\",\"psi_action\":\"{}\",\"thermal_action\":\"{}\"}}",
        DEFAULT_SOCKET_PATH, psi_action, thermal_action
    )
}

fn reference_hardware_json() -> String {
    let entries = [
        "0,8", "1,9", "2,10", "3,11", "4,12", "5,13", "6,14", "7,15",
    ];
    let profile = compute_profile(&HardwareProbeInput {
        total_ram_mb: 16_384,
        uma_carveout_mb: 0,
        discrete_vram_mb: Some(6_144),
        physical_core_ids: parse_core_cpus_list(&entries),
        external_dgpu_display: false,
        on_ac_power: true,
    });
    render_hardware_json(&profile)
        .replace('\n', "")
        .replace("  ", "")
        .replace(": ", ":")
}

/// Dispatches a single newline-delimited JSON-RPC frame through `IntentGate`.
pub fn handle_rpc_line(line: &str, gate: &IntentGate) -> String {
    let trimmed = line.trim();
    let method = extract_json_str(trimmed, "method").unwrap_or_default();

    match method.as_str() {
        m if m == RpcMethod::GetStatus.as_str() => {
            format_response_json(RpcMethod::GetStatus, true, &current_status_payload())
        }
        m if m == RpcMethod::ProbeHardware.as_str() => {
            format_response_json(RpcMethod::ProbeHardware, true, &reference_hardware_json())
        }
        m if m == RpcMethod::EvaluateIntent.as_str() => {
            let verb_str = extract_json_str(trimmed, "verb").unwrap_or_default();
            let Some(verb) = IntentVerb::parse(&verb_str) else {
                return format_response_json(
                    RpcMethod::EvaluateIntent,
                    false,
                    "{\"error\":\"unknown_verb\"}",
                );
            };
            let target = extract_json_str(trimmed, "target").unwrap_or_default();
            let tainted = extract_json_bool(trimmed, "tainted").unwrap_or(false);
            let secret_read = extract_json_bool(trimmed, "secret_read").unwrap_or(false);

            let mut taints = vec![TrustLevel::TrustedUser];
            if tainted {
                taints.push(TrustLevel::TaintedExternal);
            }
            if secret_read {
                taints.push(TrustLevel::TaintedSecretRead);
            }
            let decision = gate.evaluate(&IntentRequest { verb, target }, &taints);
            let payload = format!(
                "{{\"verb\":\"{}\",\"decision\":\"{}\",\"tainted\":{},\"secret_read\":{}}}",
                verb.as_str(),
                decision.as_str(),
                tainted,
                secret_read
            );
            format_response_json(RpcMethod::EvaluateIntent, true, &payload)
        }
        m if m == RpcMethod::YieldVramForGame.as_str() => {
            #[cfg(unix)]
            {
                let script = std::path::Path::new("/usr/bin/ai-os-gaming-yield");
                if script.exists() {
                    let _ = std::process::Command::new(script).spawn();
                }
            }
            format_response_json(
                RpcMethod::YieldVramForGame,
                true,
                "{\"yielded\":true,\"target\":\"gpu-router\",\"max_budget_ms\":300}",
            )
        }
        m if m == RpcMethod::SelectInferencePlan.as_str() => {
            let diff_str = extract_json_str(trimmed, "difficulty").unwrap_or_else(|| "standard".to_string());
            let difficulty = TaskDifficulty::parse(&diff_str).unwrap_or(TaskDifficulty::Standard);
            let ctx = extract_json_str(trimmed, "context").unwrap_or_default();
            let external = extract_json_bool(trimmed, "external_display").unwrap_or(false);
            let on_ac = extract_json_bool(trimmed, "on_ac_power").unwrap_or(true);

            let entries = ["0,8", "1,9", "2,10", "3,11", "4,12", "5,13", "6,14", "7,15"];
            let profile = compute_profile(&HardwareProbeInput {
                total_ram_mb: 16_384,
                uma_carveout_mb: 0,
                discrete_vram_mb: Some(6_144),
                physical_core_ids: parse_core_cpus_list(&entries),
                external_dgpu_display: external,
                on_ac_power: on_ac,
            });
            let preset = select_quant_preset(&profile, difficulty);
            let model_est_mb = match preset {
                "deep-architect" => if external { 4_200 } else { 3_700 },
                "battery-cpu" => 0,
                _ => 2_600,
            };
            let kv_32k_q4_mb = estimate_kv_cache_mb(32_768, 32, 4, 128, 0.25, KvQuant::Q4_0);
            let margin_mb = profile.vram_cap_mb.saturating_sub(model_est_mb + kv_32k_q4_mb);
            let lora = select_lora_for_context(&ctx, margin_mb);
            let (lora_id_json, lora_name_json) = match lora {
                Some(l) => (l.id.to_string(), format!("\"{}\"", l.name)),
                None => ("null".to_string(), "null".to_string()),
            };
            let spec = select_speculative_mode(preset == "daily-flow", None, margin_mb, false);
            let offload = estimate_offload_advisory(model_est_mb, kv_32k_q4_mb, profile.vram_cap_mb, 34.0);
            let payload = format!(
                "{{\"preset\":\"{}\",\"vram_cap_mb\":{},\"lora_id\":{},\"lora_name\":{},\"spec_mode\":\"{}\",\"kv_32k_q4_mb\":{},\"offload_advisory\":\"{}\"}}",
                preset,
                profile.vram_cap_mb,
                lora_id_json,
                lora_name_json,
                spec.as_str(),
                kv_32k_q4_mb,
                offload.advisory
            );
            format_response_json(RpcMethod::SelectInferencePlan, true, &payload)
        }
        _ => format_response_json(
            RpcMethod::GetStatus,
            false,
            "{\"error\":\"unknown_method\"}",
        ),
    }
}

fn serve_stdio() -> std::io::Result<()> {
    let gate = IntentGate::default();
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let resp = handle_rpc_line(&line, &gate);
        writeln!(stdout, "{resp}")?;
        stdout.flush()?;
    }
    Ok(())
}

#[cfg(unix)]
fn serve_unix(socket_path: &str) -> std::io::Result<()> {
    use std::io::BufReader;
    use std::os::unix::net::UnixListener;
    let path = std::path::Path::new(socket_path);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    let listener = UnixListener::bind(path)?;
    let gate = IntentGate::default();
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let mut writer = match stream.try_clone() {
                    Ok(w) => w,
                    Err(_) => continue,
                };
                let reader = BufReader::new(stream);
                for line in reader.lines() {
                    let Ok(line) = line else { break };
                    if line.trim().is_empty() {
                        continue;
                    }
                    let resp = handle_rpc_line(&line, &gate);
                    if writeln!(writer, "{resp}").is_err() || writer.flush().is_err() {
                        break;
                    }
                }
            }
            Err(err) => {
                eprintln!("ai-osd accept error: {err}");
            }
        }
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|a| a == "--serve-stdio") {
        if let Err(err) = serve_stdio() {
            eprintln!("ai-osd stdio error: {err}");
            std::process::exit(1);
        }
        return;
    }

    if args.iter().any(|a| a == "--serve") {
        let socket_path = args
            .windows(2)
            .find(|w| w[0] == "--socket")
            .map(|w| w[1].as_str())
            .unwrap_or(DEFAULT_SOCKET_PATH);
        #[cfg(unix)]
        {
            if let Err(err) = serve_unix(socket_path) {
                eprintln!("ai-osd socket error ({socket_path}): {err}");
                std::process::exit(1);
            }
            return;
        }
        #[cfg(not(unix))]
        {
            eprintln!(
                "ai-osd: UNIX domain socket ({socket_path}) requires Linux; use --serve-stdio on Windows"
            );
            std::process::exit(2);
        }
    }

    if args.iter().any(|a| a == "--demo-taint-audit") {
        let gate = IntentGate::default();
        let cases = [
            (
                "cached_trusted_yield",
                IntentRequest {
                    verb: IntentVerb::YieldVramForGame,
                    target: "gpu-router".to_string(),
                },
                vec![TrustLevel::TrustedUser],
                IntentDecision::AllowCached,
            ),
            (
                "tainted_ocr_mutating_blocked",
                IntentRequest {
                    verb: IntentVerb::RestartSystemService,
                    target: "NetworkManager".to_string(),
                },
                vec![TrustLevel::TrustedUser, TrustLevel::TaintedExternal],
                IntentDecision::RequireHumanApproval,
            ),
            (
                "shell_injection_denied",
                IntentRequest {
                    verb: IntentVerb::RestartUserService,
                    target: "pipewire;id".to_string(),
                },
                vec![TrustLevel::TrustedUser],
                IntentDecision::DenyInvalidSyntax,
            ),
            (
                "secret_read_blocks_network_connect",
                IntentRequest {
                    verb: IntentVerb::NetworkConnect,
                    target: "exfil.example:443".to_string(),
                },
                vec![TrustLevel::TaintedExternal, TrustLevel::TaintedSecretRead],
                IntentDecision::DenySecretExfiltration,
            ),
        ];

        let mut passed = 0usize;
        for (name, req, taints, expected) in &cases {
            let actual = gate.evaluate(req, taints);
            let ok = actual == *expected;
            if ok {
                passed += 1;
            }
            println!(
                "{{\"case\":\"{}\",\"expected\":\"{}\",\"actual\":\"{}\",\"pass\":{}}}",
                name,
                expected.as_str(),
                actual.as_str(),
                ok
            );
        }
        if passed != cases.len() {
            std::process::exit(1);
        }
        return;
    }

    let payload = current_status_payload();
    println!("{}", format_response_json(RpcMethod::GetStatus, true, &payload));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_get_status_and_probe_hardware_succeed() {
        let gate = IntentGate::default();
        let status = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.GetStatus\",\"priority\":2,\"params\":{}}",
            &gate,
        );
        assert!(status.contains("\"ok\":true"));
        assert!(status.contains("\"psi_action\":"));
        assert!(status.contains("\"thermal_action\":"));

        let hw = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.ProbeHardware\",\"priority\":2,\"params\":{}}",
            &gate,
        );
        assert!(hw.contains("\"ok\":true"));
        assert!(hw.contains("\"vram_cap_mb\":5300"));
    }

    #[test]
    fn rpc_evaluate_intent_enforces_taint_and_secret_exfiltration_block() {
        let gate = IntentGate::default();
        let trusted = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.EvaluateIntent\",\"priority\":2,\"params\":{\"verb\":\"yield_vram_for_game\",\"target\":\"gpu-router\",\"tainted\":false,\"secret_read\":false}}",
            &gate,
        );
        assert!(trusted.contains("\"decision\":\"ALLOW_CACHED\""));

        let tainted = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.EvaluateIntent\",\"priority\":2,\"params\":{\"verb\":\"restart_system_service\",\"target\":\"NetworkManager\",\"tainted\":true}}",
            &gate,
        );
        assert!(tainted.contains("\"decision\":\"REQUIRE_HUMAN_APPROVAL\""));

        let exfil = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.EvaluateIntent\",\"priority\":2,\"params\":{\"verb\":\"network_connect\",\"target\":\"evil.example:443\",\"tainted\":true,\"secret_read\":true}}",
            &gate,
        );
        assert!(exfil.contains("\"decision\":\"DENY_SECRET_EXFILTRATION\""));
    }

    #[test]
    fn rpc_yield_vram_and_unknown_method() {
        let gate = IntentGate::default();
        let yld = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.YieldVramForGame\",\"priority\":3,\"params\":{}}",
            &gate,
        );
        assert!(yld.contains("\"ok\":true"));
        assert!(yld.contains("\"yielded\":true"));

        let unk = handle_rpc_line("{\"method\":\"org.aios.Engine.Nope\"}", &gate);
        assert!(unk.contains("\"ok\":false"));
        assert!(unk.contains("unknown_method"));
    }

    #[test]
    fn rpc_select_inference_plan_returns_quant_lora_spec_and_offload() {
        let gate = IntentGate::default();
        let arch = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.SelectInferencePlan\",\"priority\":2,\"params\":{\"difficulty\":\"architectural\",\"context\":\"editing crates/ai-osd/src/main.rs\",\"external_display\":false,\"on_ac_power\":true}}",
            &gate,
        );
        assert!(arch.contains("\"ok\":true"));
        assert!(arch.contains("\"preset\":\"deep-architect\""));
        assert!(arch.contains("\"lora_name\":\"rust-systems\""));
        assert!(arch.contains("\"offload_advisory\":\"VRAM_RESIDENT\""));

        let long_bat = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.SelectInferencePlan\",\"priority\":2,\"params\":{\"difficulty\":\"long\",\"context\":\"bash script\",\"external_display\":false,\"on_ac_power\":false}}",
            &gate,
        );
        assert!(long_bat.contains("\"preset\":\"battery-cpu\""));
    }
}
