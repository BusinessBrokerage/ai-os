use std::fs;
use std::io::{BufRead, Write};
use std::path::Path;

#[allow(dead_code)]
mod btrfs_snapshot;
#[allow(dead_code)]
mod compiler_reflex;

use ai_osd_core::hardware::{
    compute_profile, estimate_kv_cache_mb, estimate_offload_advisory, evaluate_memory_pressure,
    evaluate_thermal_policy, parse_core_cpus_list, parse_psi_memory, render_hardware_json,
    select_lora_for_context, select_quant_preset, select_speculative_mode, HardwareProfile,
    HardwareProbeInput, KvQuant, MemoryTopology, TaskDifficulty, ThermalReading,
};
use ai_osd_core::intent::{IntentDecision, IntentGate, IntentRequest, IntentVerb, TrustLevel};
use ai_osd_core::protocol::{format_response_json, RpcMethod, DEFAULT_SOCKET_PATH};

/// Default runtime directory where `ai-hw-probe` emits `hardware.json`.
const DEFAULT_RUNTIME_DIR: &str = "/run/ai-os";
/// Hardware profile file emitted by `ai-hw-probe`.
const HARDWARE_JSON: &str = "hardware.json";

/// Reads the hardware profile emitted by `ai-hw-probe` from `<runtime_dir>/hardware.json`.
/// Returns `None` when the file is absent (Windows dev, pre-probe, or test environments).
///
/// Parsed manually because `ai-osd-core` is intentionally serde-free.
fn read_hardware_profile(runtime_dir: &str) -> Option<HardwareProfile> {
    let path = Path::new(runtime_dir).join(HARDWARE_JSON);
    let text = fs::read_to_string(&path).ok()?;
    let topology = extract_json_str(&text, "topology")?;
    let total_ram_mb = extract_json_u64(&text, "total_ram_mb")?;
    let uma_carveout_mb = extract_json_u64(&text, "uma_carveout_mb")?;
    let total_vram_mb = extract_json_u64(&text, "total_vram_mb")?;
    let vram_cap_mb = extract_json_u64(&text, "vram_cap_mb")?;
    let ram_ceiling_mb = extract_json_u64(&text, "ram_ceiling_mb")?;
    let physical_cores = extract_json_u64(&text, "physical_cores")? as usize;
    let external_dgpu_display = extract_json_bool(&text, "external_dgpu_display")?;
    let on_ac_power = extract_json_bool(&text, "on_ac_power")?;
    let d3cold_eligible = extract_json_bool(&text, "d3cold_eligible")?;
    let allow_30b_moe = extract_json_bool(&text, "allow_30b_moe")?;
    let cpu_router_cores = extract_json_u32_array(&text, "cpu_router_cores").unwrap_or_default();
    let voice_cores = extract_json_u32_array(&text, "voice_cores").unwrap_or_default();

    let topology = match topology.as_str() {
        "DISCRETE_VRAM" => MemoryTopology::DiscreteVram,
        "UNIFIED_MEM" => MemoryTopology::UnifiedMem,
        "TIER_0_SAFE_FLOOR" => MemoryTopology::Tier0SafeFloor,
        _ => return None,
    };

    Some(HardwareProfile {
        topology,
        total_ram_mb,
        uma_carveout_mb,
        total_vram_mb,
        vram_cap_mb,
        ram_ceiling_mb,
        physical_cores,
        cpu_router_cores,
        voice_cores,
        external_dgpu_display,
        on_ac_power,
        d3cold_eligible,
        allow_30b_moe,
    })
}

/// Extracts a `u64` value for a JSON key from flat JSON text.
fn extract_json_u64(raw: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let idx = raw.find(&needle)?;
    let rest = raw[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let end = rest
        .chars()
        .position(|c| c == ',' || c == '}' || c.is_whitespace())
        .unwrap_or(rest.len());
    rest[..end].parse::<u64>().ok()
}

/// Extracts an array of `u32` values for a JSON key from flat JSON text.
fn extract_json_u32_array(raw: &str, key: &str) -> Option<Vec<u32>> {
    let needle = format!("\"{key}\"");
    let idx = raw.find(&needle)?;
    let rest = raw[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('[')?;
    let end = rest.find(']')?;
    let inner = &rest[..end];
    Some(
        inner
            .split(',')
            .filter_map(|s| s.trim().parse::<u32>().ok())
            .collect(),
    )
}

/// Reads CPU temperature (millidegrees) from the first available thermal zone.
fn read_cpu_temp_c() -> Option<f32> {
    for zone in 0..8u32 {
        let path = format!("/sys/class/thermal/thermal_zone{zone}/temp");
        if let Ok(text) = fs::read_to_string(&path) {
            if let Ok(millidegrees) = text.trim().parse::<f32>() {
                return Some(millidegrees / 1000.0);
            }
        }
    }
    None
}

/// Reads GPU temperature (millidegrees) from NVIDIA thermal zone, if present.
fn read_gpu_temp_c() -> Option<f32> {
    for zone in 0..8u32 {
        let path = format!("/sys/class/thermal/thermal_zone{zone}/type");
        if let Ok(text) = fs::read_to_string(&path) {
            if text.trim() == "nvidia" {
                let temp_path = format!("/sys/class/thermal/thermal_zone{zone}/temp");
                if let Ok(text) = fs::read_to_string(&temp_path) {
                    if let Ok(millidegrees) = text.trim().parse::<f32>() {
                        return Some(millidegrees / 1000.0);
                    }
                }
            }
        }
    }
    None
}

/// Reads AC online state from sysfs, mirroring `ai-hw-probe` path precedence.
fn read_ac_power() -> Option<bool> {
    for path in [
        "/sys/class/power_supply/AC/online",
        "/sys/class/power_supply/AC0/online",
        "/sys/class/power_supply/ACAD/online",
    ] {
        if let Ok(text) = fs::read_to_string(path) {
            return text.trim().parse::<u8>().ok().map(|v| v == 1);
        }
    }
    None
}

/// Verifies that AI VRAM has been fully yielded (0 MB held by GPU). Reads VRAM total/used
/// from `nvidia-smi` first, then falls back to AMD/sysfs DRM `mem_info_vram_used`.
fn verify_ai_vram_yielded() -> bool {
    // nvidia-smi used memory check.
    if let Ok(output) = std::process::Command::new("nvidia-smi")
        .args([
            "--query-gpu=memory.used",
            "--format=csv,noheader,nounits",
        ])
        .output()
    {
        if let Ok(text) = String::from_utf8(output.stdout) {
            if let Some(line) = text.lines().next() {
                if let Ok(used_mb) = line.trim().parse::<u64>() {
                    return used_mb == 0;
                }
            }
        }
    }
    // AMD/sysfs fallback: sum mem_info_vram_used across DRM cards.
    if let Ok(read_dir) = fs::read_dir("/sys/class/drm") {
        let mut total_used = 0u64;
        for entry in read_dir.flatten() {
            let used_file = entry.path().join("device/mem_info_vram_used");
            if let Ok(txt) = fs::read_to_string(&used_file) {
                if let Ok(bytes) = txt.trim().parse::<u64>() {
                    total_used = total_used.saturating_add(bytes / (1024 * 1024));
                }
            }
        }
        return total_used == 0;
    }
    false
}

/// Runs the gaming VRAM yield script and verifies 0 MB AI VRAM afterward.
fn run_vram_yield(script_path: &Path) -> (bool, u32) {
    let start = std::time::Instant::now();
    let exit_ok = std::process::Command::new(script_path)
        .arg("unload")
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let elapsed_ms = start.elapsed().as_millis() as u32;
    let zero_vram = if exit_ok { verify_ai_vram_yielded() } else { false };
    (exit_ok && zero_vram && elapsed_ms <= 300, elapsed_ms)
}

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

fn current_status_payload(runtime_dir: &str) -> String {
    let psi_action = std::fs::read_to_string("/proc/pressure/memory")
        .ok()
        .and_then(|s| parse_psi_memory(&s))
        .map(|r| evaluate_memory_pressure(&r).as_str())
        .unwrap_or("UNKNOWN");

    let cpu_temp = read_cpu_temp_c().unwrap_or(0.0);
    let gpu_temp = read_gpu_temp_c().unwrap_or(0.0);
    let on_ac_power = read_ac_power().unwrap_or(true);
    let thermal_action = evaluate_thermal_policy(&ThermalReading {
        cpu_temp_c: cpu_temp,
        gpu_temp_c: gpu_temp,
        on_ac_power,
    })
    .as_str();

    let simulated = read_hardware_profile(runtime_dir).is_none();
    format!(
        "{{\"version\":\"2.4.0\",\"socket\":\"{}\",\"status\":\"serving\",\"psi_action\":\"{}\",\"thermal_action\":\"{}\",\"cpu_temp_c\":{:.1},\"gpu_temp_c\":{:.1},\"on_ac_power\":{},\"hardware_simulated\":{}}}",
        DEFAULT_SOCKET_PATH,
        psi_action,
        thermal_action,
        cpu_temp,
        gpu_temp,
        on_ac_power,
        simulated
    )
}

/// Returns the hardware profile as compact JSON, either from the real `hardware.json` emitted
/// by `ai-hw-probe` or from a clearly-labeled simulation for Windows/dev/test environments.
fn hardware_json_payload(runtime_dir: &str) -> String {
    if let Some(profile) = read_hardware_profile(runtime_dir) {
        // Manually serialize HardwareProfile (ai-osd-core is intentionally serde-free).
        let cores = profile
            .cpu_router_cores
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let voice = profile
            .voice_cores
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(",");
        return format!(
            "{{\"topology\":\"{}\",\"total_ram_mb\":{},\"uma_carveout_mb\":{},\"total_vram_mb\":{},\"vram_cap_mb\":{},\"ram_ceiling_mb\":{},\"physical_cores\":{},\"cpu_router_cores\":[{}],\"voice_cores\":[{}],\"external_dgpu_display\":{},\"on_ac_power\":{},\"d3cold_eligible\":{},\"allow_30b_moe\":{},\"simulated\":false}}",
            profile.topology.as_str(),
            profile.total_ram_mb,
            profile.uma_carveout_mb,
            profile.total_vram_mb,
            profile.vram_cap_mb,
            profile.ram_ceiling_mb,
            profile.physical_cores,
            cores,
            voice,
            profile.external_dgpu_display,
            profile.on_ac_power,
            profile.d3cold_eligible,
            profile.allow_30b_moe
        );
    }

    // Simulation fallback — clearly labeled, used on Windows dev and before ai-hw-probe runs.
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
        .trim_end()
        .to_string()
        + ",\"simulated\":true}"
}

/// Dispatches a single newline-delimited JSON-RPC frame through `IntentGate`.
pub fn handle_rpc_line(line: &str, gate: &IntentGate, runtime_dir: &str) -> String {
    let trimmed = line.trim();
    let method = extract_json_str(trimmed, "method").unwrap_or_default();

    match method.as_str() {
        m if m == RpcMethod::GetStatus.as_str() => {
            format_response_json(RpcMethod::GetStatus, true, &current_status_payload(runtime_dir))
        }
        m if m == RpcMethod::ProbeHardware.as_str() => {
            format_response_json(
                RpcMethod::ProbeHardware,
                true,
                &hardware_json_payload(runtime_dir),
            )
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
            let script = Path::new("/usr/bin/ai-os-gaming-yield");
            let (ok, elapsed_ms) = run_vram_yield(script);
            let payload = format!(
                "{{\"yielded\":{},\"target\":\"gpu-router\",\"max_budget_ms\":300,\"elapsed_ms\":{},\"ai_vram_mb\":{}}}",
                if ok { "true" } else { "false" },
                elapsed_ms,
                if ok { 0 } else { 1 }
            );
            format_response_json(RpcMethod::YieldVramForGame, ok, &payload)
        }
        m if m == RpcMethod::SelectInferencePlan.as_str() => {
            let diff_str = extract_json_str(trimmed, "difficulty").unwrap_or_else(|| "standard".to_string());
            let difficulty = TaskDifficulty::parse(&diff_str).unwrap_or(TaskDifficulty::Standard);
            let ctx = extract_json_str(trimmed, "context").unwrap_or_default();
            let external = extract_json_bool(trimmed, "external_display").unwrap_or(false);
            let on_ac = extract_json_bool(trimmed, "on_ac_power").unwrap_or(true);

            let profile = read_hardware_profile(runtime_dir).unwrap_or_else(|| {
                let entries = ["0,8", "1,9", "2,10", "3,11", "4,12", "5,13", "6,14", "7,15"];
                compute_profile(&HardwareProbeInput {
                    total_ram_mb: 16_384,
                    uma_carveout_mb: 0,
                    discrete_vram_mb: Some(6_144),
                    physical_core_ids: parse_core_cpus_list(&entries),
                    external_dgpu_display: external,
                    on_ac_power: on_ac,
                })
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
                "{{\"preset\":\"{}\",\"vram_cap_mb\":{},\"lora_id\":{},\"lora_name\":{},\"spec_mode\":\"{}\",\"kv_32k_q4_mb\":{},\"offload_advisory\":\"{}\",\"hardware_profile\":\"{}\"}}",
                preset,
                profile.vram_cap_mb,
                lora_id_json,
                lora_name_json,
                spec.as_str(),
                kv_32k_q4_mb,
                offload.advisory,
                if profile.topology == ai_osd_core::hardware::MemoryTopology::Tier0SafeFloor {
                    "tier0-safe-floor"
                } else if profile.topology == ai_osd_core::hardware::MemoryTopology::UnifiedMem {
                    "unified-mem"
                } else {
                    "discrete-vram"
                }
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
    let runtime_dir = DEFAULT_RUNTIME_DIR;
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let resp = handle_rpc_line(&line, &gate, runtime_dir);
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
    let runtime_dir = DEFAULT_RUNTIME_DIR;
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
                    let resp = handle_rpc_line(&line, &gate, runtime_dir);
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

    let runtime_dir = args
        .windows(2)
        .find(|w| w[0] == "--runtime-dir")
        .map(|w| w[1].as_str())
        .unwrap_or(DEFAULT_RUNTIME_DIR);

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

    let payload = current_status_payload(runtime_dir);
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
            DEFAULT_RUNTIME_DIR,
        );
        assert!(status.contains("\"ok\":true"));
        assert!(status.contains("\"psi_action\":"));
        assert!(status.contains("\"thermal_action\":"));

        let hw = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.ProbeHardware\",\"priority\":2,\"params\":{}}",
            &gate,
            DEFAULT_RUNTIME_DIR,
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
            DEFAULT_RUNTIME_DIR,
        );
        assert!(trusted.contains("\"decision\":\"ALLOW_CACHED\""));

        let tainted = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.EvaluateIntent\",\"priority\":2,\"params\":{\"verb\":\"restart_system_service\",\"target\":\"NetworkManager\",\"tainted\":true}}",
            &gate,
            DEFAULT_RUNTIME_DIR,
        );
        assert!(tainted.contains("\"decision\":\"REQUIRE_HUMAN_APPROVAL\""));

        let exfil = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.EvaluateIntent\",\"priority\":2,\"params\":{\"verb\":\"network_connect\",\"target\":\"evil.example:443\",\"tainted\":true,\"secret_read\":true}}",
            &gate,
            DEFAULT_RUNTIME_DIR,
        );
        assert!(exfil.contains("\"decision\":\"DENY_SECRET_EXFILTRATION\""));
    }

    #[test]
    fn rpc_yield_vram_and_unknown_method() {
        let gate = IntentGate::default();
        let yld = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.YieldVramForGame\",\"priority\":3,\"params\":{}}",
            &gate,
            DEFAULT_RUNTIME_DIR,
        );
        assert!(yld.contains("\"yielded\":false"));
        assert!(yld.contains("\"elapsed_ms\":"));
        assert!(yld.contains("\"ai_vram_mb\":"));
        // On a dev machine without the yield script, yielded must be false (honest failure).

        let unk = handle_rpc_line("{\"method\":\"org.aios.Engine.Nope\"}", &gate, DEFAULT_RUNTIME_DIR);
        assert!(unk.contains("\"ok\":false"));
        assert!(unk.contains("unknown_method"));
    }

    #[test]
    fn rpc_select_inference_plan_returns_quant_lora_spec_and_offload() {
        let gate = IntentGate::default();
        let arch = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.SelectInferencePlan\",\"priority\":2,\"params\":{\"difficulty\":\"architectural\",\"context\":\"editing crates/ai-osd/src/main.rs\",\"external_display\":false,\"on_ac_power\":true}}",
            &gate,
            DEFAULT_RUNTIME_DIR,
        );
        assert!(arch.contains("\"ok\":true"));
        assert!(arch.contains("\"preset\":\"deep-architect\""));
        assert!(arch.contains("\"lora_name\":\"rust-systems\""));
        assert!(arch.contains("\"offload_advisory\":\"VRAM_RESIDENT\""));

        let long_bat = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.SelectInferencePlan\",\"priority\":2,\"params\":{\"difficulty\":\"long\",\"context\":\"bash script\",\"external_display\":false,\"on_ac_power\":false}}",
            &gate,
            DEFAULT_RUNTIME_DIR,
        );
        assert!(long_bat.contains("\"preset\":\"battery-cpu\""));
    }
}
