use ai_osd_core::hardware::{
    compute_profile, estimate_kv_cache_mb, estimate_offload_advisory, evaluate_memory_pressure,
    evaluate_thermal_policy, parse_core_cpus_list, parse_psi_memory, render_cpu_preset_ini,
    render_gpu_preset_ini, render_hardware_json, select_lora_for_context, select_quant_preset,
    select_speculative_mode, HardwareProbeInput, HardwareProfile, KvQuant, TaskDifficulty,
    ThermalReading,
};
use ai_osd_core::intent::{IntentGate, IntentRequest, IntentVerb, TrustLevel};
use ai_osd_core::protocol::{format_response_json, RpcMethod, DEFAULT_SOCKET_PATH};

fn probe_reference_profile(external: bool, battery: bool) -> HardwareProfile {
    let entries = [
        "0,8", "1,9", "2,10", "3,11", "4,12", "5,13", "6,14", "7,15",
    ];
    compute_profile(&HardwareProbeInput {
        total_ram_mb: 16_384,
        uma_carveout_mb: 0,
        discrete_vram_mb: Some(6_144),
        physical_core_ids: parse_core_cpus_list(&entries),
        external_dgpu_display: external,
        on_ac_power: !battery,
    })
}

const DEFAULT_PSI_SAMPLE: &str =
    "some avg10=2.50 avg60=1.20 avg300=0.80 total=1000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";

fn format_psi_report(raw: &str, source: &str) -> String {
    match parse_psi_memory(raw) {
        Some(reading) => {
            let action = evaluate_memory_pressure(&reading);
            format!(
                "{{\"source\":\"{}\",\"some_avg10\":{:.2},\"full_avg10\":{:.2},\"action\":\"{}\"}}\n",
                source,
                reading.some_avg10,
                reading.full_avg10,
                action.as_str()
            )
        }
        None => format!("{{\"source\":\"{}\",\"error\":\"invalid_psi_format\"}}\n", source),
    }
}

fn format_thermal_report(cpu_temp_c: f32, gpu_temp_c: f32, on_ac_power: bool) -> String {
    let reading = ThermalReading {
        cpu_temp_c,
        gpu_temp_c,
        on_ac_power,
    };
    let action = evaluate_thermal_policy(&reading);
    format!(
        "{{\"cpu_temp_c\":{:.1},\"gpu_temp_c\":{:.1},\"on_ac_power\":{},\"action\":\"{}\"}}\n",
        cpu_temp_c,
        gpu_temp_c,
        on_ac_power,
        action.as_str()
    )
}

fn parse_flag_f32(args: &[String], flag: &str, default: f32) -> f32 {
    let eq_prefix = format!("{flag}=");
    for w in args.windows(2) {
        if w[0] == flag {
            if let Ok(v) = w[1].parse::<f32>() {
                return v;
            }
        }
    }
    for a in args {
        if let Some(rest) = a.strip_prefix(&eq_prefix) {
            if let Ok(v) = rest.parse::<f32>() {
                return v;
            }
        }
    }
    default
}

fn format_inference_plan(
    difficulty: TaskDifficulty,
    context_hint: &str,
    external: bool,
    battery: bool,
) -> String {
    let profile = probe_reference_profile(external, battery);
    let preset = select_quant_preset(&profile, difficulty);
    let model_est_mb = match preset {
        "deep-architect" => if external { 4_200 } else { 3_700 },
        "battery-cpu" => 0,
        _ => 2_600,
    };
    let kv_32k_q4_mb = estimate_kv_cache_mb(32_768, 32, 4, 128, 0.25, KvQuant::Q4_0);
    let margin_mb = profile.vram_cap_mb.saturating_sub(model_est_mb + kv_32k_q4_mb);
    let lora = select_lora_for_context(context_hint, margin_mb);
    let (lora_id_json, lora_name_json) = match lora {
        Some(l) => (l.id.to_string(), format!("\"{}\"", l.name)),
        None => ("null".to_string(), "null".to_string()),
    };
    let spec = select_speculative_mode(preset == "daily-flow", None, margin_mb, false);
    let offload = estimate_offload_advisory(model_est_mb, kv_32k_q4_mb, profile.vram_cap_mb, 34.0);
    format!(
        "{{\"preset\":\"{}\",\"vram_cap_mb\":{},\"lora_id\":{},\"lora_name\":{},\"spec_mode\":\"{}\",\"kv_32k_q4_mb\":{},\"offload_advisory\":\"{}\"}}\n",
        preset,
        profile.vram_cap_mb,
        lora_id_json,
        lora_name_json,
        spec.as_str(),
        kv_32k_q4_mb,
        offload.advisory
    )
}

fn format_presets(profile: &HardwareProfile) -> String {
    format!(
        "# === gpu_preset.ini ===\n{}\n# === cpu_preset.ini ===\n{}",
        render_gpu_preset_ini(profile),
        render_cpu_preset_ini(profile)
    )
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("status");

    match cmd {
        "status" => {
            let payload = format!(
                "{{\"socket\":\"{}\",\"engine\":\"ai-osd\",\"phase\":\"stage0\"}}",
                DEFAULT_SOCKET_PATH
            );
            println!("{}", format_response_json(RpcMethod::GetStatus, true, &payload));
        }
        "probe" => {
            let external = args.iter().any(|a| a == "--external-monitor");
            let battery = args.iter().any(|a| a == "--battery");
            let profile = probe_reference_profile(external, battery);
            print!("{}", render_hardware_json(&profile));
        }
        "preset" => {
            let external = args.iter().any(|a| a == "--external-monitor");
            let battery = args.iter().any(|a| a == "--battery");
            let profile = probe_reference_profile(external, battery);
            print!("{}", format_presets(&profile));
        }
        "psi" => {
            let sample_arg = args
                .windows(2)
                .find(|w| w[0] == "--sample")
                .map(|w| w[1].as_str());
            if let Some(sample) = sample_arg {
                print!("{}", format_psi_report(sample, "sample"));
            } else if let Ok(content) = std::fs::read_to_string("/proc/pressure/memory") {
                print!("{}", format_psi_report(&content, "/proc/pressure/memory"));
            } else {
                print!("{}", format_psi_report(DEFAULT_PSI_SAMPLE, "demo_sample"));
            }
        }
        "thermal" => {
            let cpu = parse_flag_f32(&args[1..], "--cpu", 68.0);
            let gpu = parse_flag_f32(&args[1..], "--gpu", 62.0);
            let on_ac_power = !args.iter().any(|a| a == "--battery");
            print!("{}", format_thermal_report(cpu, gpu, on_ac_power));
        }
        "plan-inference" => {
            let diff_raw = args
                .windows(2)
                .find(|w| w[0] == "--difficulty")
                .map(|w| w[1].as_str())
                .unwrap_or("standard");
            let difficulty = TaskDifficulty::parse(diff_raw).unwrap_or(TaskDifficulty::Standard);
            let context_hint = args
                .windows(2)
                .find(|w| w[0] == "--context")
                .map(|w| w[1].as_str())
                .unwrap_or("");
            let external = args.iter().any(|a| a == "--external-monitor");
            let battery = args.iter().any(|a| a == "--battery");
            print!("{}", format_inference_plan(difficulty, context_hint, external, battery));
        }
        "eval" => {
            if args.len() < 3 {
                eprintln!("usage: ai-ctl eval <verb> <target> [--tainted]");
                std::process::exit(2);
            }
            let Some(verb) = IntentVerb::parse(&args[1]) else {
                eprintln!("unknown intent verb: {}", args[1]);
                std::process::exit(2);
            };
            let target = args[2].clone();
            let tainted = args.iter().any(|a| a == "--tainted");
            let taints = if tainted {
                vec![TrustLevel::TrustedUser, TrustLevel::TaintedExternal]
            } else {
                vec![TrustLevel::TrustedUser]
            };
            let gate = IntentGate::default();
            let decision = gate.evaluate(&IntentRequest { verb, target }, &taints);
            let payload = format!(
                "{{\"verb\":\"{}\",\"decision\":\"{}\",\"tainted\":{}}}",
                verb.as_str(),
                decision.as_str(),
                tainted
            );
            println!(
                "{}",
                format_response_json(RpcMethod::EvaluateIntent, true, &payload)
            );
        }
        other => {
            eprintln!("unknown command: {other}\ncommands: status | probe [--external-monitor] [--battery] | preset [--external-monitor] [--battery] | psi [--sample <text>] | thermal [--cpu <c>] [--gpu <c>] [--battery] | plan-inference [--difficulty reflex|standard|architectural|long] [--context <hint>] [--external-monitor] [--battery] | eval <verb> <target> [--tainted]");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_presets_renders_gpu_and_cpu_sections_for_ac_internal() {
        let out = format_presets(&probe_reference_profile(false, false));
        assert!(out.contains("# === gpu_preset.ini ==="));
        assert!(out.contains("VRAM Cap: 5300 MB"));
        assert!(out.contains("Qwen3.5-9B-UD-IQ3_XXS.gguf"));
        assert!(out.contains("# === cpu_preset.ini ==="));
        assert!(out.contains("[battery-cpu]"));
    }

    #[test]
    fn format_presets_applies_external_monitor_and_battery_rules() {
        let ext = format_presets(&probe_reference_profile(true, false));
        assert!(ext.contains("VRAM Cap: 4800 MB"));
        assert!(ext.contains("Qwen3.5-4B-Q8_0.gguf"));
        assert!(!ext.contains("Qwen3.5-9B-UD-IQ3_XXS.gguf"));

        let bat = format_presets(&probe_reference_profile(false, true));
        assert!(bat.contains("GPU router disabled"));
        assert!(bat.contains("[battery-cpu]"));
    }

    #[test]
    fn format_psi_report_evaluates_normal_and_critical_pressure() {
        let normal = format_psi_report(DEFAULT_PSI_SAMPLE, "demo");
        assert!(normal.contains("\"action\":\"NORMAL\""));

        let critical = format_psi_report(
            "some avg10=40.00 avg60=20.00 avg300=5.00 total=9\nfull avg10=6.50 avg60=2.00 avg300=0.50 total=3\n",
            "test",
        );
        assert!(critical.contains("\"action\":\"EVICT_ALL_AI_MODELS\""));
    }

    #[test]
    fn format_thermal_report_evaluates_normal_throttle_and_battery() {
        let normal = format_thermal_report(68.0, 62.0, true);
        assert!(normal.contains("\"cpu_temp_c\":68.0"));
        assert!(normal.contains("\"on_ac_power\":true"));
        assert!(normal.contains("\"action\":\"FULL_PERFORMANCE\""));

        let throttle = format_thermal_report(82.0, 65.0, true);
        assert!(throttle.contains("\"action\":\"THROTTLE_BACKGROUND\""));

        let battery = format_thermal_report(55.0, 48.0, false);
        assert!(battery.contains("\"on_ac_power\":false"));
        assert!(battery.contains("\"action\":\"SUSPEND_GPU_TO_D3COLD\""));
    }

    #[test]
    fn format_inference_plan_selects_preset_lora_and_spec_mode() {
        let arch = format_inference_plan(TaskDifficulty::Architectural, "rust cargo", false, false);
        assert!(arch.contains("\"preset\":\"deep-architect\""));
        assert!(arch.contains("\"lora_name\":\"rust-systems\""));
        assert!(arch.contains("\"offload_advisory\":\"VRAM_RESIDENT\""));

        let long_ext = format_inference_plan(TaskDifficulty::LongContext, "bash script", true, false);
        assert!(long_ext.contains("\"preset\":\"long-context\""));
        assert!(long_ext.contains("\"vram_cap_mb\":4800"));
        assert!(long_ext.contains("\"lora_name\":\"bash-security\""));
    }
}
