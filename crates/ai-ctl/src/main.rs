use ai_osd_core::hardware::{
    compute_profile, evaluate_memory_pressure, evaluate_thermal_policy, parse_core_cpus_list,
    parse_psi_memory, plan_inference, render_cpu_preset_ini, render_gpu_preset_ini,
    render_hardware_json, HardwareProbeInput, HardwareProfile, TaskDifficulty, ThermalReading,
};
use ai_osd_core::intent::{IntentGate, IntentRequest, IntentVerb, TrustLevel};
use ai_osd_core::layers::render_layers_json;
use ai_osd_core::protocol::{format_response_json, RpcMethod, DEFAULT_SOCKET_PATH};
#[cfg(unix)]
use std::io::{BufRead, BufReader, Write};

#[cfg(unix)]
use std::os::unix::net::UnixStream;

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
        bar1_total_mb: None,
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

fn load_models_manifest() -> String {
    std::fs::read_to_string("/usr/share/ai-os/models.manifest.json")
        .or_else(|_| std::fs::read_to_string("benchmarks/models.manifest.json"))
        .unwrap_or_default()
}

fn format_inference_plan(
    difficulty: TaskDifficulty,
    context_hint: &str,
    external: bool,
    battery: bool,
    manifest: &str,
) -> String {
    let profile = probe_reference_profile(external, battery);
    let plan = plan_inference(&profile, difficulty, context_hint, external, manifest);
    let (lora_id_json, lora_name_json) = match plan.lora {
        Some(l) => (l.id.to_string(), format!("\"{}\"", l.name)),
        None => ("null".to_string(), "null".to_string()),
    };
    format!(
        "{{\"preset\":\"{}\",\"vram_cap_mb\":{},\"lora_id\":{},\"lora_name\":{},\"spec_mode\":\"{}\",\"kv_32k_q4_mb\":{},\"offload_advisory\":\"{}\"}}\n",
        plan.preset,
        profile.vram_cap_mb,
        lora_id_json,
        lora_name_json,
        plan.spec_mode.as_str(),
        plan.kv_32k_q4_mb,
        plan.offload.advisory
    )
}

fn format_presets(profile: &HardwareProfile) -> String {
    format!(
        "# === gpu_preset.ini ===\n{}\n# === cpu_preset.ini ===\n{}",
        render_gpu_preset_ini(profile),
        render_cpu_preset_ini(profile)
    )
}

fn print_daemon_response(method: &str, params: &str) {
    match call_daemon(method, params) {
        Ok(response) => println!("{response}"),
        Err(err) => {
            eprintln!("daemon error: {err}");
            std::process::exit(1);
        }
    }
}

fn require_args(args: &[String], min_len: usize, usage: &str) {
    if args.len() < min_len {
        eprintln!("{usage}");
        std::process::exit(2);
    }
}

fn run_probe(args: &[String], presets: bool) {
    let external = args.iter().any(|arg| arg == "--external-monitor");
    let battery = args.iter().any(|arg| arg == "--battery");
    let profile = probe_reference_profile(external, battery);
    if presets {
        print!("{}", format_presets(&profile));
    } else {
        print!("{}", render_hardware_json(&profile));
    }
}

fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|window| window[0] == flag)
        .map(|window| window[1].as_str())
}

fn run_psi(args: &[String]) {
    if let Some(sample) = flag_value(args, "--sample") {
        print!("{}", format_psi_report(sample, "sample"));
    } else if let Ok(content) = std::fs::read_to_string("/proc/pressure/memory") {
        print!("{}", format_psi_report(&content, "/proc/pressure/memory"));
    } else {
        print!("{}", format_psi_report(DEFAULT_PSI_SAMPLE, "demo_sample"));
    }
}

fn run_thermal(args: &[String]) {
    let cpu = parse_flag_f32(&args[1..], "--cpu", 68.0);
    let gpu = parse_flag_f32(&args[1..], "--gpu", 62.0);
    let on_ac_power = !args.iter().any(|arg| arg == "--battery");
    print!("{}", format_thermal_report(cpu, gpu, on_ac_power));
}

fn run_plan_inference(args: &[String]) {
    let diff_raw = flag_value(args, "--difficulty").unwrap_or("standard");
    let difficulty = TaskDifficulty::parse(diff_raw).unwrap_or(TaskDifficulty::Standard);
    let context_hint = flag_value(args, "--context").unwrap_or("");
    let external = args.iter().any(|arg| arg == "--external-monitor");
    let battery = args.iter().any(|arg| arg == "--battery");
    let manifest = load_models_manifest();
    print!(
        "{}",
        format_inference_plan(difficulty, context_hint, external, battery, &manifest)
    );
}

fn run_eval(args: &[String]) {
    require_args(args, 3, "usage: ai-ctl eval <verb> <target> [--tainted]");
    let Some(verb) = IntentVerb::parse(&args[1]) else {
        eprintln!("unknown intent verb: {}", args[1]);
        std::process::exit(2);
    };
    let target = args[2].clone();
    let tainted = args.iter().any(|arg| arg == "--tainted");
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

fn run_control_service(args: &[String]) {
    require_args(
        args,
        3,
        "usage: ai-ctl control-service <verb> <unit> [--tainted]",
    );
    let verb = &args[1];
    let unit = &args[2];
    let tainted = args.iter().any(|arg| arg == "--tainted");
    let params = format!(
        "{{\"verb\":\"{}\",\"unit\":\"{}\",\"tainted\":{}}}",
        json_escape(verb),
        json_escape(unit),
        tainted
    );
    print_daemon_response(RpcMethod::ControlService.as_str(), &params);
}

fn run_inspect_container(args: &[String]) {
    require_args(args, 2, "usage: ai-ctl inspect-container <name-or-id>");
    let params = format!("{{\"container\":\"{}\"}}", json_escape(&args[1]));
    print_daemon_response(RpcMethod::InspectContainer.as_str(), &params);
}

fn run_scoped_read(args: &[String]) {
    require_args(args, 2, "usage: ai-ctl scoped-read <path>");
    let params = format!("{{\"path\":\"{}\"}}", json_escape(&args[1]));
    print_daemon_response(RpcMethod::ScopedReadFile.as_str(), &params);
}

fn run_scoped_write(args: &[String]) {
    require_args(args, 3, "usage: ai-ctl scoped-write <path> <content>");
    let params = format!(
        "{{\"path\":\"{}\",\"content\":\"{}\"}}",
        json_escape(&args[1]),
        json_escape(&args[2])
    );
    print_daemon_response(RpcMethod::ScopedWriteFile.as_str(), &params);
}

fn run_hud_watch() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(unix)]
    {
        let socket_path = DEFAULT_SOCKET_PATH;
        if std::path::Path::new(socket_path).exists() {
            if let Ok(mut stream) = UnixStream::connect(socket_path) {
                send_request(&mut stream, RpcMethod::HudWatch.as_str(), "{}")?;
                let mut reader = BufReader::new(stream);
                let mut line = String::default();
                loop {
                    line.clear();
                    if reader.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
                        break;
                    }
                    print!("{line}");
                    std::io::stdout().flush().map_err(|e| e.to_string())?;
                }
                return Ok(());
            }
        }
    }
    // Fallback: single-shot via stdio
    print_daemon_response(RpcMethod::HudWatch.as_str(), "{}");
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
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
        "probe" => run_probe(&args, false),
        "preset" => run_probe(&args, true),
        "psi" => run_psi(&args),
        "thermal" => run_thermal(&args),
        "plan-inference" => run_plan_inference(&args),
        "layers" => print!("{}", render_layers_json()),
        "eval" => run_eval(&args),
        "system-status" => print_daemon_response(RpcMethod::SystemStatus.as_str(), "{}"),
        "control-service" => run_control_service(&args),
        "upgrade-bootc" => {
            let tainted = args.iter().any(|arg| arg == "--tainted");
            let params = format!("{{\"tainted\":{tainted}}}");
            print_daemon_response(RpcMethod::UpgradeBootc.as_str(), &params);
        }
        "list-containers" => print_daemon_response(RpcMethod::ListContainers.as_str(), "{}"),
        "inspect-container" => run_inspect_container(&args),
        "scoped-read" => run_scoped_read(&args),
        "scoped-write" => run_scoped_write(&args),
        "hud-state" => print_daemon_response(RpcMethod::HudState.as_str(), "{}"),
        "hud-watch" => return run_hud_watch(),
        other => {
            eprintln!("unknown command: {other}\ncommands: status | probe [--external-monitor] [--battery] | preset [--external-monitor] [--battery] | psi [--sample <text>] | thermal [--cpu <c>] [--gpu <c>] [--battery] | plan-inference [--difficulty reflex|standard|architectural|long] [--context <hint>] [--external-monitor] [--battery] | layers | eval <verb> <target> [--tainted] | system-status | upgrade-bootc [--tainted] | control-service <verb> <unit> [--tainted] | list-containers | inspect-container <name-or-id> | scoped-read <path> | scoped-write <path> <content> | hud-state | hud-watch");
            std::process::exit(2);
        }
    }

    Ok(())
}

/// Escapes a string for safe embedding inside a JSON string literal.
fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Calls the running `ai-osd` daemon over the AF_UNIX socket (Unix only),
/// falling back to local stdio invocation when the socket is unavailable.
#[cfg(unix)]
fn send_request(stream: &mut UnixStream, method: &str, params: &str) -> Result<(), String> {
    writeln!(stream, "{{\"method\":\"{method}\",\"priority\":2,\"params\":{params}}}")
        .map_err(|e| e.to_string())
}

fn call_daemon(method: &str, params_json: &str) -> Result<String, String> {
    #[cfg(unix)]
    {
        let socket_path = DEFAULT_SOCKET_PATH;
        if std::path::Path::new(socket_path).exists() {
            if let Ok(mut stream) = UnixStream::connect(socket_path) {
                send_request(&mut stream, method, params_json)?;
                let mut reader = BufReader::new(stream);
                let mut line = String::default();
                reader.read_line(&mut line).map_err(|e| e.to_string())?;
                return Ok(line.trim().to_string());
            }
        }
    }
    call_stdio_fallback(method, params_json)
}

/// Fallback: invoke `ai-osd --serve-stdio` when the socket is not available.
fn call_stdio_fallback(method: &str, params_json: &str) -> Result<String, String> {
    let req = format!("{{\"method\":\"{}\",\"priority\":2,\"params\":{}}}\n", method, params_json);
    let output = std::process::Command::new("ai-osd")
        .arg("--serve-stdio")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(req.as_bytes()).ok();
            }
            child.wait_with_output()
        })
        .map_err(|e| e.to_string())?;
    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(stdout.lines().next().unwrap_or("").trim().to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!("ai-osd --serve-stdio failed: {stderr}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_value_uses_first_match_and_ignores_missing_values() {
        let args = ["plan-inference", "--context", "a b", "--context", "c", "--difficulty"]
            .map(String::from);
        assert_eq!(flag_value(&args, "--context"), Some("a b"));
        assert_eq!(flag_value(&args, "--difficulty"), None);
        assert_eq!(flag_value(&args, "--sample"), None);
    }

    #[cfg(unix)]
    #[test]
    fn socket_request_is_one_json_line() {
        let (mut client, server) = UnixStream::pair().unwrap();
        send_request(&mut client, "test", "{\"sample\":1}").unwrap();
        drop(client);
        let mut lines = BufReader::new(server).lines();
        assert_eq!(
            lines.next().unwrap().unwrap(),
            r#"{"method":"test","priority":2,"params":{"sample":1}}"#
        );
        assert!(lines.next().is_none());
    }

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
        let deep_section = ext
            .split("[deep-architect]")
            .nth(1)
            .and_then(|rest| rest.split("\n[").next())
            .expect("deep-architect section present");
        assert!(deep_section.contains("model = /var/lib/ai-os/models/Qwen3.5-4B-Q4_K_M.gguf"));
        assert!(!deep_section.contains("Qwen3.5-9B-UD-IQ3_XXS.gguf"));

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
        let manifest = include_str!("../../../benchmarks/models.manifest.json");
        let arch = format_inference_plan(
            TaskDifficulty::Architectural,
            "rust cargo",
            false,
            false,
            manifest,
        );
        assert!(arch.contains("\"preset\":\"deep-architect\""));
        assert!(arch.contains("\"lora_name\":\"rust-systems\""));
        assert!(arch.contains("\"offload_advisory\":\"VRAM_RESIDENT\""));
        assert!(arch.contains("\"kv_32k_q4_mb\":288"));

        let long_ext = format_inference_plan(
            TaskDifficulty::LongContext,
            "bash script",
            true,
            false,
            manifest,
        );
        assert!(long_ext.contains("\"preset\":\"long-context\""));
        assert!(long_ext.contains("\"vram_cap_mb\":4800"));
        assert!(long_ext.contains("\"lora_name\":\"bash-security\""));
        assert!(long_ext.contains("\"kv_32k_q4_mb\":288"));

        let battery = format_inference_plan(
            TaskDifficulty::Standard,
            "rust cargo",
            false,
            true,
            manifest,
        );
        assert!(battery.contains("\"preset\":\"battery-cpu\""));
        assert!(battery.contains("\"kv_32k_q4_mb\":0"));
    }

    #[test]
    fn layers_report_is_deterministic_advisory_and_lists_all_layers() {
        let out = render_layers_json();
        assert!(out.contains("\"schema_version\": 1"));
        assert!(out.contains("\"advisory_only\": true"));
        assert!(out.contains("\"runtime_enforced\": false"));
        assert!(out.contains("\"target_linux_evidence\": \"BLOCKED\""));
        for id in [
            "L0_firmware_and_boot",
            "L1_core_kernel",
            "L2_drivers_and_hal",
            "L3_system_services_and_ipc",
            "L4_ai_inference_and_compiler_plane",
            "L5_semantic_context_and_memory_plane",
            "L6_agent_control_plane_and_desktop_perception",
            "L7_display_shell_and_apps",
        ] {
            assert!(out.contains(id), "{id}");
        }
        assert_eq!(out, render_layers_json());
    }
}
