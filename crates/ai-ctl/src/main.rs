use ai_osd_core::hardware::{
    compute_profile, parse_core_cpus_list, render_hardware_json, HardwareProbeInput,
};
use ai_osd_core::intent::{IntentGate, IntentRequest, IntentVerb, TrustLevel};
use ai_osd_core::protocol::{format_response_json, RpcMethod, DEFAULT_SOCKET_PATH};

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
            let entries = [
                "0,8", "1,9", "2,10", "3,11", "4,12", "5,13", "6,14", "7,15",
            ];
            let profile = compute_profile(&HardwareProbeInput {
                total_ram_mb: 16_384,
                uma_carveout_mb: 0,
                discrete_vram_mb: Some(6_144),
                physical_core_ids: parse_core_cpus_list(&entries),
                external_dgpu_display: external,
                on_ac_power: !battery,
            });
            print!("{}", render_hardware_json(&profile));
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
            eprintln!("unknown command: {other}\ncommands: status | probe [--external-monitor] [--battery] | eval <verb> <target> [--tainted]");
            std::process::exit(2);
        }
    }
}
