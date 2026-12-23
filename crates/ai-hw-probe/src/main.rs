use std::fs;
use std::path::PathBuf;

use ai_osd_core::hardware::{
    compute_profile, parse_core_cpus_list, render_cpu_affinity_dropin, render_cpu_preset_ini,
    render_gpu_preset_ini, render_hardware_json, render_voice_affinity_dropin, HardwareProbeInput,
};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let simulate_rtx3060 = args.iter().any(|a| a == "--simulate-rtx3060");
    let external_monitor = args.iter().any(|a| a == "--external-monitor");
    let on_battery = args.iter().any(|a| a == "--battery");

    let out_dir = args
        .windows(2)
        .find(|w| w[0] == "--out-dir")
        .map(|w| PathBuf::from(&w[1]));

    let input = if simulate_rtx3060 || !cfg!(target_os = "linux") {
        let tiger_lake_entries = [
            "0,8", "1,9", "2,10", "3,11", "4,12", "5,13", "6,14", "7,15",
            "0,8", "1,9", "2,10", "3,11", "4,12", "5,13", "6,14", "7,15",
        ];
        HardwareProbeInput {
            total_ram_mb: 16_384,
            uma_carveout_mb: 0,
            discrete_vram_mb: Some(6_144),
            physical_core_ids: parse_core_cpus_list(&tiger_lake_entries),
            external_dgpu_display: external_monitor,
            on_ac_power: !on_battery,
        }
    } else {
        read_linux_sysfs(external_monitor, !on_battery)
    };

    let profile = compute_profile(&input);
    let hw_json = render_hardware_json(&profile);
    let gpu_ini = render_gpu_preset_ini(&profile);
    let cpu_ini = render_cpu_preset_ini(&profile);
    let cpu_dropin = render_cpu_affinity_dropin(&profile.cpu_router_cores);
    let voice_dropin = render_voice_affinity_dropin(&profile.voice_cores);

    if let Some(dir) = out_dir {
        if let Err(err) = fs::create_dir_all(&dir) {
            eprintln!("failed to create {}: {err}", dir.display());
            std::process::exit(1);
        }
        let writes = [
            ("hardware.json", hw_json.as_str()),
            ("gpu_preset.ini", gpu_ini.as_str()),
            ("cpu_preset.ini", cpu_ini.as_str()),
            ("cpu-router-affinity.conf", cpu_dropin.as_str()),
            ("voice-affinity.conf", voice_dropin.as_str()),
        ];
        for (name, content) in writes {
            let path = dir.join(name);
            if let Err(err) = fs::write(&path, content) {
                eprintln!("failed to write {}: {err}", path.display());
                std::process::exit(1);
            }
        }
        println!("wrote AI-OS hardware profile to {}", dir.display());
    } else {
        print!("{hw_json}");
    }
}

fn read_linux_sysfs(external_override: bool, on_ac_default: bool) -> HardwareProbeInput {
    let mut cpu_entries = Vec::new();
    if let Ok(read_dir) = fs::read_dir("/sys/devices/system/cpu") {
        for entry in read_dir.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("cpu") && name[3..].bytes().all(|b| b.is_ascii_digit()) {
                let topo = entry.path().join("topology/core_cpus_list");
                if let Ok(text) = fs::read_to_string(topo) {
                    cpu_entries.push(text);
                }
            }
        }
    }
    let refs: Vec<&str> = cpu_entries.iter().map(String::as_str).collect();
    let physical_core_ids = if refs.is_empty() {
        vec![0, 1, 2, 3]
    } else {
        parse_core_cpus_list(&refs)
    };

    let total_ram_mb = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|txt| {
            txt.lines()
                .find(|l| l.starts_with("MemTotal:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|kb| kb.parse::<u64>().ok())
                .map(|kb| kb / 1024)
        })
        .unwrap_or(16_384);

    let external_dgpu_display = external_override || detect_external_drm_connected();

    let on_ac_power = fs::read_to_string("/sys/class/power_supply/AC/online")
        .or_else(|_| fs::read_to_string("/sys/class/power_supply/ACAD/online"))
        .ok()
        .map(|s| s.trim() == "1")
        .unwrap_or(on_ac_default);

    let discrete_vram_mb = detect_linux_vram_mb();

    HardwareProbeInput {
        total_ram_mb,
        uma_carveout_mb: 0,
        discrete_vram_mb,
        physical_core_ids,
        external_dgpu_display,
        on_ac_power,
    }
}

/// Parses `nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits` output.
pub fn parse_nvidia_smi_total_mb(raw: &str) -> Option<u64> {
    raw.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .and_then(|first| first.split(',').next())
        .and_then(|tok| tok.trim().parse::<u64>().ok())
        .filter(|mb| *mb > 0)
}

/// Detects discrete GPU VRAM via `nvidia-smi`, falling back to AMD sysfs `mem_info_vram_total`.
fn detect_linux_vram_mb() -> Option<u64> {
    if let Ok(output) = std::process::Command::new("nvidia-smi")
        .args(["--query-gpu=memory.total", "--format=csv,noheader,nounits"])
        .output()
    {
        if output.status.success() {
            if let Ok(text) = std::str::from_utf8(&output.stdout) {
                if let Some(mb) = parse_nvidia_smi_total_mb(text) {
                    return Some(mb);
                }
            }
        }
    }

    if let Ok(read_dir) = fs::read_dir("/sys/class/drm") {
        for entry in read_dir.flatten() {
            let vram_file = entry.path().join("device/mem_info_vram_total");
            if let Ok(txt) = fs::read_to_string(vram_file) {
                if let Ok(bytes) = txt.trim().parse::<u64>() {
                    if bytes > 0 {
                        return Some(bytes / (1024 * 1024));
                    }
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::parse_nvidia_smi_total_mb;

    #[test]
    fn parses_nvidia_smi_memory_total_mb() {
        assert_eq!(parse_nvidia_smi_total_mb("6144\n"), Some(6144));
        assert_eq!(parse_nvidia_smi_total_mb("  12288 \r\n"), Some(12288));
        assert_eq!(parse_nvidia_smi_total_mb(""), None);
        assert_eq!(parse_nvidia_smi_total_mb("N/A"), None);
    }
}

fn detect_external_drm_connected() -> bool {
    let Ok(read_dir) = fs::read_dir("/sys/class/drm") else {
        return false;
    };
    for entry in read_dir.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.contains("HDMI") || name.contains("DP-") {
            if let Ok(status) = fs::read_to_string(entry.path().join("status")) {
                if status.trim() == "connected" {
                    return true;
                }
            }
        }
    }
    false
}
