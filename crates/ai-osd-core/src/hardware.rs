//! Dynamic hardware topology probing, memory/VRAM laws, and llama-server preset generation.

use std::collections::BTreeSet;

/// Hardware memory architecture classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryTopology {
    /// Separate discrete GPU VRAM and system RAM (e.g. RTX 3060 6 GB + 16 GB DDR4).
    DiscreteVram,
    /// Shared APU memory pool with BIOS UMA carve-out compensation (<= 45% usable RAM).
    UnifiedMem,
    /// Safety floor (< 8 GB RAM or < 4 physical cores): autonomous AI daemons suspended.
    Tier0SafeFloor,
}

impl MemoryTopology {
    pub fn as_str(self) -> &'static str {
        match self {
            MemoryTopology::DiscreteVram => "DISCRETE_VRAM",
            MemoryTopology::UnifiedMem => "UNIFIED_MEM",
            MemoryTopology::Tier0SafeFloor => "TIER_0_SAFE_FLOOR",
        }
    }
}

/// Hard-capped memory and CPU-affinity profile emitted by `ai-hw-probe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareProfile {
    pub topology: MemoryTopology,
    pub total_ram_mb: u64,
    pub uma_carveout_mb: u64,
    pub total_vram_mb: u64,
    pub vram_cap_mb: u64,
    pub ram_ceiling_mb: u64,
    pub physical_cores: usize,
    pub cpu_router_cores: Vec<u32>,
    pub voice_cores: Vec<u32>,
    pub external_dgpu_display: bool,
    pub on_ac_power: bool,
    pub d3cold_eligible: bool,
    pub allow_30b_moe: bool,
}

/// Inputs gathered from sysfs/DRM/NVML/UPower (or simulation flags).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareProbeInput {
    pub total_ram_mb: u64,
    pub uma_carveout_mb: u64,
    pub discrete_vram_mb: Option<u64>,
    pub physical_core_ids: Vec<u32>,
    pub external_dgpu_display: bool,
    pub on_ac_power: bool,
}

/// Parses Linux `/sys/devices/system/cpu/cpu*/topology/core_cpus_list` entries
/// and returns one sorted, deduplicated primary logical CPU ID per physical core.
///
/// Correctly handles both:
/// - Interleaved SMT numbering (`0-1`, `2-3`, `4-5`, ...) -> `[0, 2, 4, ...]`
/// - Split Tiger Lake / AMD numbering (`0,8`, `1,9`, `2,10`, ...) -> `[0, 1, 2, ...]`
pub fn parse_core_cpus_list(entries: &[&str]) -> Vec<u32> {
    let mut primaries = BTreeSet::new();

    for raw in entries {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut min_cpu: Option<u32> = None;
        for part in trimmed.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let first = if let Some((start, _end)) = part.split_once('-') {
                start.trim().parse::<u32>().ok()
            } else {
                part.parse::<u32>().ok()
            };
            if let Some(id) = first {
                min_cpu = Some(match min_cpu {
                    Some(curr) => curr.min(id),
                    None => id,
                });
            }
        }
        if let Some(id) = min_cpu {
            primaries.insert(id);
        }
    }

    primaries.into_iter().collect()
}

/// Computes the v2.4 production-hardened hardware profile and pinning layout.
pub fn compute_profile(input: &HardwareProbeInput) -> HardwareProfile {
    let physical_cores = input.physical_core_ids.len();
    let usable_ram_mb = input.total_ram_mb.saturating_sub(input.uma_carveout_mb);

    let d3cold_eligible =
        input.discrete_vram_mb.is_some() && !input.on_ac_power && !input.external_dgpu_display;

    if input.total_ram_mb < 8_192 || physical_cores < 4 {
        return HardwareProfile {
            topology: MemoryTopology::Tier0SafeFloor,
            total_ram_mb: input.total_ram_mb,
            uma_carveout_mb: input.uma_carveout_mb,
            total_vram_mb: input.discrete_vram_mb.unwrap_or(0),
            vram_cap_mb: 0,
            ram_ceiling_mb: 0,
            physical_cores,
            cpu_router_cores: Vec::new(),
            voice_cores: Vec::new(),
            external_dgpu_display: input.external_dgpu_display,
            on_ac_power: input.on_ac_power,
            d3cold_eligible,
            allow_30b_moe: false,
        };
    }

    let (topology, total_vram_mb, vram_cap_mb) = match input.discrete_vram_mb {
        Some(vram) => {
            // Strict VRAM Spill Cliff Guard (calibrated for 6 GB class GPUs; reserves margin above).
            let cap = if vram <= 6_144 {
                if input.external_dgpu_display {
                    4_800
                } else {
                    5_300
                }
            } else {
                let reserve = if input.external_dgpu_display {
                    1_280
                } else {
                    800
                };
                vram.saturating_sub(reserve)
            };
            (MemoryTopology::DiscreteVram, vram, cap)
        }
        None => {
            // UNIFIED_MEM APU pool capped strictly at <= 45% usable RAM.
            let cap = (usable_ram_mb * 45) / 100;
            (MemoryTopology::UnifiedMem, usable_ram_mb, cap)
        }
    };

    // Reserve headroom for Wayland compositor, apps, and OS page cache.
    let ram_ceiling_mb = if input.total_ram_mb <= 16_384 {
        13_500.min(usable_ram_mb)
    } else {
        usable_ram_mb.saturating_sub(3_072)
    };

    // Assign disjoint physical cores:
    // - 4 physical cores to cpu_router (or 2 if only 4-5 cores present)
    // - 2 physical cores to voice
    // - remaining physical cores + ALL SMT siblings remain free for UI/audio IRQs.
    let router_count = if physical_cores >= 8 { 4 } else { 2 };
    let voice_count = if physical_cores >= 6 { 2 } else { 1 };
    let cpu_router_cores = input
        .physical_core_ids
        .iter()
        .take(router_count)
        .copied()
        .collect();
    let voice_cores = input
        .physical_core_ids
        .iter()
        .skip(router_count)
        .take(voice_count)
        .copied()
        .collect();

    // Scenario 4 (30B MoE IQ3_XXS/IQ4_XS) requires >= 24 GB RAM to avoid zram/NVMe thrashing.
    let allow_30b_moe = input.total_ram_mb >= 24_576;

    HardwareProfile {
        topology,
        total_ram_mb: input.total_ram_mb,
        uma_carveout_mb: input.uma_carveout_mb,
        total_vram_mb,
        vram_cap_mb,
        ram_ceiling_mb,
        physical_cores,
        cpu_router_cores,
        voice_cores,
        external_dgpu_display: input.external_dgpu_display,
        on_ac_power: input.on_ac_power,
        d3cold_eligible,
        allow_30b_moe,
    }
}

/// Renders `/run/ai-os/gpu_preset.ini` for `llama-server` Router Mode (`:8080`, `--models-max 1`).
pub fn render_gpu_preset_ini(profile: &HardwareProfile) -> String {
    if profile.topology == MemoryTopology::Tier0SafeFloor || !profile.on_ac_power {
        return "; GPU router disabled (Tier 0 safe floor or battery mode)\n".to_string();
    }

    let daily_ctx = if profile.external_dgpu_display {
        16_384
    } else {
        24_576
    };

    let mut out = String::new();
    out.push_str("# Generated by ai-hw-probe (AI-OS v2.4) — DO NOT EDIT MANUALLY\n");
    out.push_str(&format!(
        "# Topology: {} | VRAM Cap: {} MB | External dGPU Display: {}\n\n",
        profile.topology.as_str(),
        profile.vram_cap_mb,
        profile.external_dgpu_display
    ));

    out.push_str("[daily-flow]\n");
    out.push_str("model = /var/lib/ai-os/models/Qwen3.5-4B-Q4_K_M.gguf\n");
    out.push_str("n-gpu-layers = 99\n");
    out.push_str(&format!("ctx-size = {daily_ctx}\n"));
    out.push_str("cache-type-k = q8_0\n");
    out.push_str("cache-type-v = q8_0\n");
    out.push_str("flash-attn = on\n");
    out.push_str("cache-reuse = 256\n\n");

    if profile.external_dgpu_display && profile.total_vram_mb <= 6_144 {
        out.push_str("[deep-architect]\n");
        out.push_str("# External monitor cap (4,800 MB): prefer Qwen3.5-4B Q8_0 over 9B\n");
        out.push_str("model = /var/lib/ai-os/models/Qwen3.5-4B-Q8_0.gguf\n");
        out.push_str("n-gpu-layers = 99\n");
        out.push_str("ctx-size = 8192\n");
        out.push_str("cache-type-k = q4_0\n");
        out.push_str("cache-type-v = q4_0\n");
        out.push_str("flash-attn = on\n\n");
    } else {
        out.push_str("[deep-architect]\n");
        out.push_str("# v2.4 calibrated: IQ3_XS avoids PCIe spill on 6 GB VRAM\n");
        out.push_str("model = /var/lib/ai-os/models/Qwen3.5-9B-IQ3_XS.gguf\n");
        out.push_str("n-gpu-layers = 99\n");
        out.push_str("ctx-size = 8192\n");
        out.push_str("cache-type-k = q4_0\n");
        out.push_str("cache-type-v = q4_0\n");
        out.push_str("flash-attn = on\n");
        out.push_str("stop-timeout = 120\n\n");
    }

    out.push_str("[vision-copilot]\n");
    out.push_str("# v2.4 calibrated: fits 4,800 MB external cap (replaces un-offloaded Gemma 4 E4B)\n");
    out.push_str("model = /var/lib/ai-os/models/Qwen3.5-4B-Q4_K_M.gguf\n");
    out.push_str("mmproj = /var/lib/ai-os/models/mmproj-Qwen3.5-4B-F16.gguf\n");
    out.push_str("n-gpu-layers = 99\n");
    out.push_str("ctx-size = 8192\n");
    out.push_str("cache-type-k = q8_0\n");
    out.push_str("cache-type-v = q8_0\n");
    out.push_str("flash-attn = on\n");
    out.push_str("stop-timeout = 120\n");

    if profile.allow_30b_moe {
        out.push_str("\n[moe-research]\n");
        out.push_str("model = /var/lib/ai-os/models/Qwen3-Coder-30B-A3B-IQ3_XXS.gguf\n");
        out.push_str("n-gpu-layers = 99\n");
        out.push_str("override-tensor = ffn_(up|down)_exps=CPU\n");
        out.push_str("ctx-size = 16384\n");
        out.push_str("cache-type-k = q4_0\n");
        out.push_str("cache-type-v = q4_0\n");
        out.push_str("flash-attn = on\n");
    }

    out
}

/// Renders `/run/ai-os/cpu_preset.ini` for `llama-server` CPU Router Mode (`:8081`, `--models-max 2`).
pub fn render_cpu_preset_ini(profile: &HardwareProfile) -> String {
    if profile.topology == MemoryTopology::Tier0SafeFloor {
        return "; CPU router disabled (Tier 0 safe floor)\n".to_string();
    }

    let threads = profile.cpu_router_cores.len().max(1);
    let mut out = String::new();
    out.push_str("# Generated by ai-hw-probe (AI-OS v2.4) — DO NOT EDIT MANUALLY\n\n");

    out.push_str("[cpu-watcher]\n");
    out.push_str("model = /var/lib/ai-os/models/Qwen3.5-0.8B-Q8_0.gguf\n");
    out.push_str("n-gpu-layers = 0\n");
    out.push_str(&format!("threads = {threads}\n"));
    out.push_str("ctx-size = 4096\n\n");

    out.push_str("[cpu-embed]\n");
    out.push_str("model = /var/lib/ai-os/models/nomic-embed-text-v1.5.Q8_0.gguf\n");
    out.push_str("n-gpu-layers = 0\n");
    out.push_str(&format!("threads = {threads}\n"));
    out.push_str("embeddings = true\n");
    out.push_str("pooling = mean\n");
    out.push_str("ctx-size = 8192\n\n");

    out.push_str("[battery-cpu]\n");
    out.push_str("model = /var/lib/ai-os/models/LFM3-1.7B-Q4_K_M.gguf\n");
    out.push_str("n-gpu-layers = 0\n");
    out.push_str(&format!("threads = {threads}\n"));
    out.push_str("ctx-size = 8192\n");
    out.push_str("temp = 0.1\n");
    out.push_str("top-k = 50\n");

    out
}

/// Renders a systemd `CPUAffinity=` drop-in file for `ai-cpu-router.service`.
pub fn render_cpu_affinity_dropin(cores: &[u32]) -> String {
    let list = format_cpu_list(cores);
    format!("[Service]\nCPUAffinity={list}\n")
}

/// Renders a systemd `CPUAffinity=` drop-in file for `ai-voice.service`.
pub fn render_voice_affinity_dropin(cores: &[u32]) -> String {
    let list = format_cpu_list(cores);
    format!("[Service]\nCPUAffinity={list}\n")
}

/// Renders `/run/ai-os/hardware.json`.
pub fn render_hardware_json(profile: &HardwareProfile) -> String {
    format!(
        "{{\n  \"topology\": \"{}\",\n  \"total_ram_mb\": {},\n  \"uma_carveout_mb\": {},\n  \"total_vram_mb\": {},\n  \"vram_cap_mb\": {},\n  \"ram_ceiling_mb\": {},\n  \"physical_cores\": {},\n  \"cpu_router_cores\": [{}],\n  \"voice_cores\": [{}],\n  \"external_dgpu_display\": {},\n  \"on_ac_power\": {},\n  \"d3cold_eligible\": {},\n  \"allow_30b_moe\": {}\n}}\n",
        profile.topology.as_str(),
        profile.total_ram_mb,
        profile.uma_carveout_mb,
        profile.total_vram_mb,
        profile.vram_cap_mb,
        profile.ram_ceiling_mb,
        profile.physical_cores,
        format_cpu_list(&profile.cpu_router_cores),
        format_cpu_list(&profile.voice_cores),
        profile.external_dgpu_display,
        profile.on_ac_power,
        profile.d3cold_eligible,
        profile.allow_30b_moe,
    )
}

fn format_cpu_list(cores: &[u32]) -> String {
    cores
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Parsed Linux `/proc/pressure/memory` (PSI) 10-second stall averages.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PsiMemoryReading {
    pub some_avg10: f32,
    pub full_avg10: f32,
}

/// Action emitted by the PSI memory pressure guard to protect 16 GB hosts from OOM freezes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryPressureAction {
    Normal,
    EvictIdleCpuModel,
    EvictAllAiModels,
}

impl MemoryPressureAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "NORMAL",
            Self::EvictIdleCpuModel => "EVICT_IDLE_CPU_MODEL",
            Self::EvictAllAiModels => "EVICT_ALL_AI_MODELS",
        }
    }
}

fn parse_psi_avg10(line: &str) -> Option<f32> {
    for token in line.split_whitespace() {
        if let Some(val) = token.strip_prefix("avg10=") {
            return val.parse::<f32>().ok();
        }
    }
    None
}

/// Parses Linux `/proc/pressure/memory` content into `PsiMemoryReading`.
pub fn parse_psi_memory(raw: &str) -> Option<PsiMemoryReading> {
    let mut some_avg10 = None;
    let mut full_avg10 = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("some ") {
            some_avg10 = parse_psi_avg10(trimmed);
        } else if trimmed.starts_with("full ") {
            full_avg10 = parse_psi_avg10(trimmed);
        }
    }
    Some(PsiMemoryReading {
        some_avg10: some_avg10?,
        full_avg10: full_avg10?,
    })
}

/// Evaluates whether AI models should be evicted to prevent OOM stalls before desktop/games freeze.
pub fn evaluate_memory_pressure(reading: &PsiMemoryReading) -> MemoryPressureAction {
    if reading.full_avg10 >= 5.0 || reading.some_avg10 >= 35.0 {
        MemoryPressureAction::EvictAllAiModels
    } else if reading.some_avg10 >= 15.0 {
        MemoryPressureAction::EvictIdleCpuModel
    } else {
        MemoryPressureAction::Normal
    }
}

/// CPU/GPU thermal telemetry and AC power state for the Phase 3 Thermal & Power Governor.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThermalReading {
    pub cpu_temp_c: f32,
    pub gpu_temp_c: f32,
    pub on_ac_power: bool,
}

/// Action emitted by the Thermal & Power Governor to avoid thermal throttling and battery drain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThermalAction {
    FullPerformance,
    ThrottleBackground,
    SuspendGpuToD3Cold,
}

impl ThermalAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FullPerformance => "FULL_PERFORMANCE",
            Self::ThrottleBackground => "THROTTLE_BACKGROUND",
            Self::SuspendGpuToD3Cold => "SUSPEND_GPU_TO_D3COLD",
        }
    }
}

/// Evaluates the thermal & power governor policy:
/// - On battery (`!on_ac_power`): `SuspendGpuToD3Cold`
/// - On AC with CPU or GPU >= 82.0 °C: `ThrottleBackground`
/// - Otherwise: `FullPerformance`
pub fn evaluate_thermal_policy(reading: &ThermalReading) -> ThermalAction {
    if !reading.on_ac_power {
        ThermalAction::SuspendGpuToD3Cold
    } else if reading.cpu_temp_c >= 82.0 || reading.gpu_temp_c >= 82.0 {
        ThermalAction::ThrottleBackground
    } else {
        ThermalAction::FullPerformance
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_split_tiger_lake_smt_topology() {
        // i7-11800H style: physical core 0 shares SMT sibling 8, core 1 shares 9, etc.
        let entries = [
            "0,8", "1,9", "2,10", "3,11", "4,12", "5,13", "6,14", "7,15",
            "0,8", "1,9", "2,10", "3,11", "4,12", "5,13", "6,14", "7,15",
        ];
        assert_eq!(parse_core_cpus_list(&entries), vec![0, 1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn parses_interleaved_smt_topology() {
        let entries = ["0-1", "2-3", "4-5", "6-7", "8-9", "10-11", "12-13", "14-15"];
        assert_eq!(parse_core_cpus_list(&entries), vec![0, 2, 4, 6, 8, 10, 12, 14]);
    }

    #[test]
    fn enforces_external_monitor_vram_cap_and_blocks_d3cold() {
        let profile = compute_profile(&HardwareProbeInput {
            total_ram_mb: 16_384,
            uma_carveout_mb: 0,
            discrete_vram_mb: Some(6_144),
            physical_core_ids: vec![0, 1, 2, 3, 4, 5, 6, 7],
            external_dgpu_display: true,
            on_ac_power: false,
        });
        assert_eq!(profile.topology, MemoryTopology::DiscreteVram);
        assert_eq!(profile.vram_cap_mb, 4_800);
        assert!(!profile.d3cold_eligible);
        assert!(!profile.allow_30b_moe);
        assert_eq!(profile.cpu_router_cores, vec![0, 1, 2, 3]);
        assert_eq!(profile.voice_cores, vec![4, 5]);
    }

    #[test]
    fn enables_d3cold_only_on_battery_without_external_dgpu_display() {
        let profile = compute_profile(&HardwareProbeInput {
            total_ram_mb: 16_384,
            uma_carveout_mb: 0,
            discrete_vram_mb: Some(6_144),
            physical_core_ids: vec![0, 1, 2, 3, 4, 5, 6, 7],
            external_dgpu_display: false,
            on_ac_power: false,
        });
        assert_eq!(profile.vram_cap_mb, 5_300);
        assert!(profile.d3cold_eligible);
    }

    #[test]
    fn enforces_tier0_safe_floor_and_unified_mem_cap() {
        let tier0 = compute_profile(&HardwareProbeInput {
            total_ram_mb: 6_144,
            uma_carveout_mb: 0,
            discrete_vram_mb: None,
            physical_core_ids: vec![0, 1, 2, 3],
            external_dgpu_display: false,
            on_ac_power: true,
        });
        assert_eq!(tier0.topology, MemoryTopology::Tier0SafeFloor);
        assert_eq!(tier0.vram_cap_mb, 0);

        let apu = compute_profile(&HardwareProbeInput {
            total_ram_mb: 32_768,
            uma_carveout_mb: 2_048,
            discrete_vram_mb: None,
            physical_core_ids: vec![0, 1, 2, 3, 4, 5, 6, 7],
            external_dgpu_display: false,
            on_ac_power: true,
        });
        assert_eq!(apu.topology, MemoryTopology::UnifiedMem);
        assert_eq!(apu.vram_cap_mb, (30_720 * 45) / 100);
        assert!(apu.allow_30b_moe);
    }

    #[test]
    fn renders_presets_without_invalid_30b_on_16gb() {
        let profile = compute_profile(&HardwareProbeInput {
            total_ram_mb: 16_384,
            uma_carveout_mb: 0,
            discrete_vram_mb: Some(6_144),
            physical_core_ids: vec![0, 1, 2, 3, 4, 5, 6, 7],
            external_dgpu_display: false,
            on_ac_power: true,
        });
        let gpu_ini = render_gpu_preset_ini(&profile);
        assert!(gpu_ini.contains("Qwen3.5-9B-IQ3_XS.gguf"));
        assert!(!gpu_ini.contains("[moe-research]"));
        assert!(!gpu_ini.contains("gemma-4-E4B"));
    }

    #[test]
    fn voice_and_router_cores_are_disjoint_and_exclude_smt() {
        let tiger_lake_entries = [
            "0,8", "1,9", "2,10", "3,11", "4,12", "5,13", "6,14", "7,15",
        ];
        let profile = compute_profile(&HardwareProbeInput {
            total_ram_mb: 16_384,
            uma_carveout_mb: 0,
            discrete_vram_mb: Some(6_144),
            physical_core_ids: parse_core_cpus_list(&tiger_lake_entries),
            external_dgpu_display: false,
            on_ac_power: true,
        });
        for c in &profile.voice_cores {
            assert!(!profile.cpu_router_cores.contains(c), "voice overlaps router core {c}");
            assert!(*c < 8, "voice core {c} landed on SMT sibling");
        }
        assert_eq!(render_voice_affinity_dropin(&profile.voice_cores), "[Service]\nCPUAffinity=4,5\n");
    }

    #[test]
    fn parses_psi_memory_and_evaluates_eviction_thresholds() {
        let sample = "some avg10=18.50 avg60=10.00 avg300=4.00 total=12345\nfull avg10=1.20 avg60=0.50 avg300=0.10 total=678\n";
        let reading = parse_psi_memory(sample).expect("valid PSI sample");
        assert!((reading.some_avg10 - 18.5).abs() < 0.01);
        assert!((reading.full_avg10 - 1.2).abs() < 0.01);
        assert_eq!(evaluate_memory_pressure(&reading), MemoryPressureAction::EvictIdleCpuModel);

        assert_eq!(
            evaluate_memory_pressure(&PsiMemoryReading { some_avg10: 4.0, full_avg10: 0.0 }),
            MemoryPressureAction::Normal
        );
        assert_eq!(
            evaluate_memory_pressure(&PsiMemoryReading { some_avg10: 10.0, full_avg10: 5.5 }),
            MemoryPressureAction::EvictAllAiModels
        );
        assert_eq!(
            evaluate_memory_pressure(&PsiMemoryReading { some_avg10: 36.0, full_avg10: 0.5 }),
            MemoryPressureAction::EvictAllAiModels
        );
        assert!(parse_psi_memory("garbage").is_none());
    }

    #[test]
    fn evaluates_thermal_and_power_governor_policy() {
        let battery = ThermalReading {
            cpu_temp_c: 55.0,
            gpu_temp_c: 48.0,
            on_ac_power: false,
        };
        assert_eq!(evaluate_thermal_policy(&battery), ThermalAction::SuspendGpuToD3Cold);
        assert_eq!(ThermalAction::SuspendGpuToD3Cold.as_str(), "SUSPEND_GPU_TO_D3COLD");

        let hot_battery = ThermalReading {
            cpu_temp_c: 90.0,
            gpu_temp_c: 88.0,
            on_ac_power: false,
        };
        assert_eq!(evaluate_thermal_policy(&hot_battery), ThermalAction::SuspendGpuToD3Cold);

        let hot_cpu = ThermalReading {
            cpu_temp_c: 82.0,
            gpu_temp_c: 65.0,
            on_ac_power: true,
        };
        assert_eq!(evaluate_thermal_policy(&hot_cpu), ThermalAction::ThrottleBackground);
        assert_eq!(ThermalAction::ThrottleBackground.as_str(), "THROTTLE_BACKGROUND");

        let hot_gpu = ThermalReading {
            cpu_temp_c: 70.0,
            gpu_temp_c: 84.5,
            on_ac_power: true,
        };
        assert_eq!(evaluate_thermal_policy(&hot_gpu), ThermalAction::ThrottleBackground);

        let cool_ac = ThermalReading {
            cpu_temp_c: 74.0,
            gpu_temp_c: 68.0,
            on_ac_power: true,
        };
        assert_eq!(evaluate_thermal_policy(&cool_ac), ThermalAction::FullPerformance);
        assert_eq!(ThermalAction::FullPerformance.as_str(), "FULL_PERFORMANCE");
    }
}
