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
    pub bar1_total_mb: Option<u64>,
    pub bar1_warning: bool,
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
    pub bar1_total_mb: Option<u64>,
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

/// Parses Linux `/sys/devices/system/cpu/cpu*/topology/core_cpus_list` entries
/// and returns secondary SMT sibling logical CPU IDs for ephemeral workers.
///
/// On non-SMT systems (such as small VMs/CI runners), falls back to secondary
/// primary CPUs (or CPU 0 if only one CPU is present) so callers never hardcode
/// topology-dependent core indices.
pub fn parse_smt_sibling_cpus(entries: &[&str]) -> Vec<usize> {
    let mut primaries = BTreeSet::new();
    let mut siblings = BTreeSet::new();

    for raw in entries {
        let mut group = BTreeSet::new();
        for part in raw.trim().split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((start_raw, end_raw)) = part.split_once('-') {
                if let (Ok(start), Ok(end)) = (
                    start_raw.trim().parse::<usize>(),
                    end_raw.trim().parse::<usize>(),
                ) {
                    if end >= start && (end - start) <= 4_096 {
                        for cpu in start..=end {
                            group.insert(cpu);
                        }
                    }
                }
            } else if let Ok(cpu) = part.parse::<usize>() {
                group.insert(cpu);
            }
        }
        let mut iter = group.into_iter();
        if let Some(primary) = iter.next() {
            primaries.insert(primary);
            for sibling in iter {
                siblings.insert(sibling);
            }
        }
    }

    if !siblings.is_empty() {
        siblings.into_iter().collect()
    } else if primaries.len() >= 2 {
        primaries.into_iter().skip(1).collect()
    } else {
        primaries.into_iter().collect()
    }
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
            bar1_total_mb: input.bar1_total_mb,
            bar1_warning: false,
        };
    }

    let (topology, total_vram_mb, vram_cap_mb) = match input.discrete_vram_mb {
        Some(vram) => {
            // Strict VRAM Spill Cliff Guard (calibrated for 6 GB class GPUs; clamps <6 GB safely).
            let cap = if vram <= 6_144 {
                let reserve = if input.external_dgpu_display {
                    1_344
                } else {
                    844
                };
                let preferred = if input.external_dgpu_display {
                    4_800
                } else {
                    5_300
                };
                preferred.min(vram.saturating_sub(reserve))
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

    // Assign disjoint physical cores while reserving physical core 0 for IRQs/compositor
    // (matches ai-core.slice AllowedCPUs= and ai-os-first-boot.sh fallback):
    // - 4 physical cores to cpu_router (or 2 if only 4-7 cores present)
    // - 2 physical cores to voice (or 1 if only 4-5 cores present)
    // - core 0 + remaining physical cores + SMT siblings stay free for UI/audio IRQs.
    let router_count = if physical_cores >= 8 { 4 } else { 2 };
    let voice_count = if physical_cores >= 6 { 2 } else { 1 };
    let start_offset = usize::from(physical_cores >= 4);
    let cpu_router_cores = input
        .physical_core_ids
        .iter()
        .skip(start_offset)
        .take(router_count)
        .copied()
        .collect();
    let voice_cores = input
        .physical_core_ids
        .iter()
        .skip(start_offset + router_count)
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
        bar1_total_mb: input.bar1_total_mb,
        bar1_warning: topology == MemoryTopology::DiscreteVram
            && matches!(input.bar1_total_mb, Some(mb) if mb <= 256),
    }
}

/// Classifies whether a `/sys/class/drm/<connector>` entry represents an external
/// display attached to a discrete GPU (excluding built-in laptop panels like `eDP-1`,
/// `LVDS-1`, `DSI-1`, and excluding Intel iGPU `0x8086` connectors when a dGPU exists).
pub fn is_external_dgpu_connector(
    connector_name: &str,
    pci_vendor_hex: Option<&str>,
    has_discrete_gpu: bool,
) -> bool {
    if !has_discrete_gpu {
        return false;
    }
    let Some((card, conn)) = connector_name.split_once('-') else {
        return false;
    };
    if !card.starts_with("card") || card.len() <= 4 || !card[4..].bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let upper = conn.to_ascii_uppercase();
    if upper.starts_with("EDP")
        || upper.starts_with("LVDS")
        || upper.starts_with("DSI")
        || upper.starts_with("VIRTUAL")
    {
        return false;
    }
    let is_external_kind = upper == "HDMI"
        || upper.starts_with("HDMI-")
        || upper == "DP"
        || upper.starts_with("DP-")
        || upper == "DVI"
        || upper.starts_with("DVI-")
        || upper == "VGA"
        || upper.starts_with("VGA-");
    if !is_external_kind {
        return false;
    }
    if let Some(vendor) = pci_vendor_hex {
        if vendor.trim().eq_ignore_ascii_case("0x8086") {
            return false;
        }
    }
    true
}

/// Scans a DRM sysfs directory (typically `/sys/class/drm`) and returns `true` if any
/// external discrete-GPU connector reports `status == "connected"`.
pub fn detect_external_drm_in_dir(drm_dir: &std::path::Path, has_discrete_gpu: bool) -> bool {
    let Ok(read_dir) = std::fs::read_dir(drm_dir) else {
        return false;
    };
    for entry in read_dir.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let vendor = std::fs::read_to_string(entry.path().join("device/vendor"))
            .ok()
            .or_else(|| {
                let (card, _) = name.split_once('-')?;
                std::fs::read_to_string(drm_dir.join(card).join("device/vendor")).ok()
            });
        if is_external_dgpu_connector(&name, vendor.as_deref(), has_discrete_gpu) {
            if let Ok(status) = std::fs::read_to_string(entry.path().join("status")) {
                if status.trim() == "connected" {
                    return true;
                }
            }
        }
    }
    false
}

/// Minimum discrete/unified VRAM cap (MB) required to run GPU router presets safely.
pub const MIN_GPU_ROUTER_VRAM_CAP_MB: u64 = 2_048;

fn daily_flow_ctx_for_profile(profile: &HardwareProfile) -> u64 {
    if profile.external_dgpu_display {
        16_384
    } else {
        24_576
    }
}

fn has_validated_gpu_preset(profile: &HardwareProfile) -> bool {
    let daily_ctx = daily_flow_ctx_for_profile(profile);
    if validate_preset_vram(
        profile, 2_600, daily_ctx, 32, 4, 256, 0.25, KvQuant::Q8_0, 4, 0,
    )
    .is_ok()
    {
        return true;
    }
    let deep_ok = if profile.external_dgpu_display && profile.total_vram_mb <= 6_144 {
        validate_preset_vram(profile, 2_600, 8_192, 32, 4, 256, 0.25, KvQuant::Q4_0, 1, 0).is_ok()
    } else {
        validate_preset_vram(profile, 4_200, 8_192, 32, 4, 256, 0.25, KvQuant::Q4_0, 1, 0).is_ok()
    };
    if deep_ok {
        return true;
    }
    if validate_preset_vram(profile, 2_600, 32_768, 32, 4, 256, 0.25, KvQuant::Q4_0, 1, 0).is_ok() {
        return true;
    }
    if validate_preset_vram(profile, 3_600, 8_192, 32, 4, 256, 0.25, KvQuant::Q8_0, 1, 0).is_ok() {
        return true;
    }
    profile.allow_30b_moe
        && validate_preset_vram(profile, 2_200, 16_384, 48, 4, 128, 1.0, KvQuant::Q4_0, 1, 0)
            .is_ok()
}

/// Returns whether `ai-gpu-router.service` should run for this profile.
pub fn gpu_router_enabled(profile: &HardwareProfile) -> bool {
    profile.topology != MemoryTopology::Tier0SafeFloor
        && profile.on_ac_power
        && profile.vram_cap_mb >= MIN_GPU_ROUTER_VRAM_CAP_MB
        && has_validated_gpu_preset(profile)
}

/// Returns whether `ai-cpu-router.service` should run for this profile.
pub fn cpu_router_enabled(profile: &HardwareProfile) -> bool {
    profile.topology != MemoryTopology::Tier0SafeFloor
}

/// Renders `/run/ai-os/gpu_preset.ini` for `llama-server` Router Mode (`:8080`, `--models-max 1`).
pub fn render_gpu_preset_ini(profile: &HardwareProfile) -> String {
    if !gpu_router_enabled(profile) {
        return "; GPU router disabled (Tier 0 safe floor, battery mode, or insufficient VRAM cap)\n"
            .to_string();
    }

    let daily_ctx = daily_flow_ctx_for_profile(profile);

    let mut out = String::new();
    out.push_str("# Generated by ai-hw-probe (AI-OS v2.4) — DO NOT EDIT MANUALLY\n");
    out.push_str(&format!(
        "# Topology: {} | VRAM Cap: {} MB | External dGPU Display: {}\n",
        profile.topology.as_str(),
        profile.vram_cap_mb,
        profile.external_dgpu_display
    ));
    out.push_str("version = 1\n\n");

    if validate_preset_vram(
        profile, 2_600, daily_ctx, 32, 4, 256, 0.25, KvQuant::Q8_0, 4, 0,
    )
    .is_ok()
    {
        out.push_str("[daily-flow]\n");
        out.push_str("model = /var/lib/ai-os/models/Qwen3.5-4B-Q4_K_M.gguf\n");
        out.push_str("n-gpu-layers = 99\n");
        out.push_str(&format!("ctx-size = {daily_ctx}\n"));
        out.push_str("cache-type-k = q8_0\n");
        out.push_str("cache-type-v = q8_0\n");
        out.push_str("flash-attn = on\n");
        out.push_str("cache-reuse = 256\n");
        out.push_str("parallel = 4\n");
        out.push_str("min-p = 0.05\n\n");
    }

    if profile.external_dgpu_display && profile.total_vram_mb <= 6_144 {
        if validate_preset_vram(
            profile, 2_600, 8_192, 32, 4, 256, 0.25, KvQuant::Q4_0, 1, 0,
        )
        .is_ok()
        {
            out.push_str("[deep-architect]\n");
            out.push_str("# External monitor cap (4,800 MB): pinned Qwen3.5-4B Q4_K_M replaces 9B\n");
            out.push_str("model = /var/lib/ai-os/models/Qwen3.5-4B-Q4_K_M.gguf\n");
            out.push_str("n-gpu-layers = 99\n");
            out.push_str("ctx-size = 8192\n");
            out.push_str("cache-type-k = q4_0\n");
            out.push_str("cache-type-v = q4_0\n");
            out.push_str("flash-attn = on\n");
            out.push_str("parallel = 1\n");
            out.push_str("min-p = 0.05\n\n");
        }
    } else if validate_preset_vram(
        profile, 4_200, 8_192, 32, 4, 256, 0.25, KvQuant::Q4_0, 1, 0,
    )
    .is_ok()
    {
        out.push_str("[deep-architect]\n");
        out.push_str("# v2.4 calibrated: UD-IQ3_XXS avoids PCIe spill & 2-bit syntax collapse on 6 GB VRAM\n");
        out.push_str("model = /var/lib/ai-os/models/Qwen3.5-9B-UD-IQ3_XXS.gguf\n");
        out.push_str("n-gpu-layers = 99\n");
        out.push_str("ctx-size = 8192\n");
        out.push_str("cache-type-k = q4_0\n");
        out.push_str("cache-type-v = q4_0\n");
        out.push_str("flash-attn = on\n");
        out.push_str("parallel = 1\n");
        out.push_str("min-p = 0.05\n");
        out.push_str("stop-timeout = 120\n\n");
    }

    if validate_preset_vram(
        profile, 2_600, 32_768, 32, 4, 256, 0.25, KvQuant::Q4_0, 1, 0,
    )
    .is_ok()
    {
        out.push_str("[long-context]\n");
        out.push_str("# 32K compressed KV-cache (q4_0) tuned for Qwen3.5 hybrid Gated DeltaNet\n");
        out.push_str("model = /var/lib/ai-os/models/Qwen3.5-4B-Q4_K_M.gguf\n");
        out.push_str("n-gpu-layers = 99\n");
        out.push_str("ctx-size = 32768\n");
        out.push_str("cache-type-k = q4_0\n");
        out.push_str("cache-type-v = q4_0\n");
        out.push_str("flash-attn = on\n");
        out.push_str("cache-reuse = 256\n");
        out.push_str("parallel = 1\n");
        out.push_str("min-p = 0.05\n\n");
    }

    if validate_preset_vram(
        profile, 3_600, 8_192, 32, 4, 256, 0.25, KvQuant::Q8_0, 1, 0,
    )
    .is_ok()
    {
        out.push_str("[vision-copilot]\n");
        out.push_str("# v2.4 calibrated: fits 4,800 MB external cap (replaces un-offloaded Gemma 4 E4B)\n");
        out.push_str("model = /var/lib/ai-os/models/Qwen3.5-4B-Q4_K_M.gguf\n");
        out.push_str("mmproj = /var/lib/ai-os/models/mmproj-F16.gguf\n");
        out.push_str("n-gpu-layers = 99\n");
        out.push_str("ctx-size = 8192\n");
        out.push_str("cache-type-k = q8_0\n");
        out.push_str("cache-type-v = q8_0\n");
        out.push_str("flash-attn = on\n");
        out.push_str("parallel = 1\n");
        out.push_str("stop-timeout = 120\n");
    }

    if profile.allow_30b_moe
        && validate_preset_vram(profile, 2_200, 16_384, 48, 4, 128, 1.0, KvQuant::Q4_0, 1, 0)
            .is_ok()
    {
        out.push_str("\n[moe-research]\n");
        out.push_str("model = /var/lib/ai-os/models/Qwen3-Coder-30B-A3B-Instruct-UD-IQ3_XXS.gguf\n");
        out.push_str("n-gpu-layers = 99\n");
        out.push_str("override-tensor = ffn_(up|down)_exps=CPU\n");
        out.push_str("ctx-size = 16384\n");
        out.push_str("cache-type-k = q4_0\n");
        out.push_str("cache-type-v = q4_0\n");
        out.push_str("flash-attn = on\n");
    }

    out
}

/// Estimates the worst-case VRAM (MB) for a rendered GPU preset slot, including model weight,
/// KV-cache at `parallel` slots, and LoRA adapter overhead. Used to enforce the VRAM Spill Cliff
/// Guard before emitting a preset that could exceed `vram_cap_mb`.
#[allow(clippy::too_many_arguments)]
pub fn estimate_preset_vram_mb(
    model_mb: u64,
    kv_ctx_tokens: u64,
    n_layers: u64,
    n_kv_heads: u64,
    head_dim: u64,
    attention_layer_ratio: f32,
    kv_quant: KvQuant,
    parallel: u64,
    lora_mb: u64,
) -> u64 {
    let kv_per_slot = estimate_kv_cache_mb(
        kv_ctx_tokens,
        n_layers,
        n_kv_heads,
        head_dim,
        attention_layer_ratio,
        kv_quant,
    );
    model_mb
        .saturating_add(kv_per_slot.saturating_mul(parallel))
        .saturating_add(lora_mb)
}

/// Validates that a rendered GPU preset stays within `vram_cap_mb`. Returns `Ok(())` when the
/// worst-case estimate fits, or `Err` with the estimated MB and cap when it would spill.
#[allow(clippy::too_many_arguments)]
pub fn validate_preset_vram(
    profile: &HardwareProfile,
    model_mb: u64,
    kv_ctx_tokens: u64,
    n_layers: u64,
    n_kv_heads: u64,
    head_dim: u64,
    attention_layer_ratio: f32,
    kv_quant: KvQuant,
    parallel: u64,
    lora_mb: u64,
) -> Result<(), String> {
    let estimated = estimate_preset_vram_mb(
        model_mb,
        kv_ctx_tokens,
        n_layers,
        n_kv_heads,
        head_dim,
        attention_layer_ratio,
        kv_quant,
        parallel,
        lora_mb,
    );
    if estimated <= profile.vram_cap_mb {
        Ok(())
    } else {
        Err(format!(
            "preset VRAM estimate {} MB exceeds cap {} MB",
            estimated, profile.vram_cap_mb
        ))
    }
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

/// Computes the sorted logical CPU IDs allowed in `ai-core.slice` by excluding
/// physical core 0 and all of its SMT siblings (reserving core 0 for IRQs and compositor).
pub fn compute_slice_allowed_cpus(entries: &[&str]) -> Vec<u32> {
    let mut cpu0_group = BTreeSet::new();
    let mut all_cpus = BTreeSet::new();

    for raw in entries {
        let mut group = BTreeSet::new();
        for part in raw.trim().split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((start_raw, end_raw)) = part.split_once('-') {
                if let (Ok(start), Ok(end)) = (
                    start_raw.trim().parse::<u32>(),
                    end_raw.trim().parse::<u32>(),
                ) {
                    if end >= start && (end - start) <= 4_096 {
                        for cpu in start..=end {
                            group.insert(cpu);
                        }
                    }
                }
            } else if let Ok(cpu) = part.parse::<u32>() {
                group.insert(cpu);
            }
        }
        if group.contains(&0) {
            cpu0_group.extend(group.iter().copied());
        }
        all_cpus.extend(group);
    }

    all_cpus
        .into_iter()
        .filter(|cpu| !cpu0_group.contains(cpu))
        .collect()
}

/// Renders a systemd `[Slice]` `AllowedCPUs=` drop-in for `ai-core.slice`.
///
/// Parses Linux `core_cpus_list` entries, excludes physical core 0 and all of
/// its SMT siblings (reserving core 0 for IRQs and the compositor), and emits
/// a dynamic `AllowedCPUs=` list. On single-core VMs, emits a comment-only
/// drop-in so the slice remains valid without failing systemd.
pub fn render_slice_topology_dropin(entries: &[&str]) -> String {
    let allowed = compute_slice_allowed_cpus(entries);

    if allowed.is_empty() {
        return "[Slice]\n# Single-core or empty topology detected; leaving AllowedCPUs unconstrained.\n"
            .to_string();
    }

    let list = format_cpu_list(&allowed);
    format!("[Slice]\nAllowedCPUs={list}\n")
}

/// Renders `/run/ai-os/hardware.json`.
pub fn render_hardware_json(profile: &HardwareProfile) -> String {
    let bar1_json = match profile.bar1_total_mb {
        Some(mb) => mb.to_string(),
        None => "null".to_string(),
    };
    format!(
        "{{\n  \"topology\": \"{}\",\n  \"total_ram_mb\": {},\n  \"uma_carveout_mb\": {},\n  \"total_vram_mb\": {},\n  \"vram_cap_mb\": {},\n  \"ram_ceiling_mb\": {},\n  \"physical_cores\": {},\n  \"cpu_router_cores\": [{}],\n  \"voice_cores\": [{}],\n  \"external_dgpu_display\": {},\n  \"on_ac_power\": {},\n  \"d3cold_eligible\": {},\n  \"allow_30b_moe\": {},\n  \"bar1_total_mb\": {},\n  \"bar1_warning\": {}\n}}\n",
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
        bar1_json,
        profile.bar1_warning,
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

/// Task difficulty tier for adaptive quantization / preset selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskDifficulty {
    Reflex,
    Standard,
    Architectural,
    LongContext,
}

impl TaskDifficulty {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "reflex" | "fast" => Some(Self::Reflex),
            "standard" | "daily" => Some(Self::Standard),
            "architectural" | "arch" | "deep" => Some(Self::Architectural),
            "long" | "long-context" | "long_context" => Some(Self::LongContext),
            _ => None,
        }
    }
}

/// Selects the optimal `llama-server` router preset without falling into 2-bit coding collapse.
pub fn select_quant_preset(profile: &HardwareProfile, difficulty: TaskDifficulty) -> &'static str {
    if profile.topology == MemoryTopology::Tier0SafeFloor || !profile.on_ac_power {
        return "battery-cpu";
    }
    match difficulty {
        TaskDifficulty::Reflex | TaskDifficulty::Standard => "daily-flow",
        TaskDifficulty::Architectural => "deep-architect",
        TaskDifficulty::LongContext => "long-context",
    }
}

/// Attention KV-cache precision format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvQuant {
    F16,
    Q8_0,
    Q4_0,
}

impl KvQuant {
    pub fn bytes_per_elem(self) -> f64 {
        match self {
            Self::F16 => 2.0,
            Self::Q8_0 => 1.0625,
            Self::Q4_0 => 0.5625,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::F16 => "f16",
            Self::Q8_0 => "q8_0",
            Self::Q4_0 => "q4_0",
        }
    }
}

/// Estimates KV-cache VRAM in MB accounting for hybrid Gated DeltaNet architectures.
/// Use `attention_layer_ratio = 0.25` for Qwen3.5 (3:1 GDN:full-attention), `1.0` for dense Transformers.
pub fn estimate_kv_cache_mb(
    ctx_tokens: u64,
    n_layers: u64,
    n_kv_heads: u64,
    head_dim: u64,
    attention_layer_ratio: f32,
    quant: KvQuant,
) -> u64 {
    let ratio = (attention_layer_ratio as f64).clamp(0.0, 1.0);
    let eff_layers = (n_layers as f64) * ratio;
    // 2 tensors per attention layer (K + V).
    let total_bytes =
        2.0 * eff_layers * (ctx_tokens as f64) * (n_kv_heads as f64) * (head_dim as f64) * quant.bytes_per_elem();
    (total_bytes / (1024.0 * 1024.0)).ceil() as u64
}

/// Read the flat numeric fields of one shipped scenario. The compiled Qwen
/// geometry is a lower bound, even if an old installed manifest says 128.
pub fn preset_kv_32k_mb(preset: &str, manifest: &str) -> u64 {
    let id = match preset {
        "battery-cpu" => return 0, // No GPU KV reservation for CPU inference.
        "deep-architect" => "scenario-2-deep-architect",
        _ => "scenario-1-daily-flow",
    };
    let floor = estimate_kv_cache_mb(32_768, 32, 4, 256, 0.25, KvQuant::Q4_0);
    let geometry = manifest.split('{').find_map(|part| {
        let (object, _) = part.split_once('}')?;
        let field = |key: &str| {
            object.split(',').find_map(|pair| {
                let (name, value) = pair.split_once(':')?;
                (name.trim() == key).then(|| value.trim())
            })
        };
        if field("\"id\"")?.strip_prefix('"')?.strip_suffix('"')? != id {
            return None;
        }
        let layers = field("\"n_layers\"")?.parse::<u32>().ok()?;
        let heads = field("\"n_kv_heads\"")?.parse::<u32>().ok()?;
        let dim = field("\"head_dim\"")?.parse::<u32>().ok()?;
        let ratio = field("\"attn_ratio\"")?.parse::<f32>().ok()?;
        if !(0.0 < ratio && ratio <= 1.0) {
            return None;
        }
        Some(estimate_kv_cache_mb(
            32_768, layers.into(), heads.into(), dim.into(), ratio, KvQuant::Q4_0,
        ))
    });
    geometry.unwrap_or(floor).max(floor)
}

#[test]
fn preset_geometry_respects_runtime_manifest_and_qwen_floor() {
    let manifest = include_str!("../../../benchmarks/models.manifest.json");
    let floor = estimate_kv_cache_mb(32_768, 32, 4, 256, 0.25, KvQuant::Q4_0);
    assert_eq!(preset_kv_32k_mb("daily-flow", ""), floor);
    assert_eq!(preset_kv_32k_mb("battery-cpu", manifest), 0);
    let larger = manifest.replacen("\"head_dim\": 256", "\"head_dim\": 512", 1);
    assert_eq!(preset_kv_32k_mb("daily-flow", &larger), floor * 2);
    assert_eq!(preset_kv_32k_mb("long-context", &larger), floor * 2);
    assert_eq!(preset_kv_32k_mb("deep-architect", &larger), floor);
    let stale = manifest.replace("\"head_dim\": 256", "\"head_dim\": 128");
    assert_eq!(preset_kv_32k_mb("deep-architect", &stale), floor);
}

/// Shared inference plan emitted by both `ai-ctl plan-inference` and the
/// daemon's `SelectInferencePlan` RPC. Keeping geometry, KV estimation, LoRA,
/// speculative mode and offload advisory in one place prevents surface drift.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InferencePlan {
    pub preset: &'static str,
    pub model_est_mb: u64,
    pub kv_32k_q4_mb: u64,
    pub margin_mb: u64,
    pub lora: Option<&'static LoraAdapterSpec>,
    pub spec_mode: SpeculativeMode,
    pub offload: OffloadEstimate,
}

/// Computes the advisory inference plan for a hardware profile and task.
///
/// `manifest` is the raw `models.manifest.json` text; an empty or stale
/// manifest falls back to the compiled Qwen 256-dimension KV floor.
pub fn plan_inference(
    profile: &HardwareProfile,
    difficulty: TaskDifficulty,
    context_hint: &str,
    external_dgpu_display: bool,
    manifest: &str,
) -> InferencePlan {
    let preset = select_quant_preset(profile, difficulty);
    let model_est_mb = match preset {
        "deep-architect" => if external_dgpu_display { 4_200 } else { 3_700 },
        "battery-cpu" => 0,
        _ => 2_600,
    };
    let kv_32k_q4_mb = preset_kv_32k_mb(preset, manifest);
    let margin_mb = profile
        .vram_cap_mb
        .saturating_sub(model_est_mb)
        .saturating_sub(kv_32k_q4_mb);
    let lora = select_lora_for_context(context_hint, margin_mb);
    let spec_mode = select_speculative_mode(preset == "daily-flow", None, margin_mb, false);
    let offload = estimate_offload_advisory(model_est_mb, kv_32k_q4_mb, profile.vram_cap_mb, 34.0);
    InferencePlan {
        preset,
        model_est_mb,
        kv_32k_q4_mb,
        margin_mb,
        lora,
        spec_mode,
        offload,
    }
}

#[test]
fn shared_inference_plan_uses_manifest_kv_geometry_and_battery_zero() {
    let manifest = include_str!("../../../benchmarks/models.manifest.json");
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
        bar1_total_mb: None,
    });
    let daily = plan_inference(&profile, TaskDifficulty::Standard, "", false, manifest);
    assert_eq!(daily.preset, "daily-flow");
    assert_eq!(daily.kv_32k_q4_mb, 288);
    assert_eq!(daily.margin_mb, profile.vram_cap_mb - daily.model_est_mb - 288);
    let larger = manifest.replacen("\"head_dim\": 256", "\"head_dim\": 512", 1);
    let daily_larger = plan_inference(&profile, TaskDifficulty::Standard, "", false, &larger);
    assert_eq!(daily_larger.kv_32k_q4_mb, 576);
    let mut battery_profile = profile;
    battery_profile.on_ac_power = false;
    let battery = plan_inference(&battery_profile, TaskDifficulty::LongContext, "rust cargo", false, "");
    assert_eq!(battery.preset, "battery-cpu");
    assert_eq!(battery.kv_32k_q4_mb, 0);
    assert_eq!(battery.model_est_mb, 0);
}

/// Bandwidth-reality-checked estimate for VRAM residency vs DDR4 spill on `batch=1` decode.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OffloadEstimate {
    pub fits_in_vram: bool,
    pub spill_mb: u64,
    pub estimated_batch1_tok_s: f32,
    pub advisory: &'static str,
}

/// Models why large `batch=1` PCIe/DDR4 layer streaming is memory-bandwidth bound on laptops.
pub fn estimate_offload_advisory(
    model_mb: u64,
    kv_mb: u64,
    vram_cap_mb: u64,
    ddr_gb_s: f32,
) -> OffloadEstimate {
    let total_mb = model_mb.saturating_add(kv_mb);
    if total_mb <= vram_cap_mb {
        let gddr_gb_s = 336.0_f32;
        let model_gb = (model_mb.max(1) as f32) / 1024.0;
        let est = (gddr_gb_s * 0.72) / model_gb;
        return OffloadEstimate {
            fits_in_vram: true,
            spill_mb: 0,
            estimated_batch1_tok_s: est.min(250.0),
            advisory: "VRAM_RESIDENT",
        };
    }
    let spill_mb = total_mb - vram_cap_mb;
    let spill_gb = (spill_mb as f32) / 1024.0;
    let bw = ddr_gb_s.max(1.0);
    // Conservative DDR4-bound estimate accounting for PCIe/sync overhead.
    let est = (bw * 0.75) / spill_gb;
    let advisory = if spill_mb <= 1024 && est >= 10.0 {
        "PREFILL_ONLY_SPILL"
    } else {
        "DENY_SEVERE_BANDWIDTH_CLIFF"
    };
    OffloadEstimate {
        fits_in_vram: false,
        spill_mb,
        estimated_batch1_tok_s: est,
        advisory,
    }
}

/// Pre-staged domain LoRA adapter metadata for `< 15 ms` hot-swapping via `POST /lora-adapters`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoraAdapterSpec {
    pub id: u32,
    pub name: &'static str,
    pub vram_mb: u64,
    pub triggers: &'static [&'static str],
}

pub const MAX_LORA_VRAM_MB: u64 = 256;

pub const BUILTIN_LORA_ADAPTERS: &[LoraAdapterSpec] = &[
    LoraAdapterSpec {
        id: 0,
        name: "rust-systems",
        vram_mb: 64,
        triggers: &["rust", "cargo", ".rs", "borrow"],
    },
    LoraAdapterSpec {
        id: 1,
        name: "linux-ebpf-ops",
        vram_mb: 64,
        triggers: &["ebpf", "bpf", "systemd", "kernel", "bootc"],
    },
    LoraAdapterSpec {
        id: 2,
        name: "bash-security",
        vram_mb: 48,
        triggers: &["bash", "shell", ".sh", "nftables", "seccomp"],
    },
    LoraAdapterSpec {
        id: 3,
        name: "sql-analytics",
        vram_mb: 48,
        triggers: &["sql", "sqlite", ".sql", "fts5"],
    },
];

/// Selects a domain LoRA adapter strictly within `min(vram_margin_mb, MAX_LORA_VRAM_MB)`.
pub fn select_lora_for_context(
    context_hint: &str,
    vram_margin_mb: u64,
) -> Option<&'static LoraAdapterSpec> {
    let lower = context_hint.to_ascii_lowercase();
    let cap = vram_margin_mb.min(MAX_LORA_VRAM_MB);
    BUILTIN_LORA_ADAPTERS
        .iter()
        .find(|a| a.vram_mb <= cap && a.triggers.iter().any(|t| lower.contains(t)))
}

/// Speculative decoding strategy honoring Qwen3.5 Gated DeltaNet rollback safety.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpeculativeMode {
    NativeMtp,
    Eagle3Head,
    NgramSimple,
    Disabled,
}

impl SpeculativeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NativeMtp => "draft-mtp",
            Self::Eagle3Head => "draft-eagle3",
            Self::NgramSimple => "ngram-simple",
            Self::Disabled => "disabled",
        }
    }
}

/// Picks speculative decoding mode: `NativeMtp` -> `Eagle3Head` -> `NgramSimple` (if GDN-safe).
pub fn select_speculative_mode(
    has_mtp: bool,
    eagle_head_mb: Option<u64>,
    vram_margin_mb: u64,
    gdn_verified: bool,
) -> SpeculativeMode {
    if has_mtp {
        SpeculativeMode::NativeMtp
    } else if let Some(head_mb) = eagle_head_mb {
        if head_mb <= vram_margin_mb {
            SpeculativeMode::Eagle3Head
        } else if gdn_verified {
            SpeculativeMode::NgramSimple
        } else {
            SpeculativeMode::Disabled
        }
    } else if gdn_verified {
        SpeculativeMode::NgramSimple
    } else {
        SpeculativeMode::Disabled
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
            bar1_total_mb: None,
        });
        assert_eq!(profile.topology, MemoryTopology::DiscreteVram);
        assert_eq!(profile.vram_cap_mb, 4_800);
        assert!(!profile.d3cold_eligible);
        assert!(!profile.allow_30b_moe);
        assert_eq!(profile.cpu_router_cores, vec![1, 2, 3, 4]);
        assert_eq!(profile.voice_cores, vec![5, 6]);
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
            bar1_total_mb: None,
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
            bar1_total_mb: None,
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
            bar1_total_mb: None,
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
            bar1_total_mb: None,
        });
        let gpu_ini = render_gpu_preset_ini(&profile);
        assert!(gpu_ini.contains("Qwen3.5-9B-UD-IQ3_XXS.gguf"));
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
            bar1_total_mb: None,
        });
        for c in &profile.voice_cores {
            assert!(!profile.cpu_router_cores.contains(c), "voice overlaps router core {c}");
            assert!(*c < 8, "voice core {c} landed on SMT sibling");
        }
        assert_eq!(render_voice_affinity_dropin(&profile.voice_cores), "[Service]\nCPUAffinity=5,6\n");
    }

    #[test]
    fn clamps_small_discrete_vram_and_excludes_core0_on_4core() {
        let gpu_4gb = compute_profile(&HardwareProbeInput {
            total_ram_mb: 16_384,
            uma_carveout_mb: 0,
            discrete_vram_mb: Some(4_096),
            physical_core_ids: vec![0, 1, 2, 3],
            external_dgpu_display: false,
            on_ac_power: true,
            bar1_total_mb: None,
        });
        assert_eq!(gpu_4gb.vram_cap_mb, 3_252);
        assert_eq!(gpu_4gb.cpu_router_cores, vec![1, 2]);
        assert_eq!(gpu_4gb.voice_cores, vec![3]);
        assert!(!gpu_4gb.cpu_router_cores.contains(&0));

        // 4 GB discrete GPU (3,252 MB cap) omits 9B [deep-architect] preset.
        let ini_4gb = render_gpu_preset_ini(&gpu_4gb);
        assert!(!ini_4gb.contains("Qwen3.5-9B-UD-IQ3_XXS.gguf"));
    }

    #[test]
    fn zero_vram_cap_disables_gpu_router_and_no_gpu_layers_emitted() {
        let low_vram = compute_profile(&HardwareProbeInput {
            total_ram_mb: 8_192,
            uma_carveout_mb: 0,
            discrete_vram_mb: Some(1_024),
            physical_core_ids: vec![0, 1, 2, 3],
            external_dgpu_display: true,
            on_ac_power: true,
            bar1_total_mb: None,
        });
        assert_eq!(low_vram.vram_cap_mb, 0);
        assert!(!gpu_router_enabled(&low_vram));
        assert!(cpu_router_enabled(&low_vram));
        let ini = render_gpu_preset_ini(&low_vram);
        assert!(!ini.contains("n-gpu-layers = 99"));
        assert!(ini.contains("disabled"));
    }

    #[test]
    fn classifies_external_dgpu_connectors_excluding_edp_and_igpu() {
        assert!(!is_external_dgpu_connector("card0-eDP-1", Some("0x10de"), true));
        assert!(!is_external_dgpu_connector("card1-eDP-1", Some("0x8086"), true));
        assert!(!is_external_dgpu_connector("card0-LVDS-1", Some("0x10de"), true));
        assert!(!is_external_dgpu_connector("card0-HDMI-A-1", Some("0x8086"), true));
        assert!(is_external_dgpu_connector("card1-HDMI-A-1", Some("0x10de"), true));
        assert!(is_external_dgpu_connector("card1-DP-1", Some("0x10de"), true));
        assert!(!is_external_dgpu_connector("card0-HDMI-A-1", Some("0x8086"), false));
        assert!(!is_external_dgpu_connector("card1-DP-1", Some("0x10de"), false));
        assert!(!is_external_dgpu_connector("renderD128", Some("0x10de"), true));
    }

    #[test]
    fn low_positive_vram_cap_with_no_surviving_presets_disables_gpu_router() {
        // 3,044 - 844 reserve = 2,200 MB cap (>= 2,048 MB threshold, yet below every 2,600+ MB model).
        let profile = compute_profile(&HardwareProbeInput {
            total_ram_mb: 16_384,
            uma_carveout_mb: 0,
            discrete_vram_mb: Some(3_044),
            physical_core_ids: vec![0, 1, 2, 3],
            external_dgpu_display: false,
            on_ac_power: true,
            bar1_total_mb: None,
        });
        assert_eq!(profile.vram_cap_mb, 2_200);
        assert!(!gpu_router_enabled(&profile));
        let ini = render_gpu_preset_ini(&profile);
        assert!(!ini.contains('['), "expected comment-only disabled preset, got: {ini}");
    }

    #[test]
    fn detect_external_drm_in_dir_matches_missing_integrated_and_hybrid_fixtures() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ai-os-drm-fixture-{}-{nonce:x}",
            std::process::id()
        ));
        let edp = dir.join("card0-eDP-1");
        let igpu_hdmi = dir.join("card0-HDMI-A-1");
        let dgpu_dp = dir.join("card1-DP-1");
        std::fs::create_dir_all(edp.join("device")).expect("edp dir");
        std::fs::create_dir_all(igpu_hdmi.join("device")).expect("igpu hdmi dir");
        std::fs::create_dir_all(dgpu_dp.join("device")).expect("dgpu dp dir");
        std::fs::write(edp.join("device/vendor"), "0x8086\n").expect("edp vendor");
        std::fs::write(edp.join("status"), "connected\n").expect("edp status");
        std::fs::write(igpu_hdmi.join("device/vendor"), "0x8086\n").expect("hdmi vendor");
        std::fs::write(igpu_hdmi.join("status"), "connected\n").expect("hdmi status");
        std::fs::write(dgpu_dp.join("device/vendor"), "0x10de\n").expect("dp vendor");
        std::fs::write(dgpu_dp.join("status"), "disconnected\n").expect("dp status");

        // Hybrid system (dGPU present): Intel HDMI does NOT count as external dGPU display.
        assert!(!detect_external_drm_in_dir(&dir, true));
        // Integrated-only / unknown dGPU ownership: Intel HDMI MUST return false.
        assert!(!detect_external_drm_in_dir(&dir, false));
        // Connecting dGPU DP activates external dGPU display only when dGPU ownership is confirmed.
        std::fs::write(dgpu_dp.join("status"), "connected\n").expect("dp connected");
        assert!(detect_external_drm_in_dir(&dir, true));
        assert!(!detect_external_drm_in_dir(&dir, false));

        let _ = std::fs::remove_dir_all(&dir);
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

    #[test]
    fn adaptive_quant_kv_lora_offload_and_speculative_policies() {
        let ac_internal = compute_profile(&HardwareProbeInput {
            total_ram_mb: 16_384,
            uma_carveout_mb: 0,
            discrete_vram_mb: Some(6_144),
            physical_core_ids: vec![0, 1, 2, 3, 4, 5, 6, 7],
            external_dgpu_display: false,
            on_ac_power: true,
            bar1_total_mb: None,
        });
        assert_eq!(select_quant_preset(&ac_internal, TaskDifficulty::Standard), "daily-flow");
        assert_eq!(select_quant_preset(&ac_internal, TaskDifficulty::Architectural), "deep-architect");
        assert_eq!(select_quant_preset(&ac_internal, TaskDifficulty::LongContext), "long-context");

        let ini = render_gpu_preset_ini(&ac_internal);
        assert!(ini.contains("version = 1"));
        assert!(ini.contains("parallel = 4"));
        assert!(ini.contains("[long-context]"));
        assert!(ini.contains("ctx-size = 32768"));
        assert!(ini.contains("min-p = 0.05"));

        // Hybrid Gated DeltaNet (0.25 attention ratio) q4_0 << dense f16 KV cache.
        let kv_gdn_q4 = estimate_kv_cache_mb(32_768, 32, 4, 128, 0.25, KvQuant::Q4_0);
        let kv_dense_f16 = estimate_kv_cache_mb(32_768, 32, 4, 128, 1.0, KvQuant::F16);
        assert!(kv_gdn_q4 < 512, "expected 32K GDN q4_0 KV < 512 MB, got {kv_gdn_q4}");
        assert!(kv_gdn_q4 * 10 < kv_dense_f16);

        // Offload advisory warns against severe 14B Q4_K_M DDR4 spill.
        let resident = estimate_offload_advisory(2_600, 300, 5_300, 34.0);
        assert!(resident.fits_in_vram);
        assert_eq!(resident.advisory, "VRAM_RESIDENT");

        let cliff = estimate_offload_advisory(9_500, 400, 5_300, 34.0);
        assert!(!cliff.fits_in_vram);
        assert_eq!(cliff.advisory, "DENY_SEVERE_BANDWIDTH_CLIFF");
        assert!(cliff.estimated_batch1_tok_s < 10.0);

        // LoRA selection honors context trigger and 256 MB / margin cap.
        let rust_lora = select_lora_for_context("editing crates/ai-osd/src/main.rs", 512);
        assert_eq!(rust_lora.map(|a| a.name), Some("rust-systems"));
        assert!(select_lora_for_context("editing main.rs", 32).is_none());

        // Speculative mode prioritizes NativeMtp -> Eagle3Head -> NgramSimple (only if GDN-safe).
        assert_eq!(select_speculative_mode(true, Some(40), 500, false), SpeculativeMode::NativeMtp);
        assert_eq!(select_speculative_mode(false, Some(40), 500, false), SpeculativeMode::Eagle3Head);
        assert_eq!(select_speculative_mode(false, Some(900), 500, false), SpeculativeMode::Disabled);
        assert_eq!(select_speculative_mode(false, None, 500, true), SpeculativeMode::NgramSimple);
    }

    #[test]
    fn preset_vram_validation_fits_within_cap() {
        let profile = compute_profile(&HardwareProbeInput {
            total_ram_mb: 16_384,
            uma_carveout_mb: 0,
            discrete_vram_mb: Some(6_144),
            physical_core_ids: vec![0, 1, 2, 3, 4, 5, 6, 7],
            external_dgpu_display: false,
            on_ac_power: true,
            bar1_total_mb: None,
        });
        // Qwen3.5-4B Q4_K_M (~2600 MB), 32K ctx GDN q4_0 KV, parallel=4, no LoRA.
        let result = validate_preset_vram(
            &profile,
            2_600,
            32_768,
            32,
            4,
            128,
            0.25,
            KvQuant::Q4_0,
            4,
            0,
        );
        assert!(result.is_ok(), "preset must fit within 5,300 MB cap: {result:?}");
    }

    #[test]
    fn preset_vram_validation_rejects_over_cap() {
        let profile = compute_profile(&HardwareProbeInput {
            total_ram_mb: 16_384,
            uma_carveout_mb: 0,
            discrete_vram_mb: Some(6_144),
            physical_core_ids: vec![0, 1, 2, 3, 4, 5, 6, 7],
            external_dgpu_display: false,
            on_ac_power: true,
            bar1_total_mb: None,
        });
        // 14B model + large q8_0 KV at parallel=4 should exceed 5,300 MB cap.
        let result = validate_preset_vram(
            &profile,
            9_500,
            32_768,
            40,
            8,
            128,
            1.0,
            KvQuant::Q8_0,
            4,
            0,
        );
        assert!(result.is_err(), "preset must be rejected when over cap: {result:?}");
        assert!(result.unwrap_err().contains("exceeds cap"));
    }

    #[test]
    fn estimate_preset_vram_includes_lora_overhead() {
        let base = estimate_preset_vram_mb(2_600, 8_192, 32, 4, 128, 0.25, KvQuant::Q4_0, 1, 0);
        let with_lora = estimate_preset_vram_mb(2_600, 8_192, 32, 4, 128, 0.25, KvQuant::Q4_0, 1, 64);
        assert_eq!(with_lora, base.saturating_add(64));
    }

    #[test]
    fn parse_smt_sibling_cpus_handles_split_interleaved_and_non_smt() {
        let tiger_lake = ["0,8", "1,9", "2,10", "3,11", "4,12", "5,13", "6,14", "7,15"];
        assert_eq!(
            parse_smt_sibling_cpus(&tiger_lake),
            vec![8, 9, 10, 11, 12, 13, 14, 15]
        );
        let interleaved = ["0-1", "2-3"];
        assert_eq!(parse_smt_sibling_cpus(&interleaved), vec![1, 3]);
        assert_eq!(parse_smt_sibling_cpus(&["0", "1"]), vec![1]);
        assert_eq!(parse_smt_sibling_cpus(&["0"]), vec![0]);
        assert!(parse_smt_sibling_cpus(&[]).is_empty());
    }

    #[test]
    fn render_slice_topology_dropin_excludes_core0_and_handles_single_core() {
        let tiger_lake = ["0,8", "1,9", "2,10", "3,11", "4,12", "5,13", "6,14", "7,15"];
        assert_eq!(
            render_slice_topology_dropin(&tiger_lake),
            "[Slice]\nAllowedCPUs=1,2,3,4,5,6,7,9,10,11,12,13,14,15\n"
        );
        let interleaved = ["0-1", "2-3", "4-5", "6-7"];
        assert_eq!(
            render_slice_topology_dropin(&interleaved),
            "[Slice]\nAllowedCPUs=2,3,4,5,6,7\n"
        );
        let single_core = render_slice_topology_dropin(&["0"]);
        assert!(single_core.starts_with("[Slice]\n# Single-core"));
        assert!(!single_core.contains("AllowedCPUs="));
    }

    #[test]
    fn bar1_warning_flags_small_bar1_on_discrete_gpu_and_renders_json() {
        let small = compute_profile(&HardwareProbeInput {
            total_ram_mb: 16_384,
            uma_carveout_mb: 0,
            discrete_vram_mb: Some(6_144),
            physical_core_ids: vec![0, 1, 2, 3, 4, 5, 6, 7],
            external_dgpu_display: false,
            on_ac_power: true,
            bar1_total_mb: Some(256),
        });
        assert!(small.bar1_warning);
        let small_json = render_hardware_json(&small);
        assert!(small_json.contains("\"bar1_total_mb\": 256"));
        assert!(small_json.contains("\"bar1_warning\": true"));

        let rebar = compute_profile(&HardwareProbeInput {
            total_ram_mb: 16_384,
            uma_carveout_mb: 0,
            discrete_vram_mb: Some(6_144),
            physical_core_ids: vec![0, 1, 2, 3, 4, 5, 6, 7],
            external_dgpu_display: false,
            on_ac_power: true,
            bar1_total_mb: Some(8_192),
        });
        assert!(!rebar.bar1_warning);
        let rebar_json = render_hardware_json(&rebar);
        assert!(rebar_json.contains("\"bar1_total_mb\": 8192"));
        assert!(rebar_json.contains("\"bar1_warning\": false"));

        let unknown = compute_profile(&HardwareProbeInput {
            total_ram_mb: 16_384,
            uma_carveout_mb: 0,
            discrete_vram_mb: Some(6_144),
            physical_core_ids: vec![0, 1, 2, 3, 4, 5, 6, 7],
            external_dgpu_display: false,
            on_ac_power: true,
            bar1_total_mb: None,
        });
        assert!(!unknown.bar1_warning);
        let unknown_json = render_hardware_json(&unknown);
        assert!(unknown_json.contains("\"bar1_total_mb\": null"));
        assert!(unknown_json.contains("\"bar1_warning\": false"));
    }
}
