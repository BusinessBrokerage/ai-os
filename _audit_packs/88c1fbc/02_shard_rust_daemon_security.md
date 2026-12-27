<!-- STATIC_CACHE_PREFIX_START -->
# AI-OS Audit Protocol (Shared Static Prefix)

## Role & Tier-0 Sieve
- Assume formatting, syntax, Clippy, Ruff, ShellCheck, CodeQL, and DeepSource already passed.
- Report **ONLY** real logic bugs, boot/race/lockout hazards, security flaws, contract mismatches, or plan contradictions.
- Do **NOT** report `ghost` (unimplemented roadmap) features as bugs: Phase 3 `kernel-ai/` eBPF-LSM, Creator Catalog Engine, Hyprland/Quickshell `dnf5` packaging, `ai-voice.service`, and legacy `bootc-image-builder --type iso` are intentionally absent.
- Product B (`studio/` `:3000`, `tools/`) is never packaged inside `os/Containerfile`; `tools/ai_forge/webapp.py` (`:8795`) is `leftover`.

## Hard Invariants
PRIMARY_HARDWARE: Intel i7-11800H (8C/16T, AVX2/FMA/F16C portable build) | NVIDIA RTX 3060 Laptop (6,144 MB GDDR6, sm_86, nvidia-open) | 16 GB DDR4-3200 | NVMe
SECONDARY_TOPOLOGY: UNIFIED_MEM APUs (GPU cap <= 45% usable RAM after UMA carve-out)
TIER_0_SAFE_FLOOR: RAM < 8,192 MB OR physical_cores < 4 -> autonomous AI daemons suspended
- KERNEL: Stock ublue-os/bazzite-nvidia-open kernel ONLY in v3.0 production (sched_ext scx_lavd, MGLRU, Landlock, SELinux, composefs). DO NOT introduce cache_ext (v6.6.8 fork) or out-of-tree gpu_ext patches into production.
- VRAM_CAP_INTERNAL_DISPLAY_MB: 5300 (6 GB dGPU)
- VRAM_CAP_EXTERNAL_DISPLAY_MB: 4800 (6 GB dGPU when HDMI/DP scanout attached to dGPU)
- RAM_CEILING_16GB_HOST_MB: 13500 (desktop + AI combined peak)
- GAMING_VRAM_YIELD: POST http://127.0.0.1:8080/models/unload (500ms timeout -> systemctl stop ai-gpu-router.service). Verify 0 MB AI VRAM. NEVER claim 312us VRAM eviction.
- D3COLD_RULE: d3cold_eligible = (!on_ac_power) && (!external_dgpu_display_connected). External monitors wired to dGPU prevent D3cold.
- CPU_AFFINITY: Always parse /sys/devices/system/cpu/cpu*/topology/core_cpus_list dynamically. NEVER hardcode 0,2,4,6 or 8,10 (Tiger Lake often splits SMT siblings as 0,8 / 1,9).
- TAINT_SECURITY: Deterministic privilege drop in ai-osd-core IntentGate. Any TAINTED_EXTERNAL input in context forces RequireHumanApproval on all mutating/privileged intents.
- INTENT_ABI: Strict allowlisted verbs + alphanumeric/safe target validation only. NO raw shell command passthrough from LLMs.
- CIRCUIT_BREAKER: 3 consecutive failures lock autonomous execution until human reset.
- MUTABLE_STATE_ROOT: /var/lib/ai-os/{models,skills,memory} (NEVER /opt/ai-os/ on immutable bootc root).
- EVIDENCE_RULE: Deterministic local runs/logs are NOT Linux/VM/bare-metal proof. Mark Linux kernel/VM/boot items BLOCKED and human approvals AWAITING_HUMAN; never fabricate receipts.
- PRODUCT_SURFACES: studio/ (:3000) is the sole dashboard; tools/ai_forge/webapp.py (:8795) is legacy headless API porcelain and is never packaged in os/Containerfile. tools/studio_mcp.py defaults to Studio :3000 with strict loopback allowlist (:3000/:8795).
- RPC_FRAMING: ai-osd uses newline-delimited JSON-RPC over /run/ai-os/ai-osd.sock; do not silently switch to Varlink NUL-terminated framing; preserve SDK compatibility and frame regression tests.
- SIGNING: Keep keyless OIDC Cosign in ci-bootc.yml; never commit cosign.key or use unencrypted long-lived signing keys or unsigned initial production rebases. Pin known-good deployments; promotion/rollback requires named human approval.

## Strict Output Contract (<= 800 output tokens; zero prose essays)
Emit **one JSON object per line (JSONL)** for each finding using exact real 1-based line numbers shown before `|`:
```jsonl
{"shard":"01","severity":"P0","file":"relative/path.rs","line":42,"title":"short bug title","proof":"exact mechanism citing line","minimal_diff":"concrete fix","hits":["other/file"]}
```
If zero real defects exist in this shard, emit exactly: `NO_FINDINGS`
<!-- STATIC_CACHE_PREFIX_END -->

# Audit Shard 02: `02_shard_rust_daemon_security`
- **Scope:** ai-osd daemon + security/RPC/intent/sandbox/hardware core modules
- **File Count:** 13
- **Rust `#[cfg(test)]` Stripped:** `True` (original 1-based line numbers preserved)

## File Manifest
- `crates/ai-osd-core/src/hardware.rs`
- `crates/ai-osd-core/src/intent.rs`
- `crates/ai-osd-core/src/memory.rs`
- `crates/ai-osd-core/src/protocol.rs`
- `crates/ai-osd-core/src/sandbox.rs`
- `crates/ai-osd-core/src/security.rs`
- `crates/ai-osd-core/src/subagent.rs`
- `crates/ai-osd/src/btrfs_snapshot.rs`
- `crates/ai-osd/src/compiler_reflex.rs`
- `crates/ai-osd/src/main.rs`
- `crates/ai-osd/src/peer_auth.rs`
- `crates/ai-osd/src/taint.rs`
- `crates/ai-osd/src/worker.rs`

## Sources
### FILE: `crates/ai-osd-core/src/hardware.rs`
```rs
1|//! Dynamic hardware topology probing, memory/VRAM laws, and llama-server preset generation.
2|
3|use std::collections::BTreeSet;
4|
5|/// Hardware memory architecture classification.
6|#[derive(Debug, Clone, Copy, PartialEq, Eq)]
7|pub enum MemoryTopology {
8|    /// Separate discrete GPU VRAM and system RAM (e.g. RTX 3060 6 GB + 16 GB DDR4).
9|    DiscreteVram,
10|    /// Shared APU memory pool with BIOS UMA carve-out compensation (<= 45% usable RAM).
11|    UnifiedMem,
12|    /// Safety floor (< 8 GB RAM or < 4 physical cores): autonomous AI daemons suspended.
13|    Tier0SafeFloor,
14|}
15|
16|impl MemoryTopology {
17|    pub fn as_str(self) -> &'static str {
18|        match self {
19|            MemoryTopology::DiscreteVram => "DISCRETE_VRAM",
20|            MemoryTopology::UnifiedMem => "UNIFIED_MEM",
21|            MemoryTopology::Tier0SafeFloor => "TIER_0_SAFE_FLOOR",
22|        }
23|    }
24|}
25|
26|/// Hard-capped memory and CPU-affinity profile emitted by `ai-hw-probe`.
27|#[derive(Debug, Clone, PartialEq, Eq)]
28|pub struct HardwareProfile {
29|    pub topology: MemoryTopology,
30|    pub total_ram_mb: u64,
31|    pub uma_carveout_mb: u64,
32|    pub total_vram_mb: u64,
33|    pub vram_cap_mb: u64,
34|    pub ram_ceiling_mb: u64,
35|    pub physical_cores: usize,
36|    pub cpu_router_cores: Vec<u32>,
37|    pub voice_cores: Vec<u32>,
38|    pub external_dgpu_display: bool,
39|    pub on_ac_power: bool,
40|    pub d3cold_eligible: bool,
41|    pub allow_30b_moe: bool,
42|    pub bar1_total_mb: Option<u64>,
43|    pub bar1_warning: bool,
44|}
45|
46|/// Inputs gathered from sysfs/DRM/NVML/UPower (or simulation flags).
47|#[derive(Debug, Clone, PartialEq, Eq)]
48|pub struct HardwareProbeInput {
49|    pub total_ram_mb: u64,
50|    pub uma_carveout_mb: u64,
51|    pub discrete_vram_mb: Option<u64>,
52|    pub physical_core_ids: Vec<u32>,
53|    pub external_dgpu_display: bool,
54|    pub on_ac_power: bool,
55|    pub bar1_total_mb: Option<u64>,
56|}
57|
58|/// Parses Linux `/sys/devices/system/cpu/cpu*/topology/core_cpus_list` entries
59|/// and returns one sorted, deduplicated primary logical CPU ID per physical core.
60|///
61|/// Correctly handles both:
62|/// - Interleaved SMT numbering (`0-1`, `2-3`, `4-5`, ...) -> `[0, 2, 4, ...]`
63|/// - Split Tiger Lake / AMD numbering (`0,8`, `1,9`, `2,10`, ...) -> `[0, 1, 2, ...]`
64|pub fn parse_core_cpus_list(entries: &[&str]) -> Vec<u32> {
65|    let mut primaries = BTreeSet::new();
66|
67|    for raw in entries {
68|        let trimmed = raw.trim();
69|        if trimmed.is_empty() {
70|            continue;
71|        }
72|        let mut min_cpu: Option<u32> = None;
73|        for part in trimmed.split(',') {
74|            let part = part.trim();
75|            if part.is_empty() {
76|                continue;
77|            }
78|            let first = if let Some((start, _end)) = part.split_once('-') {
79|                start.trim().parse::<u32>().ok()
80|            } else {
81|                part.parse::<u32>().ok()
82|            };
83|            if let Some(id) = first {
84|                min_cpu = Some(match min_cpu {
85|                    Some(curr) => curr.min(id),
86|                    None => id,
87|                });
88|            }
89|        }
90|        if let Some(id) = min_cpu {
91|            primaries.insert(id);
92|        }
93|    }
94|
95|    primaries.into_iter().collect()
96|}
97|
98|/// Parses Linux `/sys/devices/system/cpu/cpu*/topology/core_cpus_list` entries
99|/// and returns secondary SMT sibling logical CPU IDs for ephemeral workers.
100|///
101|/// On non-SMT systems (such as small VMs/CI runners), falls back to secondary
102|/// primary CPUs (or CPU 0 if only one CPU is present) so callers never hardcode
103|/// topology-dependent core indices.
104|pub fn parse_smt_sibling_cpus(entries: &[&str]) -> Vec<usize> {
105|    let mut primaries = BTreeSet::new();
106|    let mut siblings = BTreeSet::new();
107|
108|    for raw in entries {
109|        let mut group = BTreeSet::new();
110|        for part in raw.trim().split(',') {
111|            let part = part.trim();
112|            if part.is_empty() {
113|                continue;
114|            }
115|            if let Some((start_raw, end_raw)) = part.split_once('-') {
116|                if let (Ok(start), Ok(end)) = (
117|                    start_raw.trim().parse::<usize>(),
118|                    end_raw.trim().parse::<usize>(),
119|                ) {
120|                    if end >= start && (end - start) <= 4_096 {
121|                        for cpu in start..=end {
122|                            group.insert(cpu);
123|                        }
124|                    }
125|                }
126|            } else if let Ok(cpu) = part.parse::<usize>() {
127|                group.insert(cpu);
128|            }
129|        }
130|        let mut iter = group.into_iter();
131|        if let Some(primary) = iter.next() {
132|            primaries.insert(primary);
133|            for sibling in iter {
134|                siblings.insert(sibling);
135|            }
136|        }
137|    }
138|
139|    if !siblings.is_empty() {
140|        siblings.into_iter().collect()
141|    } else if primaries.len() >= 2 {
142|        primaries.into_iter().skip(1).collect()
143|    } else {
144|        primaries.into_iter().collect()
145|    }
146|}
147|
148|/// Computes the v2.4 production-hardened hardware profile and pinning layout.
149|pub fn compute_profile(input: &HardwareProbeInput) -> HardwareProfile {
150|    let physical_cores = input.physical_core_ids.len();
151|    let usable_ram_mb = input.total_ram_mb.saturating_sub(input.uma_carveout_mb);
152|
153|    let d3cold_eligible =
154|        input.discrete_vram_mb.is_some() && !input.on_ac_power && !input.external_dgpu_display;
155|
156|    if input.total_ram_mb < 8_192 || physical_cores < 4 {
157|        return HardwareProfile {
158|            topology: MemoryTopology::Tier0SafeFloor,
159|            total_ram_mb: input.total_ram_mb,
160|            uma_carveout_mb: input.uma_carveout_mb,
161|            total_vram_mb: input.discrete_vram_mb.unwrap_or(0),
162|            vram_cap_mb: 0,
163|            ram_ceiling_mb: 0,
164|            physical_cores,
165|            cpu_router_cores: Vec::new(),
166|            voice_cores: Vec::new(),
167|            external_dgpu_display: input.external_dgpu_display,
168|            on_ac_power: input.on_ac_power,
169|            d3cold_eligible,
170|            allow_30b_moe: false,
171|            bar1_total_mb: input.bar1_total_mb,
172|            bar1_warning: false,
173|        };
174|    }
175|
176|    let (topology, total_vram_mb, vram_cap_mb) = match input.discrete_vram_mb {
177|        Some(vram) => {
178|            // Strict VRAM Spill Cliff Guard (calibrated for 6 GB class GPUs; clamps <6 GB safely).
179|            let cap = if vram <= 6_144 {
180|                let reserve = if input.external_dgpu_display {
181|                    1_344
182|                } else {
183|                    844
184|                };
185|                let preferred = if input.external_dgpu_display {
186|                    4_800
187|                } else {
188|                    5_300
189|                };
190|                preferred.min(vram.saturating_sub(reserve))
191|            } else {
192|                let reserve = if input.external_dgpu_display {
193|                    1_280
194|                } else {
195|                    800
196|                };
197|                vram.saturating_sub(reserve)
198|            };
199|            (MemoryTopology::DiscreteVram, vram, cap)
200|        }
201|        None => {
202|            // UNIFIED_MEM APU pool capped strictly at <= 45% usable RAM.
203|            let cap = (usable_ram_mb * 45) / 100;
204|            (MemoryTopology::UnifiedMem, usable_ram_mb, cap)
205|        }
206|    };
207|
208|    // Reserve headroom for Wayland compositor, apps, and OS page cache.
209|    let ram_ceiling_mb = if input.total_ram_mb <= 16_384 {
210|        13_500.min(usable_ram_mb)
211|    } else {
212|        usable_ram_mb.saturating_sub(3_072)
213|    };
214|
215|    // Assign disjoint physical cores while reserving physical core 0 for IRQs/compositor
216|    // (matches ai-core.slice AllowedCPUs= and ai-os-first-boot.sh fallback):
217|    // - 4 physical cores to cpu_router (or 2 if only 4-7 cores present)
218|    // - 2 physical cores to voice (or 1 if only 4-5 cores present)
219|    // - core 0 + remaining physical cores + SMT siblings stay free for UI/audio IRQs.
220|    let router_count = if physical_cores >= 8 { 4 } else { 2 };
221|    let voice_count = if physical_cores >= 6 { 2 } else { 1 };
222|    let start_offset = usize::from(physical_cores >= 4);
223|    let cpu_router_cores = input
224|        .physical_core_ids
225|        .iter()
226|        .skip(start_offset)
227|        .take(router_count)
228|        .copied()
229|        .collect();
230|    let voice_cores = input
231|        .physical_core_ids
232|        .iter()
233|        .skip(start_offset + router_count)
234|        .take(voice_count)
235|        .copied()
236|        .collect();
237|
238|    // Scenario 4 (30B MoE IQ3_XXS/IQ4_XS) requires >= 24 GB RAM to avoid zram/NVMe thrashing.
239|    let allow_30b_moe = input.total_ram_mb >= 24_576;
240|
241|    HardwareProfile {
242|        topology,
243|        total_ram_mb: input.total_ram_mb,
244|        uma_carveout_mb: input.uma_carveout_mb,
245|        total_vram_mb,
246|        vram_cap_mb,
247|        ram_ceiling_mb,
248|        physical_cores,
249|        cpu_router_cores,
250|        voice_cores,
251|        external_dgpu_display: input.external_dgpu_display,
252|        on_ac_power: input.on_ac_power,
253|        d3cold_eligible,
254|        allow_30b_moe,
255|        bar1_total_mb: input.bar1_total_mb,
256|        bar1_warning: topology == MemoryTopology::DiscreteVram
257|            && matches!(input.bar1_total_mb, Some(mb) if mb <= 256),
258|    }
259|}
260|
261|/// Renders `/run/ai-os/gpu_preset.ini` for `llama-server` Router Mode (`:8080`, `--models-max 1`).
262|pub fn render_gpu_preset_ini(profile: &HardwareProfile) -> String {
263|    if profile.topology == MemoryTopology::Tier0SafeFloor || !profile.on_ac_power {
264|        return "; GPU router disabled (Tier 0 safe floor or battery mode)\n".to_string();
265|    }
266|
267|    let daily_ctx = if profile.external_dgpu_display {
268|        16_384
269|    } else {
270|        24_576
271|    };
272|
273|    let mut out = String::new();
274|    out.push_str("# Generated by ai-hw-probe (AI-OS v2.4) — DO NOT EDIT MANUALLY\n");
275|    out.push_str(&format!(
276|        "# Topology: {} | VRAM Cap: {} MB | External dGPU Display: {}\n",
277|        profile.topology.as_str(),
278|        profile.vram_cap_mb,
279|        profile.external_dgpu_display
280|    ));
281|    out.push_str("version = 1\n\n");
282|
283|    out.push_str("[daily-flow]\n");
284|    out.push_str("model = /var/lib/ai-os/models/Qwen3.5-4B-Q4_K_M.gguf\n");
285|    out.push_str("n-gpu-layers = 99\n");
286|    out.push_str(&format!("ctx-size = {daily_ctx}\n"));
287|    out.push_str("cache-type-k = q8_0\n");
288|    out.push_str("cache-type-v = q8_0\n");
289|    out.push_str("flash-attn = on\n");
290|    out.push_str("cache-reuse = 256\n");
291|    out.push_str("parallel = 4\n");
292|    out.push_str("min-p = 0.05\n\n");
293|
294|    if profile.external_dgpu_display && profile.total_vram_mb <= 6_144 {
295|        out.push_str("[deep-architect]\n");
296|        out.push_str("# External monitor cap (4,800 MB): prefer Qwen3.5-4B Q8_0 over 9B\n");
297|        out.push_str("model = /var/lib/ai-os/models/Qwen3.5-4B-Q8_0.gguf\n");
298|        out.push_str("n-gpu-layers = 99\n");
299|        out.push_str("ctx-size = 8192\n");
300|        out.push_str("cache-type-k = q4_0\n");
301|        out.push_str("cache-type-v = q4_0\n");
302|        out.push_str("flash-attn = on\n");
303|        out.push_str("parallel = 1\n");
304|        out.push_str("min-p = 0.05\n\n");
305|    } else {
306|        out.push_str("[deep-architect]\n");
307|        out.push_str("# v2.4 calibrated: UD-IQ3_XXS avoids PCIe spill & 2-bit syntax collapse on 6 GB VRAM\n");
308|        out.push_str("model = /var/lib/ai-os/models/Qwen3.5-9B-UD-IQ3_XXS.gguf\n");
309|        out.push_str("n-gpu-layers = 99\n");
310|        out.push_str("ctx-size = 8192\n");
311|        out.push_str("cache-type-k = q4_0\n");
312|        out.push_str("cache-type-v = q4_0\n");
313|        out.push_str("flash-attn = on\n");
314|        out.push_str("parallel = 1\n");
315|        out.push_str("min-p = 0.05\n");
316|        out.push_str("stop-timeout = 120\n\n");
317|    }
318|
319|    out.push_str("[long-context]\n");
320|    out.push_str("# 32K compressed KV-cache (q4_0) tuned for Qwen3.5 hybrid Gated DeltaNet\n");
321|    out.push_str("model = /var/lib/ai-os/models/Qwen3.5-4B-Q4_K_M.gguf\n");
322|    out.push_str("n-gpu-layers = 99\n");
323|    out.push_str("ctx-size = 32768\n");
324|    out.push_str("cache-type-k = q4_0\n");
325|    out.push_str("cache-type-v = q4_0\n");
326|    out.push_str("flash-attn = on\n");
327|    out.push_str("cache-reuse = 256\n");
328|    out.push_str("parallel = 1\n");
329|    out.push_str("min-p = 0.05\n\n");
330|
331|    out.push_str("[vision-copilot]\n");
332|    out.push_str("# v2.4 calibrated: fits 4,800 MB external cap (replaces un-offloaded Gemma 4 E4B)\n");
333|    out.push_str("model = /var/lib/ai-os/models/Qwen3.5-4B-Q4_K_M.gguf\n");
334|    out.push_str("mmproj = /var/lib/ai-os/models/mmproj-F16.gguf\n");
335|    out.push_str("n-gpu-layers = 99\n");
336|    out.push_str("ctx-size = 8192\n");
337|    out.push_str("cache-type-k = q8_0\n");
338|    out.push_str("cache-type-v = q8_0\n");
339|    out.push_str("flash-attn = on\n");
340|    out.push_str("parallel = 1\n");
341|    out.push_str("stop-timeout = 120\n");
342|
343|    if profile.allow_30b_moe {
344|        out.push_str("\n[moe-research]\n");
345|        out.push_str("model = /var/lib/ai-os/models/Qwen3-Coder-30B-A3B-Instruct-UD-IQ3_XXS.gguf\n");
346|        out.push_str("n-gpu-layers = 99\n");
347|        out.push_str("override-tensor = ffn_(up|down)_exps=CPU\n");
348|        out.push_str("ctx-size = 16384\n");
349|        out.push_str("cache-type-k = q4_0\n");
350|        out.push_str("cache-type-v = q4_0\n");
351|        out.push_str("flash-attn = on\n");
352|    }
353|
354|    out
355|}
356|
357|/// Estimates the worst-case VRAM (MB) for a rendered GPU preset slot, including model weight,
358|/// KV-cache at `parallel` slots, and LoRA adapter overhead. Used to enforce the VRAM Spill Cliff
359|/// Guard before emitting a preset that could exceed `vram_cap_mb`.
360|#[allow(clippy::too_many_arguments)]
361|pub fn estimate_preset_vram_mb(
362|    model_mb: u64,
363|    kv_ctx_tokens: u64,
364|    n_layers: u64,
365|    n_kv_heads: u64,
366|    head_dim: u64,
367|    attention_layer_ratio: f32,
368|    kv_quant: KvQuant,
369|    parallel: u64,
370|    lora_mb: u64,
371|) -> u64 {
372|    let kv_per_slot = estimate_kv_cache_mb(
373|        kv_ctx_tokens,
374|        n_layers,
375|        n_kv_heads,
376|        head_dim,
377|        attention_layer_ratio,
378|        kv_quant,
379|    );
380|    model_mb
381|        .saturating_add(kv_per_slot.saturating_mul(parallel))
382|        .saturating_add(lora_mb)
383|}
384|
385|/// Validates that a rendered GPU preset stays within `vram_cap_mb`. Returns `Ok(())` when the
386|/// worst-case estimate fits, or `Err` with the estimated MB and cap when it would spill.
387|#[allow(clippy::too_many_arguments)]
388|pub fn validate_preset_vram(
389|    profile: &HardwareProfile,
390|    model_mb: u64,
391|    kv_ctx_tokens: u64,
392|    n_layers: u64,
393|    n_kv_heads: u64,
394|    head_dim: u64,
395|    attention_layer_ratio: f32,
396|    kv_quant: KvQuant,
397|    parallel: u64,
398|    lora_mb: u64,
399|) -> Result<(), String> {
400|    let estimated = estimate_preset_vram_mb(
401|        model_mb,
402|        kv_ctx_tokens,
403|        n_layers,
404|        n_kv_heads,
405|        head_dim,
406|        attention_layer_ratio,
407|        kv_quant,
408|        parallel,
409|        lora_mb,
410|    );
411|    if estimated <= profile.vram_cap_mb {
412|        Ok(())
413|    } else {
414|        Err(format!(
415|            "preset VRAM estimate {} MB exceeds cap {} MB",
416|            estimated, profile.vram_cap_mb
417|        ))
418|    }
419|}
420|
421|/// Renders `/run/ai-os/cpu_preset.ini` for `llama-server` CPU Router Mode (`:8081`, `--models-max 2`).
422|pub fn render_cpu_preset_ini(profile: &HardwareProfile) -> String {
423|    if profile.topology == MemoryTopology::Tier0SafeFloor {
424|        return "; CPU router disabled (Tier 0 safe floor)\n".to_string();
425|    }
426|
427|    let threads = profile.cpu_router_cores.len().max(1);
428|    let mut out = String::new();
429|    out.push_str("# Generated by ai-hw-probe (AI-OS v2.4) — DO NOT EDIT MANUALLY\n\n");
430|
431|    out.push_str("[cpu-watcher]\n");
432|    out.push_str("model = /var/lib/ai-os/models/Qwen3.5-0.8B-Q8_0.gguf\n");
433|    out.push_str("n-gpu-layers = 0\n");
434|    out.push_str(&format!("threads = {threads}\n"));
435|    out.push_str("ctx-size = 4096\n\n");
436|
437|    out.push_str("[cpu-embed]\n");
438|    out.push_str("model = /var/lib/ai-os/models/nomic-embed-text-v1.5.Q8_0.gguf\n");
439|    out.push_str("n-gpu-layers = 0\n");
440|    out.push_str(&format!("threads = {threads}\n"));
441|    out.push_str("embeddings = true\n");
442|    out.push_str("pooling = mean\n");
443|    out.push_str("ctx-size = 8192\n\n");
444|
445|    out.push_str("[battery-cpu]\n");
446|    out.push_str("model = /var/lib/ai-os/models/LFM3-1.7B-Q4_K_M.gguf\n");
447|    out.push_str("n-gpu-layers = 0\n");
448|    out.push_str(&format!("threads = {threads}\n"));
449|    out.push_str("ctx-size = 8192\n");
450|    out.push_str("temp = 0.1\n");
451|    out.push_str("top-k = 50\n");
452|
453|    out
454|}
455|
456|/// Renders a systemd `CPUAffinity=` drop-in file for `ai-cpu-router.service`.
457|pub fn render_cpu_affinity_dropin(cores: &[u32]) -> String {
458|    let list = format_cpu_list(cores);
459|    format!("[Service]\nCPUAffinity={list}\n")
460|}
461|
462|/// Renders a systemd `CPUAffinity=` drop-in file for `ai-voice.service`.
463|pub fn render_voice_affinity_dropin(cores: &[u32]) -> String {
464|    let list = format_cpu_list(cores);
465|    format!("[Service]\nCPUAffinity={list}\n")
466|}
467|
468|/// Computes the sorted logical CPU IDs allowed in `ai-core.slice` by excluding
469|/// physical core 0 and all of its SMT siblings (reserving core 0 for IRQs and compositor).
470|pub fn compute_slice_allowed_cpus(entries: &[&str]) -> Vec<u32> {
471|    let mut cpu0_group = BTreeSet::new();
472|    let mut all_cpus = BTreeSet::new();
473|
474|    for raw in entries {
475|        let mut group = BTreeSet::new();
476|        for part in raw.trim().split(',') {
477|            let part = part.trim();
478|            if part.is_empty() {
479|                continue;
480|            }
481|            if let Some((start_raw, end_raw)) = part.split_once('-') {
482|                if let (Ok(start), Ok(end)) = (
483|                    start_raw.trim().parse::<u32>(),
484|                    end_raw.trim().parse::<u32>(),
485|                ) {
486|                    if end >= start && (end - start) <= 4_096 {
487|                        for cpu in start..=end {
488|                            group.insert(cpu);
489|                        }
490|                    }
491|                }
492|            } else if let Ok(cpu) = part.parse::<u32>() {
493|                group.insert(cpu);
494|            }
495|        }
496|        if group.contains(&0) {
497|            cpu0_group.extend(group.iter().copied());
498|        }
499|        all_cpus.extend(group);
500|    }
501|
502|    all_cpus
503|        .into_iter()
504|        .filter(|cpu| !cpu0_group.contains(cpu))
505|        .collect()
506|}
507|
508|/// Renders a systemd `[Slice]` `AllowedCPUs=` drop-in for `ai-core.slice`.
509|///
510|/// Parses Linux `core_cpus_list` entries, excludes physical core 0 and all of
511|/// its SMT siblings (reserving core 0 for IRQs and the compositor), and emits
512|/// a dynamic `AllowedCPUs=` list. On single-core VMs, emits a comment-only
513|/// drop-in so the slice remains valid without failing systemd.
514|pub fn render_slice_topology_dropin(entries: &[&str]) -> String {
515|    let allowed = compute_slice_allowed_cpus(entries);
516|
517|    if allowed.is_empty() {
518|        return "[Slice]\n# Single-core or empty topology detected; leaving AllowedCPUs unconstrained.\n"
519|            .to_string();
520|    }
521|
522|    let list = format_cpu_list(&allowed);
523|    format!("[Slice]\nAllowedCPUs={list}\n")
524|}
525|
526|/// Renders `/run/ai-os/hardware.json`.
527|pub fn render_hardware_json(profile: &HardwareProfile) -> String {
528|    let bar1_json = match profile.bar1_total_mb {
529|        Some(mb) => mb.to_string(),
530|        None => "null".to_string(),
531|    };
532|    format!(
533|        "{{\n  \"topology\": \"{}\",\n  \"total_ram_mb\": {},\n  \"uma_carveout_mb\": {},\n  \"total_vram_mb\": {},\n  \"vram_cap_mb\": {},\n  \"ram_ceiling_mb\": {},\n  \"physical_cores\": {},\n  \"cpu_router_cores\": [{}],\n  \"voice_cores\": [{}],\n  \"external_dgpu_display\": {},\n  \"on_ac_power\": {},\n  \"d3cold_eligible\": {},\n  \"allow_30b_moe\": {},\n  \"bar1_total_mb\": {},\n  \"bar1_warning\": {}\n}}\n",
534|        profile.topology.as_str(),
535|        profile.total_ram_mb,
536|        profile.uma_carveout_mb,
537|        profile.total_vram_mb,
538|        profile.vram_cap_mb,
539|        profile.ram_ceiling_mb,
540|        profile.physical_cores,
541|        format_cpu_list(&profile.cpu_router_cores),
542|        format_cpu_list(&profile.voice_cores),
543|        profile.external_dgpu_display,
544|        profile.on_ac_power,
545|        profile.d3cold_eligible,
546|        profile.allow_30b_moe,
547|        bar1_json,
548|        profile.bar1_warning,
549|    )
550|}
551|
552|fn format_cpu_list(cores: &[u32]) -> String {
553|    cores
554|        .iter()
555|        .map(u32::to_string)
556|        .collect::<Vec<_>>()
557|        .join(",")
558|}
559|
560|/// Parsed Linux `/proc/pressure/memory` (PSI) 10-second stall averages.
561|#[derive(Debug, Clone, Copy, PartialEq)]
562|pub struct PsiMemoryReading {
563|    pub some_avg10: f32,
564|    pub full_avg10: f32,
565|}
566|
567|/// Action emitted by the PSI memory pressure guard to protect 16 GB hosts from OOM freezes.
568|#[derive(Debug, Clone, Copy, PartialEq, Eq)]
569|pub enum MemoryPressureAction {
570|    Normal,
571|    EvictIdleCpuModel,
572|    EvictAllAiModels,
573|}
574|
575|impl MemoryPressureAction {
576|    pub fn as_str(self) -> &'static str {
577|        match self {
578|            Self::Normal => "NORMAL",
579|            Self::EvictIdleCpuModel => "EVICT_IDLE_CPU_MODEL",
580|            Self::EvictAllAiModels => "EVICT_ALL_AI_MODELS",
581|        }
582|    }
583|}
584|
585|fn parse_psi_avg10(line: &str) -> Option<f32> {
586|    for token in line.split_whitespace() {
587|        if let Some(val) = token.strip_prefix("avg10=") {
588|            return val.parse::<f32>().ok();
589|        }
590|    }
591|    None
592|}
593|
594|/// Parses Linux `/proc/pressure/memory` content into `PsiMemoryReading`.
595|pub fn parse_psi_memory(raw: &str) -> Option<PsiMemoryReading> {
596|    let mut some_avg10 = None;
597|    let mut full_avg10 = None;
598|    for line in raw.lines() {
599|        let trimmed = line.trim();
600|        if trimmed.starts_with("some ") {
601|            some_avg10 = parse_psi_avg10(trimmed);
602|        } else if trimmed.starts_with("full ") {
603|            full_avg10 = parse_psi_avg10(trimmed);
604|        }
605|    }
606|    Some(PsiMemoryReading {
607|        some_avg10: some_avg10?,
608|        full_avg10: full_avg10?,
609|    })
610|}
611|
612|/// Evaluates whether AI models should be evicted to prevent OOM stalls before desktop/games freeze.
613|pub fn evaluate_memory_pressure(reading: &PsiMemoryReading) -> MemoryPressureAction {
614|    if reading.full_avg10 >= 5.0 || reading.some_avg10 >= 35.0 {
615|        MemoryPressureAction::EvictAllAiModels
616|    } else if reading.some_avg10 >= 15.0 {
617|        MemoryPressureAction::EvictIdleCpuModel
618|    } else {
619|        MemoryPressureAction::Normal
620|    }
621|}
622|
623|/// CPU/GPU thermal telemetry and AC power state for the Phase 3 Thermal & Power Governor.
624|#[derive(Debug, Clone, Copy, PartialEq)]
625|pub struct ThermalReading {
626|    pub cpu_temp_c: f32,
627|    pub gpu_temp_c: f32,
628|    pub on_ac_power: bool,
629|}
630|
631|/// Action emitted by the Thermal & Power Governor to avoid thermal throttling and battery drain.
632|#[derive(Debug, Clone, Copy, PartialEq, Eq)]
633|pub enum ThermalAction {
634|    FullPerformance,
635|    ThrottleBackground,
636|    SuspendGpuToD3Cold,
637|}
638|
639|impl ThermalAction {
640|    pub fn as_str(self) -> &'static str {
641|        match self {
642|            Self::FullPerformance => "FULL_PERFORMANCE",
643|            Self::ThrottleBackground => "THROTTLE_BACKGROUND",
644|            Self::SuspendGpuToD3Cold => "SUSPEND_GPU_TO_D3COLD",
645|        }
646|    }
647|}
648|
649|/// Evaluates the thermal & power governor policy:
650|/// - On battery (`!on_ac_power`): `SuspendGpuToD3Cold`
651|/// - On AC with CPU or GPU >= 82.0 °C: `ThrottleBackground`
652|/// - Otherwise: `FullPerformance`
653|pub fn evaluate_thermal_policy(reading: &ThermalReading) -> ThermalAction {
654|    if !reading.on_ac_power {
655|        ThermalAction::SuspendGpuToD3Cold
656|    } else if reading.cpu_temp_c >= 82.0 || reading.gpu_temp_c >= 82.0 {
657|        ThermalAction::ThrottleBackground
658|    } else {
659|        ThermalAction::FullPerformance
660|    }
661|}
662|
663|/// Task difficulty tier for adaptive quantization / preset selection.
664|#[derive(Debug, Clone, Copy, PartialEq, Eq)]
665|pub enum TaskDifficulty {
666|    Reflex,
667|    Standard,
668|    Architectural,
669|    LongContext,
670|}
671|
672|impl TaskDifficulty {
673|    pub fn parse(raw: &str) -> Option<Self> {
674|        match raw.trim().to_ascii_lowercase().as_str() {
675|            "reflex" | "fast" => Some(Self::Reflex),
676|            "standard" | "daily" => Some(Self::Standard),
677|            "architectural" | "arch" | "deep" => Some(Self::Architectural),
678|            "long" | "long-context" | "long_context" => Some(Self::LongContext),
679|            _ => None,
680|        }
681|    }
682|}
683|
684|/// Selects the optimal `llama-server` router preset without falling into 2-bit coding collapse.
685|pub fn select_quant_preset(profile: &HardwareProfile, difficulty: TaskDifficulty) -> &'static str {
686|    if profile.topology == MemoryTopology::Tier0SafeFloor || !profile.on_ac_power {
687|        return "battery-cpu";
688|    }
689|    match difficulty {
690|        TaskDifficulty::Reflex | TaskDifficulty::Standard => "daily-flow",
691|        TaskDifficulty::Architectural => "deep-architect",
692|        TaskDifficulty::LongContext => "long-context",
693|    }
694|}
695|
696|/// Attention KV-cache precision format.
697|#[derive(Debug, Clone, Copy, PartialEq, Eq)]
698|pub enum KvQuant {
699|    F16,
700|    Q8_0,
701|    Q4_0,
702|}
703|
704|impl KvQuant {
705|    pub fn bytes_per_elem(self) -> f64 {
706|        match self {
707|            Self::F16 => 2.0,
708|            Self::Q8_0 => 1.0625,
709|            Self::Q4_0 => 0.5625,
710|        }
711|    }
712|
713|    pub fn as_str(self) -> &'static str {
714|        match self {
715|            Self::F16 => "f16",
716|            Self::Q8_0 => "q8_0",
717|            Self::Q4_0 => "q4_0",
718|        }
719|    }
720|}
721|
722|/// Estimates KV-cache VRAM in MB accounting for hybrid Gated DeltaNet architectures.
723|/// Use `attention_layer_ratio = 0.25` for Qwen3.5 (3:1 GDN:full-attention), `1.0` for dense Transformers.
724|pub fn estimate_kv_cache_mb(
725|    ctx_tokens: u64,
726|    n_layers: u64,
727|    n_kv_heads: u64,
728|    head_dim: u64,
729|    attention_layer_ratio: f32,
730|    quant: KvQuant,
731|) -> u64 {
732|    let ratio = (attention_layer_ratio as f64).clamp(0.0, 1.0);
733|    let eff_layers = (n_layers as f64) * ratio;
734|    // 2 tensors per attention layer (K + V).
735|    let total_bytes =
736|        2.0 * eff_layers * (ctx_tokens as f64) * (n_kv_heads as f64) * (head_dim as f64) * quant.bytes_per_elem();
737|    (total_bytes / (1024.0 * 1024.0)).ceil() as u64
738|}
739|
740|/// Read the flat numeric fields of one shipped scenario. The compiled Qwen
741|/// geometry is a lower bound, even if an old installed manifest says 128.
742|pub fn preset_kv_32k_mb(preset: &str, manifest: &str) -> u64 {
743|    let id = match preset {
744|        "battery-cpu" => return 0, // No GPU KV reservation for CPU inference.
745|        "deep-architect" => "scenario-2-deep-architect",
746|        _ => "scenario-1-daily-flow",
747|    };
748|    let floor = estimate_kv_cache_mb(32_768, 32, 4, 256, 0.25, KvQuant::Q4_0);
749|    let geometry = manifest.split('{').find_map(|part| {
750|        let (object, _) = part.split_once('}')?;
751|        let field = |key: &str| {
752|            object.split(',').find_map(|pair| {
753|                let (name, value) = pair.split_once(':')?;
754|                (name.trim() == key).then(|| value.trim())
755|            })
756|        };
757|        if field("\"id\"")?.strip_prefix('"')?.strip_suffix('"')? != id {
758|            return None;
759|        }
760|        let layers = field("\"n_layers\"")?.parse::<u32>().ok()?;
761|        let heads = field("\"n_kv_heads\"")?.parse::<u32>().ok()?;
762|        let dim = field("\"head_dim\"")?.parse::<u32>().ok()?;
763|        let ratio = field("\"attn_ratio\"")?.parse::<f32>().ok()?;
764|        if !(0.0 < ratio && ratio <= 1.0) {
765|            return None;
766|        }
767|        Some(estimate_kv_cache_mb(
768|            32_768, layers.into(), heads.into(), dim.into(), ratio, KvQuant::Q4_0,
769|        ))
770|    });
771|    geometry.unwrap_or(floor).max(floor)
772|}
773|
774|#[test]
775|fn preset_geometry_respects_runtime_manifest_and_qwen_floor() {
776|    let manifest = include_str!("../../../benchmarks/models.manifest.json");
777|    let floor = estimate_kv_cache_mb(32_768, 32, 4, 256, 0.25, KvQuant::Q4_0);
778|    assert_eq!(preset_kv_32k_mb("daily-flow", ""), floor);
779|    assert_eq!(preset_kv_32k_mb("battery-cpu", manifest), 0);
780|    let larger = manifest.replacen("\"head_dim\": 256", "\"head_dim\": 512", 1);
781|    assert_eq!(preset_kv_32k_mb("daily-flow", &larger), floor * 2);
782|    assert_eq!(preset_kv_32k_mb("long-context", &larger), floor * 2);
783|    assert_eq!(preset_kv_32k_mb("deep-architect", &larger), floor);
784|    let stale = manifest.replace("\"head_dim\": 256", "\"head_dim\": 128");
785|    assert_eq!(preset_kv_32k_mb("deep-architect", &stale), floor);
786|}
787|
788|/// Bandwidth-reality-checked estimate for VRAM residency vs DDR4 spill on `batch=1` decode.
789|#[derive(Debug, Clone, Copy, PartialEq)]
790|pub struct OffloadEstimate {
791|    pub fits_in_vram: bool,
792|    pub spill_mb: u64,
793|    pub estimated_batch1_tok_s: f32,
794|    pub advisory: &'static str,
795|}
796|
797|/// Models why large `batch=1` PCIe/DDR4 layer streaming is memory-bandwidth bound on laptops.
798|pub fn estimate_offload_advisory(
799|    model_mb: u64,
800|    kv_mb: u64,
801|    vram_cap_mb: u64,
802|    ddr_gb_s: f32,
803|) -> OffloadEstimate {
804|    let total_mb = model_mb.saturating_add(kv_mb);
805|    if total_mb <= vram_cap_mb {
806|        let gddr_gb_s = 336.0_f32;
807|        let model_gb = (model_mb.max(1) as f32) / 1024.0;
808|        let est = (gddr_gb_s * 0.72) / model_gb;
809|        return OffloadEstimate {
810|            fits_in_vram: true,
811|            spill_mb: 0,
812|            estimated_batch1_tok_s: est.min(250.0),
813|            advisory: "VRAM_RESIDENT",
814|        };
815|    }
816|    let spill_mb = total_mb - vram_cap_mb;
817|    let spill_gb = (spill_mb as f32) / 1024.0;
818|    let bw = ddr_gb_s.max(1.0);
819|    // Conservative DDR4-bound estimate accounting for PCIe/sync overhead.
820|    let est = (bw * 0.75) / spill_gb;
821|    let advisory = if spill_mb <= 1024 && est >= 10.0 {
822|        "PREFILL_ONLY_SPILL"
823|    } else {
824|        "DENY_SEVERE_BANDWIDTH_CLIFF"
825|    };
826|    OffloadEstimate {
827|        fits_in_vram: false,
828|        spill_mb,
829|        estimated_batch1_tok_s: est,
830|        advisory,
831|    }
832|}
833|
834|/// Pre-staged domain LoRA adapter metadata for `< 15 ms` hot-swapping via `POST /lora-adapters`.
835|#[derive(Debug, Clone, Copy, PartialEq, Eq)]
836|pub struct LoraAdapterSpec {
837|    pub id: u32,
838|    pub name: &'static str,
839|    pub vram_mb: u64,
840|    pub triggers: &'static [&'static str],
841|}
842|
843|pub const MAX_LORA_VRAM_MB: u64 = 256;
844|
845|pub const BUILTIN_LORA_ADAPTERS: &[LoraAdapterSpec] = &[
846|    LoraAdapterSpec {
847|        id: 0,
848|        name: "rust-systems",
849|        vram_mb: 64,
850|        triggers: &["rust", "cargo", ".rs", "borrow"],
851|    },
852|    LoraAdapterSpec {
853|        id: 1,
854|        name: "linux-ebpf-ops",
855|        vram_mb: 64,
856|        triggers: &["ebpf", "bpf", "systemd", "kernel", "bootc"],
857|    },
858|    LoraAdapterSpec {
859|        id: 2,
860|        name: "bash-security",
861|        vram_mb: 48,
862|        triggers: &["bash", "shell", ".sh", "nftables", "seccomp"],
863|    },
864|    LoraAdapterSpec {
865|        id: 3,
866|        name: "sql-analytics",
867|        vram_mb: 48,
868|        triggers: &["sql", "sqlite", ".sql", "fts5"],
869|    },
870|];
871|
872|/// Selects a domain LoRA adapter strictly within `min(vram_margin_mb, MAX_LORA_VRAM_MB)`.
873|pub fn select_lora_for_context(
874|    context_hint: &str,
875|    vram_margin_mb: u64,
876|) -> Option<&'static LoraAdapterSpec> {
877|    let lower = context_hint.to_ascii_lowercase();
878|    let cap = vram_margin_mb.min(MAX_LORA_VRAM_MB);
879|    BUILTIN_LORA_ADAPTERS
880|        .iter()
881|        .find(|a| a.vram_mb <= cap && a.triggers.iter().any(|t| lower.contains(t)))
882|}
883|
884|/// Speculative decoding strategy honoring Qwen3.5 Gated DeltaNet rollback safety.
885|#[derive(Debug, Clone, Copy, PartialEq, Eq)]
886|pub enum SpeculativeMode {
887|    NativeMtp,
888|    Eagle3Head,
889|    NgramSimple,
890|    Disabled,
891|}
892|
893|impl SpeculativeMode {
894|    pub fn as_str(self) -> &'static str {
895|        match self {
896|            Self::NativeMtp => "draft-mtp",
897|            Self::Eagle3Head => "draft-eagle3",
898|            Self::NgramSimple => "ngram-simple",
899|            Self::Disabled => "disabled",
900|        }
901|    }
902|}
903|
904|/// Picks speculative decoding mode: `NativeMtp` -> `Eagle3Head` -> `NgramSimple` (if GDN-safe).
905|pub fn select_speculative_mode(
906|    has_mtp: bool,
907|    eagle_head_mb: Option<u64>,
908|    vram_margin_mb: u64,
909|    gdn_verified: bool,
910|) -> SpeculativeMode {
911|    if has_mtp {
912|        SpeculativeMode::NativeMtp
913|    } else if let Some(head_mb) = eagle_head_mb {
914|        if head_mb <= vram_margin_mb {
915|            SpeculativeMode::Eagle3Head
916|        } else if gdn_verified {
917|            SpeculativeMode::NgramSimple
918|        } else {
919|            SpeculativeMode::Disabled
920|        }
921|    } else if gdn_verified {
922|        SpeculativeMode::NgramSimple
923|    } else {
924|        SpeculativeMode::Disabled
925|    }
926|}
927|
928|// [stripped #[cfg(test)] L928..L1316; pass --include-tests to inspect]
```

### FILE: `crates/ai-osd-core/src/intent.rs`
```rs
1|//! Deterministic Intent ABI, CaMeL-style taint privilege drop, Plan Cache, and 3-strike lock.
2|
3|use std::collections::BTreeSet;
4|
5|/// Data provenance trust level tracked outside the LLM.
6|#[derive(Debug, Clone, Copy, PartialEq, Eq)]
7|pub enum TrustLevel {
8|    TrustedUser,
9|    TrustedSystem,
10|    /// Untrusted external data (web, PDF, screen OCR, clipboard, untrusted logs).
11|    TaintedExternal,
12|    /// Sensitive credential/secret material read (e.g. ~/.ssh, /etc/shadow, .gnupg, .aws).
13|    TaintedSecretRead,
14|}
15|
16|impl TrustLevel {
17|    pub fn as_str(self) -> &'static str {
18|        match self {
19|            TrustLevel::TrustedUser => "TRUSTED_USER",
20|            TrustLevel::TrustedSystem => "TRUSTED_SYSTEM",
21|            TrustLevel::TaintedExternal => "TAINTED_EXTERNAL",
22|            TrustLevel::TaintedSecretRead => "TAINTED_SECRET_READ",
23|        }
24|    }
25|}
26|
27|/// Strict allowlisted OS Intent verbs — raw shell string passthrough is forbidden.
28|#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
29|pub enum IntentVerb {
30|    // Read-only / safe verbs
31|    QueryStatus,
32|    ReadLogs,
33|    SearchMemory,
34|    // Mutating / privileged verbs (forced to HITL when context is tainted)
35|    RestartUserService,
36|    RestartSystemService,
37|    YieldVramForGame,
38|    CleanShaderCache,
39|    SnapshotState,
40|    PromoteSkill,
41|    LoadKernelModule,
42|    NetworkConnect,
43|    UpgradeBootc,
44|    WriteScopedFile,
45|}
46|
47|impl IntentVerb {
48|    pub fn parse(raw: &str) -> Option<Self> {
49|        match raw {
50|            "query_status" => Some(Self::QueryStatus),
51|            "read_logs" => Some(Self::ReadLogs),
52|            "search_memory" => Some(Self::SearchMemory),
53|            "restart_user_service" => Some(Self::RestartUserService),
54|            "restart_system_service" => Some(Self::RestartSystemService),
55|            "yield_vram_for_game" => Some(Self::YieldVramForGame),
56|            "clean_shader_cache" => Some(Self::CleanShaderCache),
57|            "snapshot_state" => Some(Self::SnapshotState),
58|            "promote_skill" => Some(Self::PromoteSkill),
59|            "load_kernel_module" => Some(Self::LoadKernelModule),
60|            "network_connect" => Some(Self::NetworkConnect),
61|            "upgrade_bootc" => Some(Self::UpgradeBootc),
62|            "write_scoped_file" => Some(Self::WriteScopedFile),
63|            _ => None,
64|        }
65|    }
66|
67|    pub fn as_str(self) -> &'static str {
68|        match self {
69|            Self::QueryStatus => "query_status",
70|            Self::ReadLogs => "read_logs",
71|            Self::SearchMemory => "search_memory",
72|            Self::RestartUserService => "restart_user_service",
73|            Self::RestartSystemService => "restart_system_service",
74|            Self::YieldVramForGame => "yield_vram_for_game",
75|            Self::CleanShaderCache => "clean_shader_cache",
76|            Self::SnapshotState => "snapshot_state",
77|            Self::PromoteSkill => "promote_skill",
78|            Self::LoadKernelModule => "load_kernel_module",
79|            Self::NetworkConnect => "network_connect",
80|            Self::UpgradeBootc => "upgrade_bootc",
81|            Self::WriteScopedFile => "write_scoped_file",
82|        }
83|    }
84|
85|    pub fn is_mutating(self) -> bool {
86|        !matches!(
87|            self,
88|            Self::QueryStatus | Self::ReadLogs | Self::SearchMemory
89|        )
90|    }
91|
92|    /// Verbs that always require human confirmation regardless of taint state.
93|    pub fn always_requires_hitl(self) -> bool {
94|        matches!(
95|            self,
96|            Self::PromoteSkill | Self::LoadKernelModule | Self::UpgradeBootc
97|        )
98|    }
99|}
100|
101|/// Typed intent request passed to `IntentGate`.
102|#[derive(Debug, Clone, PartialEq, Eq)]
103|pub struct IntentRequest {
104|    pub verb: IntentVerb,
105|    pub target: String,
106|}
107|
108|impl IntentRequest {
109|    pub fn cache_key(&self) -> String {
110|        format!("{}:{}", self.verb.as_str(), self.target)
111|    }
112|}
113|
114|/// Deterministic decision returned by `IntentGate::evaluate`.
115|#[derive(Debug, Clone, Copy, PartialEq, Eq)]
116|pub enum IntentDecision {
117|    /// Safe/trusted intent matched the `<1 ms` deterministic Plan Cache (zero LLM needed).
118|    AllowCached,
119|    /// Validated intent allowed to proceed inside its scoped execution capsule.
120|    AllowExecute,
121|    /// Blocked pending explicit out-of-band human approval in the Quickshell HUD.
122|    RequireHumanApproval,
123|    /// Rejected due to unsafe target characters (possible command injection).
124|    DenyInvalidSyntax,
125|    /// Locked after 3 consecutive failed/reverted intents until human reset.
126|    DenyCircuitBreakerLocked,
127|    /// Hard-blocked to prevent exfiltration when `TAINT_SECRET_READ` attempts `network_connect`.
128|    DenySecretExfiltration,
129|}
130|
131|impl IntentDecision {
132|    pub fn as_str(self) -> &'static str {
133|        match self {
134|            Self::AllowCached => "ALLOW_CACHED",
135|            Self::AllowExecute => "ALLOW_EXECUTE",
136|            Self::RequireHumanApproval => "REQUIRE_HUMAN_APPROVAL",
137|            Self::DenyInvalidSyntax => "DENY_INVALID_SYNTAX",
138|            Self::DenyCircuitBreakerLocked => "DENY_CIRCUIT_BREAKER_LOCKED",
139|            Self::DenySecretExfiltration => "DENY_SECRET_EXFILTRATION",
140|        }
141|    }
142|}
143|
144|/// Returns true if a path targets sensitive credential material or uses `..` traversal.
145|pub fn is_sensitive_path(path: &str) -> bool {
146|    let lower = path.replace('\\', "/").to_lowercase();
147|    if lower.contains("..") {
148|        return true;
149|    }
150|    const PATTERNS: &[&str] = &[
151|        ".ssh",
152|        "/etc/shadow",
153|        ".gnupg",
154|        ".aws",
155|        "id_rsa",
156|        "id_ed25519",
157|    ];
158|    PATTERNS.iter().any(|p| lower.contains(p))
159|}
160|
161|/// Validates target strings against a strict safe allowlist (`[A-Za-z0-9._@:-]`, max 64 chars).
162|///
163|/// Single-pass O(n): tracks consecutive dots while validating the byte alphabet, avoiding
164|/// a redundant `contains("..")` scan (OPT-022).
165|pub fn is_safe_target(target: &str) -> bool {
166|    if target.is_empty() || target.len() > 64 {
167|        return false;
168|    }
169|    let mut consecutive_dots: u32 = 0;
170|    target.bytes().all(|b| {
171|        if b == b'.' {
172|            consecutive_dots += 1;
173|            if consecutive_dots >= 2 {
174|                return false;
175|            }
176|        } else {
177|            consecutive_dots = 0;
178|        }
179|        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b':' | b'-')
180|    })
181|}
182|
183|/// Strict allowlist for systemd units that `ControlService` may manage.
184|/// Only `aios-*` plus known AI-OS/runtime units are permitted.
185|pub fn is_allowed_service(unit: &str) -> bool {
186|    if unit.is_empty() || unit.len() > 64 {
187|        return false;
188|    }
189|    if unit.contains("..") || unit.contains('/') || unit.contains(';') || unit.contains('|') {
190|        return false;
191|    }
192|    if unit.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
193|        return false;
194|    }
195|    // aios-* prefix is allowed
196|    if unit.starts_with("aios-") {
197|        return unit
198|            .bytes()
199|            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'));
200|    }
201|    // Exact-match named AI-OS/runtime services
202|    matches!(
203|        unit,
204|        "ai-gpu-router.service"
205|            | "ai-cpu-router.service"
206|            | "ai-osd.service"
207|            | "ai-voice.service"
208|            | "ai-hw-probe.service"
209|            | "ai-os-airgap.service"
210|            | "ai-os-thermal-guard.service"
211|            | "ai-os-thermal-guard.timer"
212|            | "ai-os-ghostpill.service"
213|            | "ollama.service"
214|            | "podman.socket"
215|    )
216|}
217|
218|/// Strict allowlist for Podman container names/IDs passed to `InspectContainer`.
219|/// Forbids leading `-` to prevent option injection even though argv is fixed.
220|pub fn is_allowed_container(target: &str) -> bool {
221|    if target.is_empty() || target.len() > 128 || target.starts_with('-') {
222|        return false;
223|    }
224|    if target.contains("..") {
225|        return false;
226|    }
227|    target
228|        .bytes()
229|        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
230|}
231|
232|/// Canonical mutable state root declared by `os/Containerfile` and `tmpfiles.d`.
233|pub const CANONICAL_STATE_ROOT: &str = "/var/lib/ai-os";
234|/// Canonical user home root on immutable bootc hosts.
235|pub const CANONICAL_HOME_ROOT: &str = "/var/home";
236|
237|/// Returns true if a path is inside the scoped read/write jail.
238|/// Allowed roots: `/var/home`, `/var/lib/ai-os`. Legacy `/var/lib/aios` and
239|/// shared temporary roots are rejected.
240|pub fn is_scoped_path(path: &str) -> bool {
241|    let normalized = path.replace('\\', "/");
242|    // Reject NUL/control bytes, traversal, and absolute escapes
243|    if normalized.is_empty() || normalized.bytes().any(|b| b == 0 || b < 0x20) {
244|        return false;
245|    }
246|    if normalized.contains("..") {
247|        return false;
248|    }
249|    // Must be absolute and match an exact allowed root or a child under it.
250|    let in_home = normalized == CANONICAL_HOME_ROOT
251|        || normalized
252|            .strip_prefix(CANONICAL_HOME_ROOT)
253|            .is_some_and(|rest| rest.starts_with('/'));
254|    let in_state = normalized == CANONICAL_STATE_ROOT
255|        || normalized
256|            .strip_prefix(CANONICAL_STATE_ROOT)
257|            .is_some_and(|rest| rest.starts_with('/'));
258|    in_home || in_state
259|}
260|
261|/// Central deterministic safety shutter guarding all OS mutations.
262|#[derive(Debug, Clone)]
263|pub struct IntentGate {
264|    plan_cache: BTreeSet<String>,
265|    plan_cache_order: Vec<String>,
266|    plan_cache_max: usize,
267|    consecutive_failures: u32,
268|    max_strikes: u32,
269|}
270|
271|const DEFAULT_PLAN_CACHE_MAX: usize = 1024;
272|
273|impl Default for IntentGate {
274|    fn default() -> Self {
275|        Self::new(3)
276|    }
277|}
278|
279|impl IntentGate {
280|    pub fn new(max_strikes: u32) -> Self {
281|        let mut plan_cache = BTreeSet::new();
282|        let mut plan_cache_order = Vec::new();
283|        for key in [
284|            "yield_vram_for_game:gpu-router",
285|            "query_status:system",
286|            "clean_shader_cache:steam",
287|        ] {
288|            plan_cache.insert(key.to_string());
289|            plan_cache_order.push(key.to_string());
290|        }
291|        Self {
292|            plan_cache,
293|            plan_cache_order,
294|            plan_cache_max: DEFAULT_PLAN_CACHE_MAX,
295|            consecutive_failures: 0,
296|            max_strikes,
297|        }
298|    }
299|
300|    pub fn is_locked(&self) -> bool {
301|        self.consecutive_failures >= self.max_strikes
302|    }
303|
304|    pub fn consecutive_failures(&self) -> u32 {
305|        self.consecutive_failures
306|    }
307|
308|    pub fn plan_cache_len(&self) -> usize {
309|        self.plan_cache.len()
310|    }
311|
312|    pub fn plan_cache_max(&self) -> usize {
313|        self.plan_cache_max
314|    }
315|
316|    /// Zero-allocation plan cache lookup: probes with a borrowed `(verb, target)` pair
317|    /// instead of constructing a `String` cache key (OPT-021).
318|    ///
319|    /// Builds the `verb:target` key on a 128-byte stack buffer (safe target length is
320|    /// capped at 64 bytes by `is_safe_target`) and leverages `BTreeSet<String>`'s
321|    /// `Borrow<str>` impl so no heap allocation occurs. Keys longer than the stack
322|    /// buffer simply report a miss; callers still validate targets via `is_safe_target`.
323|    pub fn plan_cache_contains_borrowed(&self, verb: &str, target: &str) -> bool {
324|        let verb_bytes = verb.as_bytes();
325|        let target_bytes = target.as_bytes();
326|        let key_len = verb_bytes.len() + 1 + target_bytes.len();
327|        if key_len > 128 {
328|            return false;
329|        }
330|        let mut key = [0u8; 128];
331|        key[..verb_bytes.len()].copy_from_slice(verb_bytes);
332|        key[verb_bytes.len()] = b':';
333|        key[verb_bytes.len() + 1..key_len].copy_from_slice(target_bytes);
334|        // Stack buffer contains the full bytes of `verb`, `:`, and `target` (all valid
335|        // UTF-8) when within bounds, so validation is cheap and avoids any unsafe code.
336|        match core::str::from_utf8(&key[..key_len]) {
337|            Ok(key_str) => self.plan_cache.contains(key_str),
338|            Err(_) => false,
339|        }
340|    }
341|
342|    pub fn cache_plan(&mut self, req: &IntentRequest) {
343|        if !is_safe_target(&req.target) {
344|            return;
345|        }
346|        let key = req.cache_key();
347|        if self.plan_cache.insert(key.clone()) {
348|            self.plan_cache_order.push(key);
349|        }
350|        while self.plan_cache.len() > self.plan_cache_max {
351|            if let Some(oldest) = self.plan_cache_order.first().cloned() {
352|                self.plan_cache.remove(&oldest);
353|                self.plan_cache_order.retain(|k| k != &oldest);
354|            } else {
355|                break;
356|            }
357|        }
358|    }
359|
360|    pub fn record_failure(&mut self) {
361|        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
362|    }
363|
364|    pub fn record_success(&mut self) {
365|        if !self.is_locked() {
366|            self.consecutive_failures = 0;
367|        }
368|    }
369|
370|    pub fn reset_lock(&mut self) {
371|        self.consecutive_failures = 0;
372|    }
373|
374|    /// Evaluates an intent deterministically outside the LLM.
375|    pub fn evaluate(&self, req: &IntentRequest, context_taints: &[TrustLevel]) -> IntentDecision {
376|        if self.is_locked() {
377|            return IntentDecision::DenyCircuitBreakerLocked;
378|        }
379|        if !is_safe_target(&req.target) {
380|            return IntentDecision::DenyInvalidSyntax;
381|        }
382|        if req.verb.always_requires_hitl() {
383|            return IntentDecision::RequireHumanApproval;
384|        }
385|        let has_secret_read = context_taints.contains(&TrustLevel::TaintedSecretRead);
386|        if has_secret_read && req.verb == IntentVerb::NetworkConnect {
387|            return IntentDecision::DenySecretExfiltration;
388|        }
389|        let is_tainted = has_secret_read
390|            || context_taints.contains(&TrustLevel::TaintedExternal);
391|        if is_tainted && req.verb.is_mutating() {
392|            return IntentDecision::RequireHumanApproval;
393|        }
394|        if self.plan_cache_contains_borrowed(req.verb.as_str(), &req.target) {
395|            IntentDecision::AllowCached
396|        } else {
397|            IntentDecision::AllowExecute
398|        }
399|    }
400|}
401|
402|// [stripped #[cfg(test)] L402..L693; pass --include-tests to inspect]
```

### FILE: `crates/ai-osd-core/src/memory.rs`
```rs
1|//! Typed memory schema, hybrid BM25 + vector Reciprocal Rank Fusion (RRF), and FSRS decay.
2|
3|use std::collections::HashMap;
4|
5|use crate::intent::TrustLevel;
6|
7|/// Typed memory categories replacing flat append-only chat logs.
8|#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
9|pub enum MemoryKind {
10|    Fact,
11|    Rule,
12|    Incident,
13|    Skill,
14|    Hypothesis,
15|}
16|
17|/// Structured memory entry persisted in SQLite (`sqlite-vec` + `FTS5`) in Stage 1+.
18|#[derive(Debug, Clone, PartialEq)]
19|pub struct MemoryEntry {
20|    pub id: u64,
21|    pub kind: MemoryKind,
22|    pub trust: TrustLevel,
23|    pub content: String,
24|    pub source: String,
25|    pub stability_days: f32,
26|    pub importance: f32,
27|}
28|
29|/// Combines ranked ID lists from SQLite `FTS5` (BM25) and `sqlite-vec` using Reciprocal Rank Fusion.
30|///
31|/// Higher score = stronger hybrid match. Standard smoothing constant `k = 60.0`.
32|///
33|/// Pre-sizes the internal `HashMap` (OPT-024) to avoid re-allocations and uses
34|/// `f32::total_cmp` for branchless NaN-safe score ordering.
35|pub fn reciprocal_rank_fusion(bm25_ids: &[u64], vec_ids: &[u64], k: f32) -> Vec<(u64, f32)> {
36|    let mut scores: HashMap<u64, f32> =
37|        HashMap::with_capacity(bm25_ids.len() + vec_ids.len());
38|    let k = if k <= 0.0 { 60.0 } else { k };
39|
40|    for (rank, id) in bm25_ids.iter().enumerate() {
41|        *scores.entry(*id).or_insert(0.0) += 1.0 / (k + (rank as f32) + 1.0);
42|    }
43|    for (rank, id) in vec_ids.iter().enumerate() {
44|        *scores.entry(*id).or_insert(0.0) += 1.0 / (k + (rank as f32) + 1.0);
45|    }
46|
47|    let mut ranked: Vec<(u64, f32)> = scores.into_iter().collect();
48|    ranked.sort_by(|a, b| {
49|        b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0))
50|    });
51|    ranked
52|}
53|
54|/// Exponential FSRS-inspired retention score in `(0.0, 1.0]` used during overnight consolidation.
55|pub fn retention_score(days_elapsed: f32, stability_days: f32) -> f32 {
56|    if days_elapsed <= 0.0 {
57|        return 1.0;
58|    }
59|    let s = stability_days.max(0.1);
60|    (-days_elapsed / s).exp()
61|}
62|
63|/// Minimum retention score required to keep a `Hypothesis` during consolidation.
64|pub const HYPOTHESIS_PRUNE_THRESHOLD: f32 = 0.15;
65|
66|/// Ratio above which `exp(-ratio)` is guaranteed `< HYPOTHESIS_PRUNE_THRESHOLD`.
67|/// `-ln(0.15) ≈ 1.89712`; `1.8972` is rounded up so the fast path never prunes an
68|/// entry whose true retention score is still `>= 0.15`.
69|const HYPOTHESIS_PRUNE_RATIO: f32 = 1.897_2;
70|
71|/// Fast-path hypothesis prune check (OPT-026): when `days_elapsed / stability_days > 1.8972`,
72|/// `exp(-ratio) < 0.15` (== HYPOTHESIS_PRUNE_THRESHOLD), so the hypothesis is definitely stale
73|/// without calling the transcendental `exp()`. A `false` result is not a keep decision; callers
74|/// must still fall back to `retention_score()` for the exact threshold comparison.
75|pub fn should_prune_hypothesis(days_elapsed: f32, stability_days: f32) -> bool {
76|    if days_elapsed <= 0.0 {
77|        return false;
78|    }
79|    let s = stability_days.max(0.1);
80|    days_elapsed / s > HYPOTHESIS_PRUNE_RATIO
81|}
82|
83|fn is_trusted(trust: TrustLevel) -> bool {
84|    matches!(trust, TrustLevel::TrustedUser | TrustLevel::TrustedSystem)
85|}
86|
87|/// Consolidates memory entries in deterministic order:
88|/// - Prunes `MemoryKind::Hypothesis` entries whose retention score falls below `0.15`.
89|/// - Deduplicates entries sharing the same `(kind, normalized content)`.
90|/// - Never allows a `TaintedExternal` entry to overwrite a `TrustedUser`/`TrustedSystem` entry.
91|///   Conversely, a trusted entry upgrades an existing tainted duplicate.
92|///   Equal-trust duplicates keep the entry with higher `importance` (tie-broken by `stability_days`).
93|pub fn consolidate_entries(entries: &[MemoryEntry], days_elapsed: f32) -> Vec<MemoryEntry> {
94|    let mut out: Vec<MemoryEntry> = Vec::new();
95|    let mut index_by_key: HashMap<(MemoryKind, String), usize> = HashMap::new();
96|
97|    for entry in entries {
98|        // OPT-026: fast-path prune check avoids the `exp()` call for clearly stale
99|        // hypotheses; near the threshold fall back to the exact retention score.
100|        if entry.kind == MemoryKind::Hypothesis
101|            && (should_prune_hypothesis(days_elapsed, entry.stability_days)
102|                || retention_score(days_elapsed, entry.stability_days)
103|                    < HYPOTHESIS_PRUNE_THRESHOLD)
104|        {
105|            continue;
106|        }
107|
108|        let normalized_key = (entry.kind, entry.content.trim().to_lowercase());
109|        if let Some(&idx) = index_by_key.get(&normalized_key) {
110|            let existing = &out[idx];
111|            let existing_trusted = is_trusted(existing.trust);
112|            let incoming_trusted = is_trusted(entry.trust);
113|
114|            // OPT-025: check trust precedence before cloning or allocating.
115|            // Trusted always wins over tainted regardless of importance.
116|            let should_replace = match (existing_trusted, incoming_trusted) {
117|                (true, false) => false,
118|                (false, true) => true,
119|                _ => {
120|                    entry.importance > existing.importance
121|                        || (entry.importance == existing.importance
122|                            && entry.stability_days > existing.stability_days)
123|                }
124|            };
125|
126|            if should_replace {
127|                out[idx] = entry.clone();
128|            }
129|        } else {
130|            index_by_key.insert(normalized_key, out.len());
131|            out.push(entry.clone());
132|        }
133|    }
134|
135|    out
136|}
137|
138|// [stripped #[cfg(test)] L138..L346; pass --include-tests to inspect]
```

### FILE: `crates/ai-osd-core/src/protocol.rs`
```rs
1|//! Typed Varlink-style JSON-RPC protocol contract between `ai-osd` and clients (`ai-ctl`, HUD).
2|
3|/// Socket path used on Linux production systems.
4|pub const DEFAULT_SOCKET_PATH: &str = "/run/ai-os/ai-osd.sock";
5|
6|/// RPC methods exposed by `ai-osd`.
7|#[derive(Debug, Clone, Copy, PartialEq, Eq)]
8|pub enum RpcMethod {
9|    GetStatus,
10|    ProbeHardware,
11|    EvaluateIntent,
12|    YieldVramForGame,
13|    SelectInferencePlan,
14|    SystemStatus,
15|    ControlService,
16|    ListContainers,
17|    ScopedReadFile,
18|    ScopedWriteFile,
19|    UpgradeBootc,
20|    InspectContainer,
21|    HudState,
22|    HudWatch,
23|}
24|
25|impl RpcMethod {
26|    pub fn as_str(self) -> &'static str {
27|        match self {
28|            Self::GetStatus => "org.aios.Engine.GetStatus",
29|            Self::ProbeHardware => "org.aios.Engine.ProbeHardware",
30|            Self::EvaluateIntent => "org.aios.Engine.EvaluateIntent",
31|            Self::YieldVramForGame => "org.aios.Engine.YieldVramForGame",
32|            Self::SelectInferencePlan => "org.aios.Engine.SelectInferencePlan",
33|            Self::SystemStatus => "org.aios.Engine.SystemStatus",
34|            Self::ControlService => "org.aios.Engine.ControlService",
35|            Self::ListContainers => "org.aios.Engine.ListContainers",
36|            Self::ScopedReadFile => "org.aios.Engine.ScopedReadFile",
37|            Self::ScopedWriteFile => "org.aios.Engine.ScopedWriteFile",
38|            Self::UpgradeBootc => "org.aios.Engine.UpgradeBootc",
39|            Self::InspectContainer => "org.aios.Engine.InspectContainer",
40|            Self::HudState => "org.aios.Engine.HudState",
41|            Self::HudWatch => "org.aios.Engine.HudWatch",
42|        }
43|    }
44|
45|    /// Parses a null-terminated RPC method string into an `RpcMethod`.
46|    /// Returns `None` for unknown methods.
47|    pub fn parse(raw: &str) -> Option<Self> {
48|        match raw {
49|            "org.aios.Engine.GetStatus" => Some(Self::GetStatus),
50|            "org.aios.Engine.ProbeHardware" => Some(Self::ProbeHardware),
51|            "org.aios.Engine.EvaluateIntent" => Some(Self::EvaluateIntent),
52|            "org.aios.Engine.YieldVramForGame" => Some(Self::YieldVramForGame),
53|            "org.aios.Engine.SelectInferencePlan" => Some(Self::SelectInferencePlan),
54|            _ => None,
55|        }
56|    }
57|}
58|
59|/// Request priority levels for deterministic preemption.
60|/// Priority order (highest to lowest): `GameYield` > `InteractiveUser` > `BackgroundIndex`.
61|#[derive(Debug, Clone, Copy, PartialEq, Eq)]
62|pub enum RequestPriority {
63|    GameYield,
64|    InteractiveUser,
65|    BackgroundIndex,
66|}
67|
68|impl RequestPriority {
69|    /// Returns true strictly when `incoming` has higher priority than `active`.
70|    pub fn should_preempt(active: Self, incoming: Self) -> bool {
71|        incoming.as_priority_level() > active.as_priority_level()
72|    }
73|
74|    pub fn as_priority_level(self) -> u8 {
75|        match self {
76|            Self::GameYield => 3,
77|            Self::InteractiveUser => 2,
78|            Self::BackgroundIndex => 1,
79|        }
80|    }
81|}
82|
83|/// Typed JSON-RPC request frame emitted by `libaios` clients (`ai-ctl`, HUD, SDK).
84|#[derive(Debug, Clone, PartialEq, Eq)]
85|pub struct RpcRequest {
86|    pub method: RpcMethod,
87|    pub priority: RequestPriority,
88|    pub payload_json: String,
89|}
90|
91|/// Formats a minimal JSON-RPC request envelope.
92|pub fn format_request_json(req: &RpcRequest) -> String {
93|    format!(
94|        "{{\"method\":\"{}\",\"priority\":{},\"params\":{}}}",
95|        req.method.as_str(),
96|        req.priority.as_priority_level(),
97|        req.payload_json
98|    )
99|}
100|
101|/// Formats a minimal JSON-RPC response envelope into a caller-reused `String` buffer
102|/// (OPT-023). Eliminates intermediate `String` allocations per Varlink JSON-RPC frame.
103|///
104|/// # Example
105|/// ```rust
106|/// use ai_osd_core::protocol::{RpcMethod, write_response_json};
107|/// let mut buf = String::with_capacity(256);
108|/// write_response_json(RpcMethod::GetStatus, true, "{\"ready\":true}", &mut buf);
109|/// assert_eq!(buf, "{\"method\":\"org.aios.Engine.GetStatus\",\"ok\":true,\"result\":{\"ready\":true}}");
110|/// buf.clear();
111|/// write_response_json(RpcMethod::EvaluateIntent, false, "{\"error\":\"denied\"}", &mut buf);
112|/// ```
113|pub fn write_response_json(method: RpcMethod, ok: bool, payload_json: &str, buf: &mut String) {
114|    buf.clear();
115|    buf.reserve(payload_json.len() + 64);
116|    buf.push_str("{\"method\":\"");
117|    buf.push_str(method.as_str());
118|    buf.push_str("\",\"ok\":");
119|    buf.push_str(if ok { "true" } else { "false" });
120|    buf.push_str(",\"result\":");
121|    buf.push_str(payload_json);
122|    buf.push('}');
123|}
124|
125|/// Formats a minimal JSON-RPC response envelope (convenience wrapper that allocates).
126|pub fn format_response_json(method: RpcMethod, ok: bool, payload_json: &str) -> String {
127|    let mut buf = String::with_capacity(payload_json.len() + 64);
128|    write_response_json(method, ok, payload_json, &mut buf);
129|    buf
130|}
131|
132|/// Extended HudState schema (backward-compatible camelCase JSON keys).
133|#[derive(Debug, Clone, PartialEq, Eq)]
134|pub struct TaintDetail {
135|    pub bit: u32,
136|    pub source: String,
137|    pub reason: String,
138|}
139|
140|#[derive(Debug, Clone, PartialEq)]
141|pub struct QuboMetrics {
142|    pub energy: f64,
143|    pub iterations: u32,
144|    pub solve_time_us: u64,
145|    pub converged: bool,
146|}
147|
148|#[derive(Debug, Clone, PartialEq, Eq)]
149|pub struct A2UiScene {
150|    pub scene_type: String,
151|    pub transition_ms: u32,
152|    pub scene_data: String,
153|}
154|
155|#[derive(Debug, Clone, PartialEq)]
156|pub struct HudStateResponse {
157|    pub schema_version: u32,
158|    pub seq: u64,
159|    pub timestamp_ms: u64,
160|    pub gaming_yield_active: bool,
161|    pub taint_mask: u8,
162|    pub active_profile: String,
163|    pub ac_online: bool,
164|    pub a2ui_scene: A2UiScene,
165|    pub taint_details: Vec<TaintDetail>,
166|    pub qubo_metrics: QuboMetrics,
167|}
168|
169|impl HudStateResponse {
170|    pub const SCHEMA_VERSION: u32 = 1;
171|
172|    pub fn to_json(&self) -> String {
173|        format!(
174|            "{{\"schemaVersion\":{},\"seq\":{},\"timestampMs\":{},\"gamingYieldActive\":{},\"taintMask\":{},\"activeProfile\":\"{}\",\"acOnline\":{},\"a2uiScene\":{{\"sceneType\":\"{}\",\"transitionMs\":{},\"sceneData\":\"{}\"}},\"taintDetails\":{},\"quboMetrics\":{{\"energy\":{},\"iterations\":{},\"solveTimeUs\":{},\"converged\":{}}}}}",
175|            self.schema_version,
176|            self.seq,
177|            self.timestamp_ms,
178|            self.gaming_yield_active,
179|            self.taint_mask,
180|            json_escape_str(&self.active_profile),
181|            self.ac_online,
182|            json_escape_str(&self.a2ui_scene.scene_type),
183|            self.a2ui_scene.transition_ms,
184|            json_escape_str(&self.a2ui_scene.scene_data),
185|            taint_details_json(&self.taint_details),
186|            self.qubo_metrics.energy,
187|            self.qubo_metrics.iterations,
188|            self.qubo_metrics.solve_time_us,
189|            self.qubo_metrics.converged
190|        )
191|    }
192|}
193|
194|fn json_escape_str(raw: &str) -> String {
195|    let mut out = String::with_capacity(raw.len());
196|    for ch in raw.chars() {
197|        match ch {
198|            '\\' => out.push_str("\\\\"),
199|            '"' => out.push_str("\\\""),
200|            '\n' => out.push_str("\\n"),
201|            '\r' => out.push_str("\\r"),
202|            '\t' => out.push_str("\\t"),
203|            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
204|            c => out.push(c),
205|        }
206|    }
207|    out
208|}
209|
210|fn taint_details_json(details: &[TaintDetail]) -> String {
211|    if details.is_empty() {
212|        return "[]".to_string();
213|    }
214|    let mut parts = Vec::new();
215|    for d in details {
216|        parts.push(format!(
217|            "{{\"bit\":{},\"source\":\"{}\",\"reason\":\"{}\"}}",
218|            d.bit,
219|            json_escape_str(&d.source),
220|            json_escape_str(&d.reason)
221|        ));
222|    }
223|    format!("[{}]", parts.join(","))
224|}
225|
226|/// Extracts the boolean `"ok"` field from a JSON-RPC response envelope.
227|pub fn parse_response_ok(raw: &str) -> Option<bool> {
228|    let idx = raw.find("\"ok\"")?;
229|    let after_key = raw[idx + 4..].trim_start();
230|    let after_colon = after_key.strip_prefix(':')?.trim_start();
231|    if let Some(rest) = after_colon.strip_prefix("true") {
232|        if rest.is_empty() || matches!(rest.chars().next(), Some(',' | '}' | ' ' | '\t' | '\r' | '\n')) {
233|            return Some(true);
234|        }
235|    } else if let Some(rest) = after_colon.strip_prefix("false") {
236|        if rest.is_empty() || matches!(rest.chars().next(), Some(',' | '}' | ' ' | '\t' | '\r' | '\n')) {
237|            return Some(false);
238|        }
239|    }
240|    None
241|}
242|
243|// [stripped #[cfg(test)] L243..L468; pass --include-tests to inspect]
```

### FILE: `crates/ai-osd-core/src/sandbox.rs`
```rs
1|//! Linux ephemeral worker confinement (CPU affinity, Landlock ABI V5, seccomp-BPF).
2|//!
3|//! Non-Linux or non-`linux-baremetal` builds fail closed explicitly so no worker
4|//! path can silently execute unconfined.
5|
6|use crate::intent::is_sensitive_path;
7|use std::path::Path;
8|
9|/// Error prefix returned when the platform/feature build cannot enforce confinement.
10|pub const UNSUPPORTED_PLATFORM_ERROR: &str =
11|    "sandbox_unsupported_platform: worker confinement requires Linux with linux-baremetal feature";
12|
13|#[derive(Debug, Clone)]
14|pub struct WorkerSandboxSpec<'a> {
15|    pub repo_ro_path: &'a Path,
16|    pub overlay_upper_rw: &'a Path,
17|    pub smt_cpus: &'a [usize], // Dynamically probed secondary SMT siblings
18|}
19|
20|/// Validates sandbox directory boundaries and CPU list on all platforms.
21|pub fn validate_sandbox_spec(spec: &WorkerSandboxSpec<'_>) -> Result<(), String> {
22|    if spec.smt_cpus.is_empty() {
23|        return Err("invalid_sandbox_spec: smt_cpus must not be empty".to_string());
24|    }
25|    validate_sandbox_dir(spec.repo_ro_path, "repo_ro_path")?;
26|    validate_sandbox_dir(spec.overlay_upper_rw, "overlay_upper_rw")?;
27|    Ok(())
28|}
29|
30|fn validate_sandbox_dir(path: &Path, label: &str) -> Result<(), String> {
31|    let raw = path.to_string_lossy();
32|    if raw.is_empty() || raw.contains("..") {
33|        return Err(format!("invalid_sandbox_spec: unsafe {label}"));
34|    }
35|    if is_sensitive_path(&raw) {
36|        return Err(format!("invalid_sandbox_spec: sensitive {label}"));
37|    }
38|    if !path.is_dir() {
39|        return Err(format!("invalid_sandbox_spec: {label} is not a directory"));
40|    }
41|    Ok(())
42|}
43|
44|#[cfg(all(target_os = "linux", feature = "linux-baremetal"))]
45|pub fn confine_ephemeral_worker(spec: &WorkerSandboxSpec<'_>) -> Result<(), String> {
46|    validate_sandbox_spec(spec)?;
47|    pin_worker_cpus(spec.smt_cpus)?;
48|    apply_landlock_v5(spec)?;
49|    apply_seccomp_floor()?;
50|    Ok(())
51|}
52|
53|#[cfg(all(target_os = "linux", feature = "linux-baremetal"))]
54|fn pin_worker_cpus(requested: &[usize]) -> Result<(), String> {
55|    use nix::sched::{sched_getaffinity, sched_setaffinity, CpuSet};
56|    use nix::unistd::Pid;
57|
58|    let allowed =
59|        sched_getaffinity(Pid::from_raw(0)).map_err(|e| format!("getaffinity err: {e}"))?;
60|    let mut cpu_set = CpuSet::new();
61|    let mut count = 0usize;
62|    for &cpu in requested {
63|        if allowed.is_set(cpu).unwrap_or(false) {
64|            cpu_set.set(cpu).map_err(|e| format!("cpuset err: {e}"))?;
65|            count += 1;
66|        }
67|    }
68|    if count == 0 {
69|        return Err("no requested smt_cpus are online".to_string());
70|    }
71|    sched_setaffinity(Pid::from_raw(0), &cpu_set).map_err(|e| format!("affinity err: {e}"))?;
72|    Ok(())
73|}
74|
75|#[cfg(all(target_os = "linux", feature = "linux-baremetal"))]
76|fn apply_landlock_v5(spec: &WorkerSandboxSpec<'_>) -> Result<(), String> {
77|    use landlock::{
78|        Access, AccessFs, AccessNet, PathBeneath, PathFd, Ruleset, RulesetAttr,
79|        RulesetCreatedAttr, RulesetStatus, ABI,
80|    };
81|
82|    let abi = ABI::V5;
83|    let ro_access = AccessFs::from_read(abi);
84|    let rw_access = AccessFs::from_all(abi);
85|    let net_access = AccessNet::from_all(abi);
86|
87|    let mut ruleset = Ruleset::default()
88|        .handle_access(rw_access)
89|        .map_err(|e| format!("landlock handle_access: {e}"))?
90|        .handle_access(net_access)
91|        .map_err(|e| format!("landlock handle_access net: {e}"))?
92|        .create()
93|        .map_err(|e| format!("landlock create: {e}"))?;
94|
95|    for ro_dir in [Path::new("/usr"), spec.repo_ro_path] {
96|        let fd = PathFd::new(ro_dir).map_err(|e| format!("open ro {ro_dir:?}: {e}"))?;
97|        ruleset = ruleset
98|            .add_rule(PathBeneath::new(fd, ro_access))
99|            .map_err(|e| format!("add ro rule: {e}"))?;
100|    }
101|    let rw_fd = PathFd::new(spec.overlay_upper_rw)
102|        .map_err(|e| format!("open rw {:?}: {e}", spec.overlay_upper_rw))?;
103|    ruleset = ruleset
104|        .add_rule(PathBeneath::new(rw_fd, rw_access))
105|        .map_err(|e| format!("add rw rule: {e}"))?;
106|    let status = ruleset
107|        .restrict_self()
108|        .map_err(|e| format!("restrict_self: {e}"))?;
109|    if matches!(status.ruleset, RulesetStatus::NotEnforced) {
110|        return Err("landlock_not_enforced".to_string());
111|    }
112|    Ok(())
113|}
114|
115|#[cfg(all(target_os = "linux", feature = "linux-baremetal"))]
116|fn apply_seccomp_floor() -> Result<(), String> {
117|    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, SeccompRule};
118|    use std::collections::BTreeMap;
119|
120|    // ADR-003 Layer 1 static syscall floor + outbound connect() block -> EPERM.
121|    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
122|    for syscall_nr in [
123|        libc::SYS_connect,
124|        libc::SYS_ptrace,
125|        libc::SYS_bpf,
126|        libc::SYS_mount,
127|        libc::SYS_kexec_load,
128|        libc::SYS_io_uring_setup,
129|        libc::SYS_userfaultfd,
130|    ] {
131|        rules.insert(syscall_nr as i64, Vec::default());
132|    }
133|    let filter = SeccompFilter::new(
134|        rules,
135|        SeccompAction::Allow,
136|        SeccompAction::Errno(libc::EPERM as u32),
137|        std::env::consts::ARCH
138|            .try_into()
139|            .map_err(|e| format!("arch: {e}"))?,
140|    )
141|    .map_err(|e| format!("seccomp build: {e}"))?;
142|    let bpf: BpfProgram = filter
143|        .try_into()
144|        .map_err(|e| format!("seccomp compile: {e}"))?;
145|    seccompiler::apply_filter(&bpf).map_err(|e| format!("seccomp apply: {e}"))?;
146|    Ok(())
147|}
148|
149|#[cfg(not(all(target_os = "linux", feature = "linux-baremetal")))]
150|pub fn confine_ephemeral_worker(spec: &WorkerSandboxSpec<'_>) -> Result<(), String> {
151|    validate_sandbox_spec(spec)?;
152|    Err(UNSUPPORTED_PLATFORM_ERROR.to_string())
153|}
154|
155|// [stripped #[cfg(test)] L155..L208; pass --include-tests to inspect]
```

### FILE: `crates/ai-osd-core/src/security.rs`
```rs
1|//! Cross-platform CaMeL per-cgroup taint state and Lethal Trifecta policy (v2.5).
2|
3|use std::collections::HashMap;
4|use std::sync::{Arc, RwLock};
5|
6|pub const TAINT_CLEAN: u8 = 0x0;
7|pub const TAINT_EXTERNAL: u8 = 0x1;
8|pub const TAINT_SECRET_READ: u8 = 0x2;
9|pub const TAINT_LETHAL_TRIFECTA: u8 = TAINT_EXTERNAL | TAINT_SECRET_READ; // 0x3
10|
11|#[derive(Debug, Clone, PartialEq, Eq)]
12|pub enum IntentVerdict {
13|    Allow,
14|    RequireHumanApproval { reason: String },
15|    Deny { errno: i32, reason: String },
16|}
17|
18|#[derive(Debug, Clone, PartialEq, Eq)]
19|pub enum SocketDomain {
20|    Unix,
21|    Inet,
22|    Inet6,
23|    Other(u16),
24|}
25|
26|#[derive(Debug, Default, Clone)]
27|pub struct CgroupTaintTable {
28|    inner: Arc<RwLock<HashMap<u64, u8>>>,
29|}
30|
31|impl CgroupTaintTable {
32|    pub fn new() -> Self {
33|        Self::default()
34|    }
35|
36|    pub fn taint(&self, cgroup_id: u64, flags: u8) -> u8 {
37|        let mut guard = self.inner.write().expect("taint lock poisoned");
38|        let entry = guard.entry(cgroup_id).or_insert(TAINT_CLEAN);
39|        *entry |= flags;
40|        *entry
41|    }
42|
43|    pub fn get(&self, cgroup_id: u64) -> u8 {
44|        let guard = self.inner.read().expect("taint lock poisoned");
45|        *guard.get(&cgroup_id).unwrap_or(&TAINT_CLEAN)
46|    }
47|
48|    pub fn clear(&self, cgroup_id: u64) {
49|        let mut guard = self.inner.write().expect("taint lock poisoned");
50|        guard.remove(&cgroup_id);
51|    }
52|
53|    /// Evaluates socket egress for a cgroup. Blocks non-AF_UNIX with -EPERM (1)
54|    /// whenever TAINT_EXTERNAL | TAINT_SECRET_READ (0x3) is active.
55|    pub fn evaluate_socket_connect(&self, cgroup_id: u64, domain: SocketDomain) -> IntentVerdict {
56|        let state = self.get(cgroup_id);
57|        if (state & TAINT_LETHAL_TRIFECTA) == TAINT_LETHAL_TRIFECTA && domain != SocketDomain::Unix {
58|            return IntentVerdict::Deny {
59|                errno: 1, // -EPERM
60|                reason: format!(
61|                    "CaMeL Lethal Trifecta active (0x{state:02x}) on cgroup {cgroup_id}: non-AF_UNIX connect blocked"
62|                ),
63|            };
64|        }
65|        IntentVerdict::Allow
66|    }
67|
68|    /// Deterministic intent downgrade outside the LLM whenever external taint is present.
69|    pub fn gate_mutating_intent(&self, cgroup_id: u64, action: &str) -> IntentVerdict {
70|        let state = self.get(cgroup_id);
71|        if (state & TAINT_LETHAL_TRIFECTA) == TAINT_LETHAL_TRIFECTA {
72|            IntentVerdict::RequireHumanApproval {
73|                reason: format!(
74|                    "Lethal Trifecta (EXTERNAL|SECRET_READ) active on cgroup {cgroup_id} for `{action}`"
75|                ),
76|            }
77|        } else if (state & TAINT_EXTERNAL) != 0 {
78|            IntentVerdict::RequireHumanApproval {
79|                reason: format!("TAINTED_EXTERNAL active on cgroup {cgroup_id} for `{action}`"),
80|            }
81|        } else {
82|            IntentVerdict::Allow
83|        }
84|    }
85|}
86|
87|// [stripped #[cfg(test)] L87..L132; pass --include-tests to inspect]
```

### FILE: `crates/ai-osd-core/src/subagent.rs`
```rs
1|//! AI-OS v3.0 — Multi-CaMeL Blackboard subagent module (pure std, no unsafe).
2|//!
3|//! Provides a dual-channel blackboard separating trusted plans from
4|//! untrusted observations, a model key-value policy with checkpoint and
5|//! recurrent-bypass modes, dynamic probed SMT sibling enumeration, monotonic
6|//! OR taint propagation, child-result merging, and A2UI authorization.
7|
8|use std::collections::HashMap;
9|use std::sync::atomic::{AtomicU8, Ordering};
10|
11|/// Taint level: monotonic OR of parent and source taint.
12|#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
13|pub struct Taint(pub u8);
14|
15|impl Taint {
16|    pub const fn none() -> Self { Taint(0) }
17|    pub const fn tainted() -> Self { Taint(1) }
18|    /// Monotonic OR: taint can only increase, never decrease.
19|    pub fn merge(self, other: Taint) -> Taint { Taint(self.0 | other.0) }
20|    pub fn is_tainted(self) -> bool { self.0 != 0 }
21|}
22|
23|/// Model key-value policy: checkpointable vs recurrent-bypass.
24|#[derive(Debug, Clone, Copy, PartialEq, Eq)]
25|pub enum ModelKvPolicy {
26|    Checkpointable,
27|    RecurrentBypass,
28|}
29|
30|/// Dual-channel blackboard: trusted plans vs untrusted observations.
31|#[derive(Debug, Clone, Default)]
32|pub struct BlackboardState {
33|    pub trusted_plan: HashMap<String, String>,
34|    pub untrusted_observations: HashMap<String, String>,
35|}
36|
37|impl BlackboardState {
38|    pub fn new() -> Self { Self::default() }
39|
40|    /// Insert into the trusted channel (caller-authorized).
41|    pub fn insert_trusted(&mut self, key: String, value: String) {
42|        self.trusted_plan.insert(key, value);
43|    }
44|
45|    /// Insert into the untrusted channel (observations from external sources).
46|    pub fn insert_untrusted(&mut self, key: String, value: String) {
47|        self.untrusted_observations.insert(key, value);
48|    }
49|
50|    /// Read with taint: untrusted observations propagate taint.
51|    pub fn get(&self, key: &str) -> (Option<&String>, Taint) {
52|        if let Some(v) = self.trusted_plan.get(key) {
53|            return (Some(v), Taint::none());
54|        }
55|        if let Some(v) = self.untrusted_observations.get(key) {
56|            return (Some(v), Taint::tainted());
57|        }
58|        (None, Taint::none())
59|    }
60|
61|    /// Merge a child result into the blackboard with taint propagation.
62|    pub fn merge_child_result(&mut self, child_id: &str, results: HashMap<String, String>, source_taint: Taint) {
63|        for (k, v) in results {
64|            let full_key = format!("{}:{}", child_id, k);
65|            // Taint is monotonic OR: child taint | source taint
66|            let taint = source_taint;
67|            if taint.is_tainted() {
68|                self.insert_untrusted(full_key, v);
69|            } else {
70|                self.insert_trusted(full_key, v);
71|            }
72|        }
73|    }
74|}
75|
76|/// Authorize a child agent to emit A2UI (agent-to-user-interface) messages.
77|/// Returns false if the child is tainted or exceeds the sibling bound.
78|pub fn authorize_child_a2ui(child_id: &str, child_taint: Taint, probed_smt_siblings: &[u16]) -> bool {
79|    if child_taint.is_tainted() {
80|        return false;
81|    }
82|    // Child must be within the probed SMT sibling set.
83|    let child_num: u16 = match child_id.strip_prefix("subagent-").and_then(|s| s.parse().ok()) {
84|        Some(n) => n,
85|        None => return false,
86|    };
87|    probed_smt_siblings.contains(&child_num)
88|}
89|
90|/// Global taint counter for monotonic OR tracking across the module.
91|static TAINT_COUNTER: AtomicU8 = AtomicU8::new(0);
92|
93|pub fn record_taint_event() {
94|    TAINT_COUNTER.fetch_add(1, Ordering::Relaxed);
95|}
96|
97|pub fn taint_count() -> u8 {
98|    TAINT_COUNTER.load(Ordering::Relaxed)
99|}
100|
101|// [stripped #[cfg(test)] L101..L169; pass --include-tests to inspect]
```

### FILE: `crates/ai-osd/src/btrfs_snapshot.rs`
```rs
1|//! Atomic Btrfs snapshot management under /var/lib/ai-os/snapshots/ (L-09).
2|
3|use std::path::{Path, PathBuf};
4|
5|pub const SNAPSHOT_ROOT: &str = "/var/lib/ai-os/snapshots";
6|
7|#[derive(Debug, Clone)]
8|pub struct SnapshotRecord {
9|    pub name: String,
10|    pub source_subvol: PathBuf,
11|    pub snapshot_path: PathBuf,
12|}
13|
14|/// Validates that all snapshot paths reside strictly inside `/var/lib/ai-os/snapshots/`
15|/// to preserve the immutable `/opt/ai-os/` root boundary.
16|pub fn validate_snapshot_destination(name: &str) -> Result<PathBuf, String> {
17|    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
18|        return Err("invalid snapshot identifier".into());
19|    }
20|    Ok(Path::new(SNAPSHOT_ROOT).join(name))
21|}
22|
23|#[cfg(all(target_os = "linux", feature = "linux-baremetal"))]
24|pub fn create_atomic_snapshot(source_subvol: &Path, name: &str) -> Result<SnapshotRecord, String> {
25|    use std::ffi::CString;
26|    use std::fs::OpenOptions;
27|    use std::os::fd::AsRawFd;
28|
29|    // BTRFS_IOC_SNAP_CREATE_V2 = _IOW(0x94, 23, struct btrfs_ioctl_vol_args_v2)
30|    const BTRFS_IOC_SNAP_CREATE_V2: libc::c_ulong = 0x5000_9417;
31|    const BTRFS_SUBVOL_RDONLY: u64 = 1 << 1;
32|
33|    #[repr(C)]
34|    struct BtrfsIoctlVolArgsV2 {
35|        fd: i64,
36|        transid: u64,
37|        flags: u64,
38|        unused: [u64; 4],
39|        name: [libc::c_char; 4088],
40|    }
41|
42|    let dest_path = validate_snapshot_destination(name)?;
43|    let parent_dir = Path::new(SNAPSHOT_ROOT);
44|    let src_file = OpenOptions::new()
45|        .read(true)
46|        .open(source_subvol)
47|        .map_err(|e| format!("open source subvol: {e}"))?;
48|    let dst_dir = OpenOptions::new()
49|        .read(true)
50|        .open(parent_dir)
51|        .map_err(|e| format!("open snapshot root: {e}"))?;
52|    let c_name = CString::new(name).map_err(|e| format!("cstring: {e}"))?;
53|
54|    let mut args = BtrfsIoctlVolArgsV2 {
55|        fd: src_file.as_raw_fd() as i64,
56|        transid: 0,
57|        flags: BTRFS_SUBVOL_RDONLY,
58|        unused: [0; 4],
59|        name: [0; 4088],
60|    };
61|    let bytes = c_name.as_bytes_with_nul();
62|    if bytes.len() > args.name.len() {
63|        return Err("snapshot name exceeds BTRFS_SUBVOL_NAME_MAX".into());
64|    }
65|    for (dst, &src) in args.name.iter_mut().zip(bytes.iter()) {
66|        *dst = src as libc::c_char;
67|    }
68|
69|    let rc = unsafe { libc::ioctl(dst_dir.as_raw_fd(), BTRFS_IOC_SNAP_CREATE_V2, &mut args) };
70|    if rc != 0 {
71|        return Err(format!(
72|            "BTRFS_IOC_SNAP_CREATE_V2 failed: {}",
73|            std::io::Error::last_os_error()
74|        ));
75|    }
76|
77|    Ok(SnapshotRecord {
78|        name: name.to_string(),
79|        source_subvol: source_subvol.to_path_buf(),
80|        snapshot_path: dest_path,
81|    })
82|}
83|
84|#[cfg(not(all(target_os = "linux", feature = "linux-baremetal")))]
85|pub fn create_atomic_snapshot(source_subvol: &Path, name: &str) -> Result<SnapshotRecord, String> {
86|    let dest_path = validate_snapshot_destination(name)?;
87|    Ok(SnapshotRecord {
88|        name: name.to_string(),
89|        source_subvol: source_subvol.to_path_buf(),
90|        snapshot_path: dest_path,
91|    })
92|}
93|
94|// [stripped #[cfg(test)] L94..L106; pass --include-tests to inspect]
```

### FILE: `crates/ai-osd/src/compiler_reflex.rs`
```rs
1|//! Zero-prompt compiler reflex diagnostics parser (L-09).
2|
3|#[derive(Debug, Clone, PartialEq, Eq)]
4|pub struct CompilerDiagnostic {
5|    pub file: String,
6|    pub line: u32,
7|    pub level: String,
8|    pub message: String,
9|}
10|
11|#[derive(Debug, Clone, PartialEq, Eq)]
12|pub struct GhostPillVerifiedEvent {
13|    pub repo_path: String,
14|    pub diagnostic_count: usize,
15|    pub unified_diff: String,
16|    pub smt_cores_used: Vec<usize>,
17|}
18|
19|/// Parses `cargo check --message-format=json` lines to extract compiler errors.
20|pub fn parse_cargo_json_errors(stdout: &str) -> Vec<CompilerDiagnostic> {
21|    let mut errors = Vec::new();
22|    for line in stdout.lines() {
23|        if !line.contains("\"reason\":\"compiler-message\"") {
24|            continue;
25|        }
26|        if !line.contains("\"level\":\"error\"") {
27|            continue;
28|        }
29|        errors.push(CompilerDiagnostic {
30|            file: extract_json_str(line, "file_name").unwrap_or_else(|| "unknown".into()),
31|            line: extract_json_u32(line, "line_start").unwrap_or(0),
32|            level: "error".into(),
33|            message: extract_json_str(line, "message").unwrap_or_else(|| "compile error".into()),
34|        });
35|    }
36|    errors
37|}
38|
39|fn extract_json_str(src: &str, key: &str) -> Option<String> {
40|    let needle = format!("\"{key}\":\"");
41|    let start = src.find(&needle)? + needle.len();
42|    let end = src[start..].find('"')? + start;
43|    Some(src[start..end].to_string())
44|}
45|
46|fn extract_json_u32(src: &str, key: &str) -> Option<u32> {
47|    let needle = format!("\"{key}\":");
48|    let start = src.find(&needle)? + needle.len();
49|    let digits: String = src[start..].chars().take_while(|c| c.is_ascii_digit()).collect();
50|    digits.parse().ok()
51|}
52|
53|// [stripped #[cfg(test)] L53..L70; pass --include-tests to inspect]
```

### FILE: `crates/ai-osd/src/main.rs`
```rs
1|use std::fs;
2|use std::io::{BufRead, Write};
3|use std::path::Path;
4|use std::sync::mpsc;
5|use std::time::{Duration, Instant};
6|
7|#[allow(dead_code)]
8|mod btrfs_snapshot;
9|#[allow(dead_code)]
10|mod compiler_reflex;
11|mod peer_auth;
12|mod taint;
13|mod worker;
14|
15|use ai_osd_core::hardware::{
16|    compute_profile, preset_kv_32k_mb, estimate_offload_advisory, evaluate_memory_pressure,
17|    evaluate_thermal_policy, parse_core_cpus_list, parse_psi_memory, render_hardware_json,
18|    select_lora_for_context, select_quant_preset, select_speculative_mode, HardwareProfile,
19|    HardwareProbeInput, MemoryTopology, TaskDifficulty, ThermalReading,
20|};
21|use ai_osd_core::intent::{
22|    is_allowed_container, is_allowed_service, is_safe_target, is_sensitive_path,
23|    IntentDecision, IntentGate, IntentRequest, IntentVerb, TrustLevel,
24|};
25|#[cfg(not(all(test, unix)))]
26|use ai_osd_core::intent::is_scoped_path;
27|
28|#[cfg(all(test, unix))]
29|static TEST_JAIL: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
30|
31|#[cfg(all(test, unix))]
32|fn is_scoped_path(raw: &str) -> bool {
33|    ai_osd_core::intent::is_scoped_path(raw)
34|        || (!raw.contains("..") && TEST_JAIL.get().is_some_and(|root| Path::new(raw).starts_with(root)))
35|}
36|
37|use ai_osd_core::protocol::{
38|    format_response_json, A2UiScene, HudStateResponse, QuboMetrics, RpcMethod, TaintDetail,
39|    DEFAULT_SOCKET_PATH,
40|};
41|use ai_osd_core::quantum_ising::{Qubo, solve_qubo_bifurcation};
42|#[cfg(unix)]
43|use peer_auth::PeerPolicy;
44|use std::sync::{Arc, RwLock};
45|use taint::{CallerContext, ServerTaintState};
46|
47|#[cfg(unix)]
48|use std::os::unix::net::UnixStream;
49|
50|/// Maximum stdout/stderr bytes captured from a fixed-argv OS helper command.
51|const COMMAND_OUTPUT_CAP_BYTES: usize = 64 * 1024;
52|/// Hard timeout for fixed-argv OS helper commands.
53|const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
54|/// Maximum scoped file read/write size (bytes).
55|const MAX_SCOPED_FILE_BYTES: usize = 1024 * 1024;
56|
57|/// Cached snapshot of the latest solved HudState.
58|/// Only recomputed when underlying inputs change or on explicit invalidation.
59|#[derive(Debug, Clone)]
60|pub struct HudStateSnapshot {
61|    pub state: HudStateResponse,
62|    pub last_inputs_hash: u64,
63|}
64|
65|impl Default for HudStateSnapshot {
66|    fn default() -> Self {
67|        Self {
68|            state: HudStateResponse {
69|                schema_version: HudStateResponse::SCHEMA_VERSION,
70|                seq: 0,
71|                timestamp_ms: 0,
72|                gaming_yield_active: false,
73|                taint_mask: 0,
74|                active_profile: "unknown".to_string(),
75|                ac_online: true,
76|                a2ui_scene: A2UiScene {
77|                    scene_type: "idle".to_string(),
78|                    transition_ms: 0,
79|                    scene_data: "{}".to_string(),
80|                },
81|                taint_details: vec![],
82|                qubo_metrics: QuboMetrics {
83|                    energy: 0.0,
84|                    iterations: 0,
85|                    solve_time_us: 0,
86|                    converged: false,
87|                },
88|            },
89|            last_inputs_hash: 0,
90|        }
91|    }
92|}
93|
94|/// Global cached solver state. Shared across RPC handlers for fast, non-blocking reads.
95|static HUD_STATE_CACHE: std::sync::OnceLock<Arc<RwLock<HudStateSnapshot>>> =
96|    std::sync::OnceLock::new();
97|
98|fn hud_state_cache() -> Arc<RwLock<HudStateSnapshot>> {
99|    HUD_STATE_CACHE
100|        .get_or_init(|| Arc::new(RwLock::new(HudStateSnapshot::default())))
101|        .clone()
102|}
103|
104|/// Compute a deterministic hash of all inputs that affect the HudState snapshot.
105|/// Includes AC power, shared BlackboardState contents, active profile, and taint mask.
106|fn compute_inputs_hash(taint_state: &ServerTaintState, runtime_dir: &str) -> u64 {
107|    use std::collections::hash_map::DefaultHasher;
108|    use std::hash::{Hash, Hasher};
109|
110|    let mut h = DefaultHasher::default();
111|
112|    // AC power state
113|    read_ac_online().hash(&mut h);
114|
115|    // Shared BlackboardState contents (sorted for deterministic ordering)
116|    let (trusted_vals, untrusted_vals) = taint_state.blackboard_hash_values();
117|    for v in &trusted_vals {
118|        v.hash(&mut h);
119|    }
120|    for v in &untrusted_vals {
121|        v.hash(&mut h);
122|    }
123|
124|    // Active profile
125|    let active_profile = taint_state
126|        .blackboard_value("active_profile")
127|        .unwrap_or_else(|| "deep-architect".into());
128|    active_profile.hash(&mut h);
129|
130|    // Server-derived aggregate taint mask
131|    taint_state.aggregate_taint_mask(runtime_dir).hash(&mut h);
132|
133|    h.finish()
134|}
135|
136|/// Force the cached HudState to be recomputed on the next call to
137|/// [`recompute_hud_state_if_changed`], regardless of input hash.
138|pub fn invalidate_hud_cache() {
139|    if let Some(cache) = HUD_STATE_CACHE.get() {
140|        let mut guard = cache.write().unwrap();
141|        guard.last_inputs_hash = 0;
142|    }
143|}
144|
145|/// Recompute the HudState snapshot if inputs have changed.
146|/// Returns the (possibly cached) snapshot.
147|fn recompute_hud_state_if_changed(
148|    taint_state: &ServerTaintState,
149|    runtime_dir: &str,
150|) -> HudStateResponse {
151|    let cache = hud_state_cache();
152|    let mut guard = cache.write().unwrap();
153|    let current_hash = compute_inputs_hash(taint_state, runtime_dir);
154|    if guard.last_inputs_hash == current_hash {
155|        return guard.state.clone();
156|    }
157|
158|    if taint_state.blackboard_value("gaming_yield").is_none() {
159|        taint_state.set_trusted_plan("gaming_yield".into(), "idle".into());
160|    }
161|    if taint_state.blackboard_value("active_profile").is_none() {
162|        taint_state.set_trusted_plan("active_profile".into(), "deep-architect".into());
163|    }
164|
165|    // Run QUBO to decide GPU yield scheduling.
166|    let mut qubo = Qubo::new(2);
167|    qubo.set(0, 0, 1.0);
168|    qubo.set(1, 1, 1.0);
169|    qubo.set(0, 1, -2.0);
170|    let start = std::time::Instant::now();
171|    let qubo_result = solve_qubo_bifurcation(&qubo, 100, 0.01, 2.0);
172|    let solve_time_us = start.elapsed().as_micros() as u64;
173|
174|    let gaming_yield_active = qubo_result.x[0] == 1;
175|    let taint_mask = taint_state.aggregate_taint_mask(runtime_dir);
176|    let mut taint_details = Vec::default();
177|    if taint_mask & 0x1 != 0 {
178|        taint_details.push(TaintDetail {
179|            bit: 0x1,
180|            source: "ocr_stream".to_string(),
181|            reason: "untrusted external text".to_string(),
182|        });
183|    }
184|    if taint_mask & 0x2 != 0 {
185|        taint_details.push(TaintDetail {
186|            bit: 0x2,
187|            source: "secret_read".to_string(),
188|            reason: "ssh key material accessed".to_string(),
189|        });
190|    }
191|    let active_profile = taint_state
192|        .blackboard_value("active_profile")
193|        .unwrap_or_else(|| "unknown".into());
194|    let ac_online = read_ac_online();
195|
196|    let seq = guard.state.seq + 1;
197|    let timestamp_ms = std::time::SystemTime::now()
198|        .duration_since(std::time::UNIX_EPOCH)
199|        .map_or(0, |d| d.as_millis() as u64);
200|
201|    let new_state = HudStateResponse {
202|        schema_version: HudStateResponse::SCHEMA_VERSION,
203|        seq,
204|        timestamp_ms,
205|        gaming_yield_active,
206|        taint_mask,
207|        active_profile: active_profile.clone(),
208|        ac_online,
209|        a2ui_scene: A2UiScene {
210|            scene_type: if gaming_yield_active {
211|                "yield_scheduled".to_string()
212|            } else {
213|                "idle_ferrofluid".to_string()
214|            },
215|            transition_ms: 300,
216|            scene_data: format!("{{\"gamingYieldActive\":{}}}", gaming_yield_active),
217|        },
218|        taint_details,
219|        qubo_metrics: QuboMetrics {
220|            energy: qubo_result.energy,
221|            iterations: qubo_result.iterations as u32,
222|            solve_time_us,
223|            converged: qubo_result.iterations > 0,
224|        },
225|    };
226|
227|    guard.state.clone_from(&new_state);
228|    guard.last_inputs_hash = current_hash;
229|    new_state
230|}
231|
232|/// Escapes a string for safe embedding inside a JSON string literal.
233|fn json_escape(raw: &str) -> String {
234|    let mut out = String::with_capacity(raw.len());
235|    for ch in raw.chars() {
236|        match ch {
237|            '\\' => out.push_str("\\\\"),
238|            '"' => out.push_str("\\\""),
239|            '\n' => out.push_str("\\n"),
240|            '\r' => out.push_str("\\r"),
241|            '\t' => out.push_str("\\t"),
242|            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
243|            c => out.push(c),
244|        }
245|    }
246|    out
247|}
248|
249|/// Default runtime directory where `ai-hw-probe` emits `hardware.json`.
250|const DEFAULT_RUNTIME_DIR: &str = "/run/ai-os";
251|/// Hardware profile file emitted by `ai-hw-probe`.
252|const HARDWARE_JSON: &str = "hardware.json";
253|
254|/// Reads the hardware profile emitted by `ai-hw-probe` from `<runtime_dir>/hardware.json`.
255|/// Returns `None` when the file is absent (Windows dev, pre-probe, or test environments).
256|///
257|/// Parsed manually because `ai-osd-core` is intentionally serde-free.
258|fn read_hardware_profile(runtime_dir: &str) -> Option<HardwareProfile> {
259|    let path = Path::new(runtime_dir).join(HARDWARE_JSON);
260|    let text = fs::read_to_string(&path).ok()?;
261|    let topology = extract_json_str(&text, "topology")?;
262|    let total_ram_mb = extract_json_u64(&text, "total_ram_mb")?;
263|    let uma_carveout_mb = extract_json_u64(&text, "uma_carveout_mb")?;
264|    let total_vram_mb = extract_json_u64(&text, "total_vram_mb")?;
265|    let vram_cap_mb = extract_json_u64(&text, "vram_cap_mb")?;
266|    let ram_ceiling_mb = extract_json_u64(&text, "ram_ceiling_mb")?;
267|    let physical_cores = extract_json_u64(&text, "physical_cores")? as usize;
268|    let external_dgpu_display = extract_json_bool(&text, "external_dgpu_display")?;
269|    let on_ac_power = extract_json_bool(&text, "on_ac_power")?;
270|    let d3cold_eligible = extract_json_bool(&text, "d3cold_eligible")?;
271|    let allow_30b_moe = extract_json_bool(&text, "allow_30b_moe")?;
272|    let bar1_total_mb = extract_json_u64(&text, "bar1_total_mb");
273|    let bar1_warning = extract_json_bool(&text, "bar1_warning").unwrap_or(false);
274|    let cpu_router_cores = extract_json_u32_array(&text, "cpu_router_cores").unwrap_or_default();
275|    let voice_cores = extract_json_u32_array(&text, "voice_cores").unwrap_or_default();
276|
277|    let topology = match topology.as_str() {
278|        "DISCRETE_VRAM" => MemoryTopology::DiscreteVram,
279|        "UNIFIED_MEM" => MemoryTopology::UnifiedMem,
280|        "TIER_0_SAFE_FLOOR" => MemoryTopology::Tier0SafeFloor,
281|        _ => return None,
282|    };
283|
284|    Some(HardwareProfile {
285|        topology,
286|        total_ram_mb,
287|        uma_carveout_mb,
288|        total_vram_mb,
289|        vram_cap_mb,
290|        ram_ceiling_mb,
291|        physical_cores,
292|        cpu_router_cores,
293|        voice_cores,
294|        external_dgpu_display,
295|        on_ac_power,
296|        d3cold_eligible,
297|        allow_30b_moe,
298|        bar1_total_mb,
299|        bar1_warning,
300|    })
301|}
302|
303|/// Extracts a `u64` value for a JSON key from flat JSON text.
304|fn extract_json_u64(raw: &str, key: &str) -> Option<u64> {
305|    let needle = format!("\"{key}\"");
306|    let idx = raw.find(&needle)?;
307|    let rest = raw[idx + needle.len()..].trim_start();
308|    let rest = rest.strip_prefix(':')?.trim_start();
309|    rest.split(|c: char| c == ',' || c == '}' || c.is_whitespace())
310|        .next()?
311|        .parse::<u64>()
312|        .ok()
313|}
314|
315|/// Extracts an array of `u32` values for a JSON key from flat JSON text.
316|fn extract_json_u32_array(raw: &str, key: &str) -> Option<Vec<u32>> {
317|    let needle = format!("\"{key}\"");
318|    let idx = raw.find(&needle)?;
319|    let rest = raw[idx + needle.len()..].trim_start();
320|    let rest = rest.strip_prefix(':')?.trim_start();
321|    let rest = rest.strip_prefix('[')?;
322|    let end = rest.find(']')?;
323|    let inner = &rest[..end];
324|    Some(
325|        inner
326|            .split(',')
327|            .filter_map(|s| s.trim().parse::<u32>().ok())
328|            .collect(),
329|    )
330|}
331|
332|/// The installed hook exits zero only after checking per-process GPU memory.
333|fn run_vram_yield(script_path: &Path) -> (bool, u32) {
334|    let start = std::time::Instant::now();
335|    let exit_ok = std::process::Command::new(script_path)
336|        .arg("unload")
337|        .status()
338|        .is_ok_and(|s| s.success());
339|    let elapsed_ms = start.elapsed().as_millis() as u32;
340|    (exit_ok, elapsed_ms)
341|}
342|
343|fn yield_payload(verified: bool, elapsed_ms: u32) -> String {
344|    let memory = if verified { "0" } else { "null" };
345|    format!(
346|        "{{\"yielded\":{verified},\"target\":\"gpu-router\",\"max_budget_ms\":300,\"within_budget\":{},\"ai_vram_mb\":{memory},\"elapsed_ms\":{elapsed_ms},\"exit_code\":{}}}",
347|        elapsed_ms <= 300, i32::from(!verified)
348|    )
349|}
350|
351|fn extract_json_str(raw: &str, key: &str) -> Option<String> {
352|    let needle = format!("\"{key}\"");
353|    let idx = raw.find(&needle)?;
354|    let rest = raw[idx + needle.len()..].trim_start();
355|    let rest = rest.strip_prefix(':')?.trim_start();
356|    let rest = rest.strip_prefix('"')?;
357|    let mut out = String::default();
358|    let mut chars = rest.chars();
359|    while let Some(ch) = chars.next() {
360|        match ch {
361|            '"' => return Some(out),
362|            '\\' => match chars.next()? {
363|                '"' => out.push('"'),
364|                '\\' => out.push('\\'),
365|                '/' => out.push('/'),
366|                'n' => out.push('\n'),
367|                'r' => out.push('\r'),
368|                't' => out.push('\t'),
369|                'b' => out.push('\u{0008}'),
370|                'f' => out.push('\u{000c}'),
371|                'u' => {
372|                    let hex: String = chars.by_ref().take(4).collect();
373|                    if let Some(c) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
374|                        out.push(c);
375|                    }
376|                }
377|                other => out.push(other),
378|            },
379|            other => out.push(other),
380|        }
381|    }
382|    None
383|}
384|
385|fn extract_json_bool(raw: &str, key: &str) -> Option<bool> {
386|    let needle = format!("\"{key}\"");
387|    let idx = raw.find(&needle)?;
388|    let rest = raw[idx + needle.len()..].trim_start();
389|    let rest = rest.strip_prefix(':')?.trim_start();
390|    if let Some(after) = rest.strip_prefix("true") {
391|        if after.is_empty()
392|            || matches!(after.chars().next(), Some(',' | '}' | ' ' | '\t' | '\r' | '\n'))
393|        {
394|            return Some(true);
395|        }
396|    } else if let Some(after) = rest.strip_prefix("false") {
397|        if after.is_empty()
398|            || matches!(after.chars().next(), Some(',' | '}' | ' ' | '\t' | '\r' | '\n'))
399|        {
400|            return Some(false);
401|        }
402|    }
403|    None
404|}
405|
406|fn read_stream_capped<R: std::io::Read>(mut reader: R, tx: mpsc::Sender<Vec<u8>>) {
407|    let mut buf = [0u8; 4096];
408|    loop {
409|        match reader.read(&mut buf) {
410|            Ok(0) | Err(_) => break,
411|            Ok(n) => {
412|                if tx.send(buf[..n].to_vec()).is_err() {
413|                    break;
414|                }
415|            }
416|        }
417|    }
418|}
419|
420|fn drain_command_stream(
421|    rx: &mpsc::Receiver<Vec<u8>>,
422|    buf: &mut Vec<u8>,
423|    overflow: &mut bool,
424|    closed: &mut bool,
425|) {
426|    if *closed {
427|        return;
428|    }
429|    loop {
430|        match rx.try_recv() {
431|            Ok(chunk) => {
432|                let remaining = COMMAND_OUTPUT_CAP_BYTES.saturating_sub(buf.len());
433|                if chunk.len() > remaining {
434|                    buf.extend_from_slice(&chunk[..remaining]);
435|                    *overflow = true;
436|                } else {
437|                    buf.extend_from_slice(&chunk);
438|                }
439|            }
440|            Err(mpsc::TryRecvError::Empty) => break,
441|            Err(mpsc::TryRecvError::Disconnected) => {
442|                *closed = true;
443|                break;
444|            }
445|        }
446|    }
447|}
448|
449|fn truncate_error_detail(raw: &str, max_chars: usize) -> String {
450|    let mut out: String = raw.chars().take(max_chars).collect();
451|    if raw.chars().nth(max_chars).is_some() {
452|        out.push_str("...");
453|    }
454|    out
455|}
456|
457|/// Fixed-argv command runner: executes `cmd` with `args` (no shell), no stdin,
458|/// bounded output capture, and a hard timeout.
459|fn run_fixed_argv(cmd: &str, args: &[&str]) -> Result<String, String> {
460|    use std::process::{Command, Stdio};
461|
462|    let mut child = Command::new(cmd)
463|        .args(args)
464|        .stdin(Stdio::null())
465|        .stdout(Stdio::piped())
466|        .stderr(Stdio::piped())
467|        .spawn()
468|        .map_err(|e| format!("failed to spawn {cmd}: {e}"))?;
469|
470|    let stdout = child
471|        .stdout
472|        .take()
473|        .ok_or_else(|| format!("{cmd} missing stdout pipe"))?;
474|    let stderr = child
475|        .stderr
476|        .take()
477|        .ok_or_else(|| format!("{cmd} missing stderr pipe"))?;
478|
479|    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>();
480|    let (err_tx, err_rx) = mpsc::channel::<Vec<u8>>();
481|    std::thread::spawn(move || read_stream_capped(stdout, out_tx));
482|    std::thread::spawn(move || read_stream_capped(stderr, err_tx));
483|
484|    let deadline = Instant::now() + COMMAND_TIMEOUT;
485|    let mut out_buf = Vec::new();
486|    let mut err_buf = Vec::new();
487|    let mut out_overflow = false;
488|    let mut err_overflow = false;
489|    let mut out_closed = false;
490|    let mut err_closed = false;
491|
492|    let status = loop {
493|        drain_command_stream(&out_rx, &mut out_buf, &mut out_overflow, &mut out_closed);
494|        drain_command_stream(&err_rx, &mut err_buf, &mut err_overflow, &mut err_closed);
495|        if let Some(status) = child
496|            .try_wait()
497|            .map_err(|e| format!("failed to wait for {cmd}: {e}"))?
498|        {
499|            break status;
500|        }
501|        if Instant::now() >= deadline {
502|            let _ = child.kill();
503|            let _ = child.wait();
504|            return Err(format!(
505|                "{cmd} timed out after {:.1}s",
506|                COMMAND_TIMEOUT.as_secs_f64()
507|            ));
508|        }
509|        std::thread::sleep(Duration::from_millis(10));
510|    };
511|
512|    // Give detached pipe readers a brief window to flush output after child exit.
513|    let grace = Instant::now() + Duration::from_millis(500);
514|    while (!out_closed || !err_closed) && Instant::now() < grace {
515|        drain_command_stream(&out_rx, &mut out_buf, &mut out_overflow, &mut out_closed);
516|        drain_command_stream(&err_rx, &mut err_buf, &mut err_overflow, &mut err_closed);
517|        if out_closed && err_closed {
518|            break;
519|        }
520|        std::thread::sleep(Duration::from_millis(5));
521|    }
522|
523|    if out_overflow || err_overflow {
524|        return Err(format!(
525|            "{cmd} output exceeded {COMMAND_OUTPUT_CAP_BYTES} byte cap"
526|        ));
527|    }
528|    if status.success() {
529|        Ok(String::from_utf8_lossy(&out_buf).trim().to_string())
530|    } else {
531|        let stderr_text = String::from_utf8_lossy(&err_buf);
532|        let stdout_text = String::from_utf8_lossy(&out_buf);
533|        let detail = if stderr_text.trim().is_empty() {
534|            stdout_text.trim()
535|        } else {
536|            stderr_text.trim()
537|        };
538|        Err(format!(
539|            "{cmd} exited {}: {}",
540|            status.code().unwrap_or(-1),
541|            truncate_error_detail(detail, 512)
542|        ))
543|    }
544|}
545|
546|/// Returns true when `raw` is a single balanced JSON object/array container.
547|fn is_valid_json_container(raw: &str) -> bool {
548|    let trimmed = raw.trim();
549|    if trimmed.is_empty() {
550|        return false;
551|    }
552|    let mut stack = Vec::new();
553|    let mut in_string = false;
554|    let mut escaped = false;
555|    let mut root_closed = false;
556|    for ch in trimmed.chars() {
557|        if in_string {
558|            if escaped {
559|                escaped = false;
560|            } else if ch == '\\' {
561|                escaped = true;
562|            } else if ch == '"' {
563|                in_string = false;
564|            }
565|            continue;
566|        }
567|        match ch {
568|            '"' => {
569|                if root_closed {
570|                    return false;
571|                }
572|                in_string = true;
573|            }
574|            '{' | '[' => {
575|                if root_closed {
576|                    return false;
577|                }
578|                stack.push(ch);
579|            }
580|            '}' => {
581|                if stack.pop() != Some('{') {
582|                    return false;
583|                }
584|                if stack.is_empty() {
585|                    root_closed = true;
586|                }
587|            }
588|            ']' => {
589|                if stack.pop() != Some('[') {
590|                    return false;
591|                }
592|                if stack.is_empty() {
593|                    root_closed = true;
594|                }
595|            }
596|            c if c.is_whitespace() => {}
597|            _ => {
598|                if stack.is_empty() {
599|                    return false;
600|                }
601|            }
602|        }
603|    }
604|    !in_string && stack.is_empty() && root_closed
605|}
606|
607|fn is_json_array(raw: &str) -> bool {
608|    let trimmed = raw.trim();
609|    trimmed.starts_with('[') && trimmed.ends_with(']') && is_valid_json_container(trimmed)
610|}
611|
612|/// Removes formatting whitespace outside JSON strings without altering values.
613|fn minify_json(raw: &str) -> String {
614|    let mut out = String::with_capacity(raw.len());
615|    let mut in_string = false;
616|    let mut escaped = false;
617|    for ch in raw.chars() {
618|        if in_string {
619|            out.push(ch);
620|            if escaped {
621|                escaped = false;
622|            } else if ch == '\\' {
623|                escaped = true;
624|            } else if ch == '"' {
625|                in_string = false;
626|            }
627|        } else if ch == '"' {
628|            in_string = true;
629|            out.push(ch);
630|        } else if !ch.is_whitespace() {
631|            out.push(ch);
632|        }
633|    }
634|    out
635|}
636|
637|fn parse_proc_meminfo_mb(raw: &str) -> (Option<u64>, Option<u64>) {
638|    let mut total = None;
639|    let mut available = None;
640|    for line in raw.lines() {
641|        let mut parts = line.split_whitespace();
642|        match parts.next() {
643|            Some("MemTotal:") => {
644|                total = parts
645|                    .next()
646|                    .and_then(|kb| kb.parse::<u64>().ok())
647|                    .map(|kb| kb / 1024);
648|            }
649|            Some("MemAvailable:") => {
650|                available = parts
651|                    .next()
652|                    .and_then(|kb| kb.parse::<u64>().ok())
653|                    .map(|kb| kb / 1024);
654|            }
655|            _ => {}
656|        }
657|    }
658|    (total, available)
659|}
660|
661|fn read_proc_meminfo_mb() -> (Option<u64>, Option<u64>) {
662|    std::fs::read_to_string("/proc/meminfo")
663|        .map_or((None, None), |raw| parse_proc_meminfo_mb(&raw))
664|}
665|
666|fn parse_proc_loadavg(raw: &str) -> Option<(f64, f64, f64)> {
667|    let mut parts = raw.split_whitespace();
668|    let one = parts.next()?.parse::<f64>().ok()?;
669|    let five = parts.next()?.parse::<f64>().ok()?;
670|    let fifteen = parts.next()?.parse::<f64>().ok()?;
671|    Some((one, five, fifteen))
672|}
673|
674|fn read_proc_loadavg_fields() -> [String; 3] {
675|    let unavailable = || "unavailable".to_string();
676|    match std::fs::read_to_string("/proc/loadavg") {
677|        Ok(raw) => match parse_proc_loadavg(&raw) {
678|            Some((one, five, fifteen)) => [one.to_string(), five.to_string(), fifteen.to_string()],
679|            None => [unavailable(), unavailable(), unavailable()],
680|        },
681|        Err(_) => [unavailable(), unavailable(), unavailable()],
682|    }
683|}
684|
685|fn opt_u64_json(value: Option<u64>) -> String {
686|    value.map_or_else(|| "null".to_string(), |v| v.to_string())
687|}
688|
689|fn parse_thermal_millideg_c(raw: &str) -> Option<f32> {
690|    let milli = raw.trim().parse::<i32>().ok()?;
691|    let celsius = milli as f32 / 1000.0;
692|    if (0.0..=150.0).contains(&celsius) {
693|        Some(celsius)
694|    } else {
695|        None
696|    }
697|}
698|
699|fn read_max_thermal_zone_c() -> Option<f32> {
700|    let entries = std::fs::read_dir("/sys/class/thermal").ok()?;
701|    let mut max_temp: Option<f32> = None;
702|    for entry in entries.flatten() {
703|        if !entry
704|            .file_name()
705|            .to_string_lossy()
706|            .starts_with("thermal_zone")
707|        {
708|            continue;
709|        }
710|        if let Ok(text) = std::fs::read_to_string(entry.path().join("temp")) {
711|            if let Some(celsius) = parse_thermal_millideg_c(&text) {
712|                max_temp = Some(max_temp.map_or(celsius, |m| m.max(celsius)));
713|            }
714|        }
715|    }
716|    max_temp
717|}
718|
719|fn read_gpu_temp_c() -> Option<f32> {
720|    let drm_entries = std::fs::read_dir("/sys/class/drm").ok()?;
721|    for entry in drm_entries.flatten() {
722|        let hwmon_dir = entry.path().join("device/hwmon");
723|        let Ok(hwmons) = std::fs::read_dir(hwmon_dir) else {
724|            continue;
725|        };
726|        for hwmon in hwmons.flatten() {
727|            if let Ok(text) = std::fs::read_to_string(hwmon.path().join("temp1_input")) {
728|                if let Some(celsius) = parse_thermal_millideg_c(&text) {
729|                    return Some(celsius);
730|                }
731|            }
732|        }
733|    }
734|    None
735|}
736|
737|fn parse_ac_online(raw: &str) -> Option<bool> {
738|    raw.trim().parse::<u8>().ok().map(|v| v == 1)
739|}
740|
741|fn read_ac_online() -> bool {
742|    for path in [
743|        "/sys/class/power_supply/AC/online",
744|        "/sys/class/power_supply/ACAD/online",
745|        "/sys/class/power_supply/AC0/online",
746|    ] {
747|        if let Ok(text) = std::fs::read_to_string(path) {
748|            if let Some(online) = parse_ac_online(&text) {
749|                return online;
750|            }
751|        }
752|    }
753|    true
754|}
755|
756|/// Reads `/proc/uptime` and returns seconds as f64, or "unavailable" on failure.
757|fn read_proc_uptime() -> String {
758|    match std::fs::read_to_string("/proc/uptime") {
759|        Ok(content) => content
760|            .split_whitespace()
761|            .next()
762|            .and_then(|s| s.parse::<f64>().ok())
763|            .map_or_else(|| "unavailable".to_string(), |s| s.to_string()),
764|        Err(_) => "unavailable".to_string(),
765|    }
766|}
767|
768|/// Live hardware probe: reads /proc/meminfo + /sys on Linux, falls back to
769|/// the RTX 3060 reference profile on non-Linux or when GPU telemetry is absent.
770|fn live_hardware_json() -> String {
771|    #[cfg(target_os = "linux")]
772|    {
773|        // Read /proc/meminfo for total RAM
774|        let measured_ram = read_proc_meminfo_mb().0;
775|        let total_ram_mb = measured_ram.unwrap_or(16_384);
776|
777|        // Detect external dGPU display via /sys/class/drm
778|        let external_dgpu_display = std::fs::read_dir("/sys/class/drm")
779|            .ok()
780|            .and_then(|read_dir| {
781|                read_dir.flatten().find_map(|entry| {
782|                    let name = entry.file_name().to_string_lossy().to_string();
783|                    if name.contains("HDMI") || name.contains("DP-") {
784|                        fs_read_status_connected(entry.path().join("status"))
785|                    } else {
786|                        None
787|                    }
788|                })
789|            })
790|            .unwrap_or(false);
791|
792|        // Detect AC power from sysfs
793|        let on_ac_power = read_ac_online();
794|
795|        // Detect discrete VRAM via nvidia-smi or AMD sysfs; preserve the
796|        // reference 6 GB profile in GPU-less containers/CI runners.
797|        let measured_vram = detect_linux_vram_mb();
798|        let discrete_vram_mb = measured_vram.or(Some(6_144));
799|
800|        // CPU topology
801|        let mut cpu_entries = Vec::new();
802|        if let Ok(read_dir) = std::fs::read_dir("/sys/devices/system/cpu") {
803|            for entry in read_dir.flatten() {
804|                let name = entry.file_name().to_string_lossy().to_string();
805|                if name.starts_with("cpu") && name[3..].bytes().all(|b| b.is_ascii_digit()) {
806|                    if let Ok(text) =
807|                        std::fs::read_to_string(entry.path().join("topology/core_cpus_list"))
808|                    {
809|                        cpu_entries.push(text);
810|                    }
811|                }
812|            }
813|        }
814|        let refs: Vec<&str> = cpu_entries.iter().map(String::as_str).collect();
815|        let physical_core_ids = if refs.is_empty() {
816|            vec![0, 1, 2, 3, 4, 5, 6, 7]
817|        } else {
818|            parse_core_cpus_list(&refs)
819|        };
820|
821|        let input = HardwareProbeInput {
822|            total_ram_mb,
823|            uma_carveout_mb: 0,
824|            discrete_vram_mb,
825|            physical_core_ids,
826|            external_dgpu_display,
827|            on_ac_power,
828|            bar1_total_mb: None,
829|        };
830|        let mut profile = compute_profile(&input);
831|        // Safe non-zero floors for the GPU-less / reference 6 GB fallback profile:
832|        // VRAM cap (6 GB class → 5300 MB) and RAM ceiling (≤ 85 % of RAM, capped at 13500 MB).
833|        if profile.vram_cap_mb == 0 {
834|            profile.vram_cap_mb = 5_300;
835|        }
836|        if profile.ram_ceiling_mb == 0 {
837|            profile.ram_ceiling_mb = (total_ram_mb * 85 / 100).min(13_500);
838|        }
839|        let simulated = measured_ram.is_none() || measured_vram.is_none() || refs.is_empty();
840|        profile_json(&profile, simulated)
841|    }
842|    #[cfg(not(target_os = "linux"))]
843|    {
844|        // Non-Linux fallback: RTX 3060 reference profile
845|        let entries = [
846|            "0,8", "1,9", "2,10", "3,11", "4,12", "5,13", "6,14", "7,15",
847|        ];
848|        let profile = compute_profile(&HardwareProbeInput {
849|            total_ram_mb: 16_384,
850|            uma_carveout_mb: 0,
851|            discrete_vram_mb: Some(6_144),
852|            physical_core_ids: parse_core_cpus_list(&entries),
853|            external_dgpu_display: false,
854|            on_ac_power: true,
855|            bar1_total_mb: None,
856|        });
857|        profile_json(&profile, true)
858|    }
859|}
860|
861|#[cfg(target_os = "linux")]
862|fn fs_read_status_connected(path: std::path::PathBuf) -> Option<bool> {
863|    std::fs::read_to_string(&path)
864|        .ok()
865|        .map(|s| s.trim() == "connected")
866|}
867|
868|#[cfg(target_os = "linux")]
869|fn detect_linux_vram_mb() -> Option<u64> {
870|    // Try nvidia-smi first
871|    if let Ok(output) = std::process::Command::new("nvidia-smi")
872|        .args(["--query-gpu=memory.total", "--format=csv,noheader,nounits"])
873|        .output()
874|    {
875|        if output.status.success() {
876|            if let Ok(text) = std::str::from_utf8(&output.stdout) {
877|                if let Some(mb) = parse_nvidia_smi_total_mb(text) {
878|                    return Some(mb);
879|                }
880|            }
881|        }
882|    }
883|    // Fall back to AMD sysfs
884|    if let Ok(read_dir) = std::fs::read_dir("/sys/class/drm") {
885|        for entry in read_dir.flatten() {
886|            let vram_file = entry.path().join("device/mem_info_vram_total");
887|            if let Ok(txt) = std::fs::read_to_string(&vram_file) {
888|                if let Ok(bytes) = txt.trim().parse::<u64>() {
889|                    if bytes > 0 {
890|                        return Some(bytes / (1024 * 1024));
891|                    }
892|                }
893|            }
894|        }
895|    }
896|    None
897|}
898|
899|#[cfg(target_os = "linux")]
900|fn parse_nvidia_smi_total_mb(raw: &str) -> Option<u64> {
901|    raw.lines()
902|        .map(str::trim)
903|        .find(|line| !line.is_empty())
904|        .and_then(|first| first.split(',').next())
905|        .and_then(|tok| tok.trim().parse::<u64>().ok())
906|        .filter(|mb| *mb > 0)
907|}
908|
909|/// Evaluates the thermal policy from live /sys telemetry (or safe fallbacks).
910|fn current_thermal_action() -> &'static str {
911|    let reading = ThermalReading {
912|        cpu_temp_c: read_max_thermal_zone_c().unwrap_or(65.0),
913|        gpu_temp_c: read_gpu_temp_c().unwrap_or(60.0),
914|        on_ac_power: read_ac_online(),
915|    };
916|    evaluate_thermal_policy(&reading).as_str()
917|}
918|
919|/// Current status payload: includes live /proc pressure, memory, uptime, loadavg,
920|/// and thermal telemetry.
921|fn current_status_payload(runtime_dir: &str) -> String {
922|    let psi_action = std::fs::read_to_string("/proc/pressure/memory")
923|        .ok()
924|        .and_then(|s| parse_psi_memory(&s))
925|        .map_or("UNKNOWN", |r| evaluate_memory_pressure(&r).as_str());
926|    let _ = runtime_dir;
927|    let thermal_action = current_thermal_action();
928|    let (mem_total_mb, mem_available_mb) = read_proc_meminfo_mb();
929|    let [load1, load5, load15] = read_proc_loadavg_fields();
930|    format!(
931|        "{{\"version\":\"3.0.0\",\"socket\":\"{}\",\"status\":\"serving\",\"psi_action\":\"{}\",\"thermal_action\":\"{}\",\"uptime_s\":\"{}\",\"loadavg_1m\":\"{}\",\"loadavg_5m\":\"{}\",\"loadavg_15m\":\"{}\",\"mem_total_mb\":{},\"mem_available_mb\":{}}}",
932|        DEFAULT_SOCKET_PATH,
933|        psi_action,
934|        thermal_action,
935|        read_proc_uptime(),
936|        load1,
937|        load5,
938|        load15,
939|        opt_u64_json(mem_total_mb),
940|        opt_u64_json(mem_available_mb)
941|    )
942|}
943|
944|/// Validates a raw scoped path and resolves/canonicalizes it for reading.
945|/// Symlinks are fully resolved and must still land inside an allowed root.
946|fn resolve_scoped_read_path(raw: &str) -> Result<std::path::PathBuf, String> {
947|    if !is_scoped_path(raw) {
948|        return Err(format!("path outside scoped jail: {raw}"));
949|    }
950|    if is_sensitive_path(raw) {
951|        return Err(format!("sensitive path blocked: {raw}"));
952|    }
953|    let canonical = std::fs::canonicalize(raw)
954|        .map_err(|e| format!("canonicalize failed: {e}"))?;
955|    let canonical_str = canonical.to_string_lossy().to_string();
956|    if !is_scoped_path(&canonical_str) {
957|        return Err(format!("canonical path outside scoped jail: {canonical_str}"));
958|    }
959|    if is_sensitive_path(&canonical_str) {
960|        return Err(format!("sensitive path blocked: {canonical_str}"));
961|    }
962|    let metadata = std::fs::symlink_metadata(&canonical)
963|        .map_err(|e| format!("metadata failed: {e}"))?;
964|    if !metadata.is_file() {
965|        return Err("not a regular file".to_string());
966|    }
967|    if metadata.len() > MAX_SCOPED_FILE_BYTES as u64 {
968|        return Err(format!(
969|            "file exceeds {MAX_SCOPED_FILE_BYTES} byte cap"
970|        ));
971|    }
972|    Ok(canonical)
973|}
974|
975|/// Validates a raw scoped path for writing without traversing symlinks.
976|/// The nearest existing ancestor (using symlink_metadata so dangling links are
977|/// not skipped) is canonicalized and checked against the jail before creating
978|/// missing parent directories, then the final path is re-checked.
979|fn find_existing_write_ancestor(
980|    path: &Path,
981|    raw: &str,
982|) -> Result<(std::path::PathBuf, Vec<std::ffi::OsString>), String> {
983|    let mut existing = path;
984|    let mut suffix = Vec::default();
985|    loop {
986|        match std::fs::symlink_metadata(existing) {
987|            Ok(_) => return Ok((existing.to_path_buf(), suffix)),
988|            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
989|                let Some(name) = existing.file_name() else {
990|                    return Err(format!("path outside scoped jail: {raw}"));
991|                };
992|                suffix.push(name.to_os_string());
993|                let Some(parent) = existing.parent() else {
994|                    return Err(format!("path outside scoped jail: {raw}"));
995|                };
996|                existing = parent;
997|            }
998|            Err(err) => return Err(format!("metadata failed: {err}")),
999|        }
1000|    }
1001|}
1002|
1003|fn prepare_write_parent(parent: &Path) -> Result<std::path::PathBuf, String> {
1004|    std::fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {e}"))?;
1005|    let canonical_parent =
1006|        std::fs::canonicalize(parent).map_err(|e| format!("canonicalize failed: {e}"))?;
1007|    let parent_str = canonical_parent.to_string_lossy().to_string();
1008|    if !is_scoped_path(&parent_str) || is_sensitive_path(&parent_str) {
1009|        return Err(format!("canonical path outside scoped jail: {parent_str}"));
1010|    }
1011|    Ok(canonical_parent)
1012|}
1013|
1014|fn ensure_overwrite_target_is_regular(target: &Path) -> Result<(), String> {
1015|    match std::fs::symlink_metadata(target) {
1016|        Ok(meta) => {
1017|            if meta.file_type().is_symlink() || !meta.is_file() {
1018|                return Err("refusing to overwrite non-regular file".to_string());
1019|            }
1020|            Ok(())
1021|        }
1022|        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
1023|        Err(err) => Err(format!("metadata failed: {err}")),
1024|    }
1025|}
1026|
1027|fn resolve_scoped_write_path(raw: &str) -> Result<std::path::PathBuf, String> {
1028|    if !is_scoped_path(raw) {
1029|        return Err(format!("path outside scoped jail: {raw}"));
1030|    }
1031|    if is_sensitive_path(raw) {
1032|        return Err(format!("sensitive path blocked: {raw}"));
1033|    }
1034|    let (existing, suffix) = find_existing_write_ancestor(Path::new(raw), raw)?;
1035|    let mut planned = existing
1036|        .canonicalize()
1037|        .map_err(|e| format!("canonicalize failed: {e}"))?;
1038|    for part in suffix.iter().rev() {
1039|        planned.push(part);
1040|    }
1041|    let planned_str = planned.to_string_lossy().to_string();
1042|    if !is_scoped_path(&planned_str) {
1043|        return Err(format!("canonical path outside scoped jail: {planned_str}"));
1044|    }
1045|    if is_sensitive_path(&planned_str) {
1046|        return Err(format!("sensitive path blocked: {planned_str}"));
1047|    }
1048|    let Some(file_name) = planned.file_name().map(|n| n.to_os_string()) else {
1049|        return Err(format!("invalid target file: {raw}"));
1050|    };
1051|    let Some(parent) = planned.parent() else {
1052|        return Err(format!("path outside scoped jail: {raw}"));
1053|    };
1054|    let canonical_parent = prepare_write_parent(parent)?;
1055|    let target = canonical_parent.join(file_name);
1056|    let target_str = target.to_string_lossy().to_string();
1057|    if is_sensitive_path(&target_str) {
1058|        return Err(format!("sensitive path blocked: {target_str}"));
1059|    }
1060|    ensure_overwrite_target_is_regular(&target)?;
1061|    Ok(target)
1062|}
1063|
1064|fn gate_denial_error(decision: IntentDecision) -> Option<&'static str> {
1065|    match decision {
1066|        IntentDecision::RequireHumanApproval => Some("require_human_approval"),
1067|        IntentDecision::DenyCircuitBreakerLocked => Some("circuit_breaker_locked"),
1068|        IntentDecision::DenyInvalidSyntax => Some("invalid_intent"),
1069|        IntentDecision::DenySecretExfiltration => Some("deny_secret_exfiltration"),
1070|        IntentDecision::AllowCached | IntentDecision::AllowExecute => None,
1071|    }
1072|}
1073|
1074|fn simulated_profile(external_dgpu_display: bool, on_ac_power: bool) -> HardwareProfile {
1075|    let entries = [
1076|        "0,8", "1,9", "2,10", "3,11", "4,12", "5,13", "6,14", "7,15",
1077|    ];
1078|    compute_profile(&HardwareProbeInput {
1079|        total_ram_mb: 16_384,
1080|        uma_carveout_mb: 0,
1081|        discrete_vram_mb: Some(6_144),
1082|        physical_core_ids: parse_core_cpus_list(&entries),
1083|        external_dgpu_display,
1084|        on_ac_power,
1085|        bar1_total_mb: None,
1086|    })
1087|}
1088|
1089|/// Both probe paths must emit a single object inside the newline-delimited RPC frame.
1090|fn profile_json(profile: &HardwareProfile, simulated: bool) -> String {
1091|    let json = minify_json(&render_hardware_json(profile));
1092|    let fields = json.strip_suffix('}').expect("hardware JSON object");
1093|    format!("{fields},\"simulated\":{simulated}}}")
1094|}
1095|
1096|fn hardware_json_payload(runtime_dir: &str) -> String {
1097|    read_hardware_profile(runtime_dir)
1098|        .map_or_else(live_hardware_json, |profile| profile_json(&profile, false))
1099|}
1100|
1101|fn handle_evaluate_intent(
1102|    trimmed: &str,
1103|    gate: &IntentGate,
1104|    taint_state: &ServerTaintState,
1105|    caller: &CallerContext,
1106|    runtime_dir: &str,
1107|) -> String {
1108|    let verb_str = extract_json_str(trimmed, "verb").unwrap_or_default();
1109|    let Some(verb) = IntentVerb::parse(&verb_str) else {
1110|        return format_response_json(
1111|            RpcMethod::EvaluateIntent,
1112|            false,
1113|            "{\"error\":\"unknown_verb\"}",
1114|        );
1115|    };
1116|    let target = extract_json_str(trimmed, "target").unwrap_or_default();
1117|    let effective = taint_state.resolve_effective_taint(
1118|        caller,
1119|        runtime_dir,
1120|        extract_json_bool(trimmed, "tainted"),
1121|        extract_json_bool(trimmed, "secret_read"),
1122|    );
1123|    let taints = effective.to_trust_levels();
1124|    let decision = gate.evaluate(&IntentRequest { verb, target }, &taints);
1125|    let payload = format!(
1126|        "{{\"verb\":\"{}\",\"decision\":\"{}\",\"tainted\":{},\"secret_read\":{}}}",
1127|        verb.as_str(),
1128|        decision.as_str(),
1129|        effective.tainted,
1130|        effective.secret_read
1131|    );
1132|    format_response_json(RpcMethod::EvaluateIntent, true, &payload)
1133|}
1134|
1135|fn handle_system_status() -> String {
1136|    // Run fixed-argv `bootc status --json` (graceful container fallback)
1137|    let bootc_json = run_fixed_argv("bootc", &["status", "--json"])
1138|        .ok()
1139|        .filter(|s| is_valid_json_container(s))
1140|        .unwrap_or_else(|| "{}".to_string());
1141|    let (mem_total_mb, mem_available_mb) = read_proc_meminfo_mb();
1142|    let [load1, load5, load15] = read_proc_loadavg_fields();
1143|    let payload = format!(
1144|        "{{\"bootc_status\":{},\"uptime_s\":\"{}\",\"loadavg_1m\":\"{}\",\"loadavg_5m\":\"{}\",\"loadavg_15m\":\"{}\",\"mem_total_mb\":{},\"mem_available_mb\":{}}}",
1145|        bootc_json,
1146|        read_proc_uptime(),
1147|        load1,
1148|        load5,
1149|        load15,
1150|        opt_u64_json(mem_total_mb),
1151|        opt_u64_json(mem_available_mb)
1152|    );
1153|    format_response_json(RpcMethod::SystemStatus, true, &payload)
1154|}
1155|
1156|fn handle_upgrade_bootc(
1157|    trimmed: &str,
1158|    gate: &IntentGate,
1159|    taint_state: &ServerTaintState,
1160|    caller: &CallerContext,
1161|    runtime_dir: &str,
1162|) -> String {
1163|    let effective = taint_state.resolve_effective_taint(
1164|        caller,
1165|        runtime_dir,
1166|        extract_json_bool(trimmed, "tainted"),
1167|        extract_json_bool(trimmed, "secret_read"),
1168|    );
1169|    let taints = effective.to_trust_levels();
1170|    let decision = gate.evaluate(
1171|        &IntentRequest {
1172|            verb: IntentVerb::UpgradeBootc,
1173|            target: "bootc".to_string(),
1174|        },
1175|        &taints,
1176|    );
1177|    if let Some(code) = gate_denial_error(decision) {
1178|        return format_response_json(
1179|            RpcMethod::UpgradeBootc,
1180|            false,
1181|            &format!("{{\"error\":\"{code}\"}}"),
1182|        );
1183|    }
1184|    match run_fixed_argv("bootc", &["upgrade"]) {
1185|        Ok(output) => {
1186|            let payload = format!(
1187|                "{{\"action\":\"upgrade\",\"ok\":true,\"output\":\"{}\"}}",
1188|                json_escape(&output)
1189|            );
1190|            format_response_json(RpcMethod::UpgradeBootc, true, &payload)
1191|        }
1192|        Err(err) => {
1193|            let payload = format!(
1194|                "{{\"action\":\"upgrade\",\"ok\":false,\"error\":\"{}\"}}",
1195|                json_escape(&err)
1196|            );
1197|            format_response_json(RpcMethod::UpgradeBootc, false, &payload)
1198|        }
1199|    }
1200|}
1201|
1202|fn control_service_decision_error(
1203|    decision: IntentDecision,
1204|    is_mutating: bool,
1205|) -> Option<&'static str> {
1206|    if decision == IntentDecision::DenyCircuitBreakerLocked {
1207|        return Some("circuit_breaker_locked");
1208|    }
1209|    if decision == IntentDecision::DenySecretExfiltration {
1210|        return Some("deny_secret_exfiltration");
1211|    }
1212|    if is_mutating && decision == IntentDecision::RequireHumanApproval {
1213|        return Some("require_human_approval");
1214|    }
1215|    None
1216|}
1217|
1218|fn handle_control_service(
1219|    trimmed: &str,
1220|    gate: &IntentGate,
1221|    taint_state: &ServerTaintState,
1222|    caller: &CallerContext,
1223|    runtime_dir: &str,
1224|) -> String {
1225|    let verb_str = extract_json_str(trimmed, "verb").unwrap_or_default();
1226|    let unit = extract_json_str(trimmed, "unit").unwrap_or_default();
1227|    let effective = taint_state.resolve_effective_taint(
1228|        caller,
1229|        runtime_dir,
1230|        extract_json_bool(trimmed, "tainted"),
1231|        extract_json_bool(trimmed, "secret_read"),
1232|    );
1233|    let taints = effective.to_trust_levels();
1234|
1235|    let is_mutating = matches!(verb_str.as_str(), "start" | "stop" | "restart");
1236|    let intent_verb = if is_mutating {
1237|        IntentVerb::RestartSystemService
1238|    } else {
1239|        IntentVerb::QueryStatus
1240|    };
1241|    let intent_req = IntentRequest {
1242|        verb: intent_verb,
1243|        target: unit.clone(),
1244|    };
1245|    let decision = gate.evaluate(&intent_req, &taints);
1246|
1247|    if let Some(code) = control_service_decision_error(decision, is_mutating) {
1248|        return format_response_json(
1249|            RpcMethod::ControlService,
1250|            false,
1251|            &format!("{{\"error\":\"{code}\"}}"),
1252|        );
1253|    }
1254|    if !is_allowed_service(&unit) {
1255|        return format_response_json(
1256|            RpcMethod::ControlService,
1257|            false,
1258|            "{\"error\":\"service_not_allowlisted\"}",
1259|        );
1260|    }
1261|    if !is_safe_target(&unit) {
1262|        return format_response_json(
1263|            RpcMethod::ControlService,
1264|            false,
1265|            "{\"error\":\"invalid_service_name\"}",
1266|        );
1267|    }
1268|
1269|    let systemctl_verb = match verb_str.as_str() {
1270|        "status" => "status",
1271|        "start" => "start",
1272|        "stop" => "stop",
1273|        "restart" => "restart",
1274|        _ => {
1275|            return format_response_json(
1276|                RpcMethod::ControlService,
1277|                false,
1278|                "{\"error\":\"unknown_verb\"}",
1279|            );
1280|        }
1281|    };
1282|    match run_fixed_argv("systemctl", &["--no-pager", systemctl_verb, &unit]) {
1283|        Ok(output) => {
1284|            let payload = format!(
1285|                "{{\"unit\":\"{}\",\"action\":\"{}\",\"ok\":true,\"output\":\"{}\"}}",
1286|                json_escape(&unit),
1287|                systemctl_verb,
1288|                json_escape(&output)
1289|            );
1290|            format_response_json(RpcMethod::ControlService, true, &payload)
1291|        }
1292|        Err(err) => {
1293|            let payload = format!(
1294|                "{{\"unit\":\"{}\",\"action\":\"{}\",\"ok\":false,\"error\":\"{}\"}}",
1295|                json_escape(&unit),
1296|                systemctl_verb,
1297|                json_escape(&err)
1298|            );
1299|            format_response_json(RpcMethod::ControlService, false, &payload)
1300|        }
1301|    }
1302|}
1303|
1304|fn handle_list_containers() -> String {
1305|    match run_fixed_argv("podman", &["ps", "--format", "json"]) {
1306|        Ok(output) => {
1307|            let containers = if is_json_array(&output) {
1308|                output.trim()
1309|            } else {
1310|                "[]"
1311|            };
1312|            let payload = format!("{{\"containers\":{containers}}}");
1313|            format_response_json(RpcMethod::ListContainers, true, &payload)
1314|        }
1315|        Err(_) => {
1316|            // Podman absent or not running -- return empty list gracefully
1317|            format_response_json(RpcMethod::ListContainers, true, "{\"containers\":[]}")
1318|        }
1319|    }
1320|}
1321|
1322|fn handle_inspect_container(trimmed: &str) -> String {
1323|    let container = extract_json_str(trimmed, "container")
1324|        .or_else(|| extract_json_str(trimmed, "id"))
1325|        .or_else(|| extract_json_str(trimmed, "name"))
1326|        .unwrap_or_default();
1327|    if !is_allowed_container(&container) {
1328|        return format_response_json(
1329|            RpcMethod::InspectContainer,
1330|            false,
1331|            "{\"error\":\"invalid_container\"}",
1332|        );
1333|    }
1334|    match run_fixed_argv("podman", &["container", "inspect", &container]) {
1335|        Ok(output) if is_valid_json_container(&output) => {
1336|            let payload = format!(
1337|                "{{\"container\":\"{}\",\"inspect\":{}}}",
1338|                json_escape(&container),
1339|                output.trim()
1340|            );
1341|            format_response_json(RpcMethod::InspectContainer, true, &payload)
1342|        }
1343|        Ok(_) => format_response_json(
1344|            RpcMethod::InspectContainer,
1345|            false,
1346|            "{\"error\":\"invalid_podman_json\"}",
1347|        ),
1348|        Err(err) => {
1349|            let payload = format!(
1350|                "{{\"container\":\"{}\",\"error\":\"{}\"}}",
1351|                json_escape(&container),
1352|                json_escape(&err)
1353|            );
1354|            format_response_json(RpcMethod::InspectContainer, false, &payload)
1355|        }
1356|    }
1357|}
1358|
1359|fn scoped_read_response(
1360|    path: &str,
1361|    canonical: Option<&str>,
1362|    ok: bool,
1363|    content_or_error: &str,
1364|) -> String {
1365|    let payload = match canonical {
1366|        Some(target) if ok => format!(
1367|            "{{\"path\":\"{}\",\"ok\":true,\"content\":\"{}\"}}",
1368|            json_escape(target),
1369|            json_escape(content_or_error)
1370|        ),
1371|        Some(target) => format!(
1372|            "{{\"path\":\"{}\",\"ok\":false,\"error\":\"{}\"}}",
1373|            json_escape(target),
1374|            json_escape(content_or_error)
1375|        ),
1376|        None => format!(
1377|            "{{\"path\":\"{}\",\"ok\":false,\"error\":\"{}\"}}",
1378|            json_escape(path),
1379|            json_escape(content_or_error)
1380|        ),
1381|    };
1382|    format_response_json(RpcMethod::ScopedReadFile, ok, &payload)
1383|}
1384|
1385|fn handle_scoped_read_file(
1386|    trimmed: &str,
1387|    taint_state: &ServerTaintState,
1388|    caller: &CallerContext,
1389|) -> String {
1390|    let path = extract_json_str(trimmed, "path").unwrap_or_default();
1391|    if is_sensitive_path(&path) {
1392|        taint_state.record_sensitive_access(caller);
1393|        invalidate_hud_cache();
1394|        return scoped_read_response(&path, None, false, &format!("sensitive path blocked: {path}"));
1395|    }
1396|    let canonical = match resolve_scoped_read_path(&path) {
1397|        Ok(canonical) => canonical,
1398|        Err(err) => {
1399|            if err.contains("sensitive path blocked") {
1400|                taint_state.record_sensitive_access(caller);
1401|                invalidate_hud_cache();
1402|            }
1403|            return scoped_read_response(&path, None, false, &err);
1404|        }
1405|    };
1406|    let target = canonical.to_string_lossy();
1407|    match std::fs::read_to_string(&canonical) {
1408|        Ok(content) => {
1409|            if content.len() > MAX_SCOPED_FILE_BYTES {
1410|                return format_response_json(
1411|                    RpcMethod::ScopedReadFile,
1412|                    false,
1413|                    &format!(
1414|                        "{{\"path\":\"{}\",\"ok\":false,\"error\":\"file_too_large\"}}",
1415|                        json_escape(&target)
1416|                    ),
1417|                );
1418|            }
1419|            scoped_read_response(&path, Some(&target), true, &content)
1420|        }
1421|        Err(err) => scoped_read_response(&path, Some(&target), false, &err.to_string()),
1422|    }
1423|}
1424|
1425|fn scoped_path_error(path: &str, code: &str) -> String {
1426|    let payload = format!(
1427|        "{{\"path\":\"{}\",\"ok\":false,\"error\":\"{}\"}}",
1428|        json_escape(path),
1429|        json_escape(code)
1430|    );
1431|    format_response_json(RpcMethod::ScopedWriteFile, false, &payload)
1432|}
1433|
1434|fn handle_scoped_write_file(
1435|    trimmed: &str,
1436|    gate: &IntentGate,
1437|    taint_state: &ServerTaintState,
1438|    caller: &CallerContext,
1439|    runtime_dir: &str,
1440|) -> String {
1441|    let path = extract_json_str(trimmed, "path").unwrap_or_default();
1442|    let content = extract_json_str(trimmed, "content").unwrap_or_default();
1443|    // Path must be inside scoped jail first (file paths contain '/' which
1444|    // is invalid for systemd unit name validation in IntentGate).
1445|    if !is_scoped_path(&path) || is_sensitive_path(&path) {
1446|        return scoped_path_error(&path, "invalid_path");
1447|    }
1448|    if content.len() > MAX_SCOPED_FILE_BYTES {
1449|        return scoped_path_error(&path, "content_too_large");
1450|    }
1451|    // Write is a mutating action: gate server-derived taint via IntentGate.
1452|    let effective = taint_state.resolve_effective_taint(
1453|        caller,
1454|        runtime_dir,
1455|        extract_json_bool(trimmed, "tainted"),
1456|        extract_json_bool(trimmed, "secret_read"),
1457|    );
1458|    let taints = effective.to_trust_levels();
1459|    let intent_req = IntentRequest {
1460|        verb: IntentVerb::WriteScopedFile,
1461|        target: "scoped-write".to_string(),
1462|    };
1463|    let decision = gate.evaluate(&intent_req, &taints);
1464|    if let Some(code) = gate_denial_error(decision) {
1465|        return format_response_json(
1466|            RpcMethod::ScopedWriteFile,
1467|            false,
1468|            &format!("{{\"error\":\"{code}\"}}"),
1469|        );
1470|    }
1471|
1472|    let canonical = match resolve_scoped_write_path(&path) {
1473|        Ok(target) => target,
1474|        Err(err) => return scoped_path_error(&path, &err),
1475|    };
1476|    let target = canonical.to_string_lossy();
1477|    if let Err(err) = std::fs::write(&canonical, &content) {
1478|        return scoped_path_error(&target, &err.to_string());
1479|    }
1480|    let payload = format!(
1481|        "{{\"path\":\"{}\",\"ok\":true,\"bytes_written\":{}}}",
1482|        json_escape(&target),
1483|        content.len()
1484|    );
1485|    format_response_json(RpcMethod::ScopedWriteFile, true, &payload)
1486|}
1487|
1488|fn handle_yield_vram(
1489|    trimmed: &str,
1490|    gate: &IntentGate,
1491|    taint_state: &ServerTaintState,
1492|    caller: &CallerContext,
1493|    runtime_dir: &str,
1494|) -> String {
1495|    let effective = taint_state.resolve_effective_taint(
1496|        caller,
1497|        runtime_dir,
1498|        extract_json_bool(trimmed, "tainted"),
1499|        extract_json_bool(trimmed, "secret_read"),
1500|    );
1501|    let taints = effective.to_trust_levels();
1502|    let decision = gate.evaluate(
1503|        &IntentRequest {
1504|            verb: IntentVerb::YieldVramForGame,
1505|            target: "gpu-router".to_string(),
1506|        },
1507|        &taints,
1508|    );
1509|    if let Some(code) = gate_denial_error(decision) {
1510|        return format_response_json(
1511|            RpcMethod::YieldVramForGame,
1512|            false,
1513|            &format!("{{\"error\":\"{code}\"}}"),
1514|        );
1515|    }
1516|    let (verified, elapsed_ms) = run_vram_yield(Path::new("/usr/bin/ai-os-gaming-yield"));
1517|    let payload = yield_payload(verified, elapsed_ms);
1518|    format_response_json(RpcMethod::YieldVramForGame, verified && elapsed_ms <= 300, &payload)
1519|}
1520|
1521|fn topology_label(topology: ai_osd_core::hardware::MemoryTopology) -> &'static str {
1522|    if topology == ai_osd_core::hardware::MemoryTopology::Tier0SafeFloor {
1523|        "tier0-safe-floor"
1524|    } else if topology == ai_osd_core::hardware::MemoryTopology::UnifiedMem {
1525|        "unified-mem"
1526|    } else {
1527|        "discrete-vram"
1528|    }
1529|}
1530|
1531|fn handle_select_inference_plan(trimmed: &str, runtime_dir: &str) -> String {
1532|    let diff_str = extract_json_str(trimmed, "difficulty").unwrap_or_else(|| "standard".to_string());
1533|    let difficulty = TaskDifficulty::parse(&diff_str).unwrap_or(TaskDifficulty::Standard);
1534|    let ctx = extract_json_str(trimmed, "context").unwrap_or_default();
1535|    let external = extract_json_bool(trimmed, "external_display").unwrap_or(false);
1536|    let on_ac = extract_json_bool(trimmed, "on_ac_power").unwrap_or(true);
1537|
1538|    let profile = read_hardware_profile(runtime_dir)
1539|        .unwrap_or_else(|| simulated_profile(external, on_ac));
1540|    let preset = select_quant_preset(&profile, difficulty);
1541|    let model_est_mb = match preset {
1542|        "deep-architect" => if external { 4_200 } else { 3_700 },
1543|        "battery-cpu" => 0,
1544|        _ => 2_600,
1545|    };
1546|    let manifest = std::fs::read_to_string("/usr/share/ai-os/models.manifest.json")
1547|        .or_else(|_| std::fs::read_to_string("benchmarks/models.manifest.json"))
1548|        .unwrap_or_default();
1549|    let kv_32k_q4_mb = preset_kv_32k_mb(preset, &manifest);
1550|    let margin_mb = profile.vram_cap_mb.saturating_sub(model_est_mb).saturating_sub(kv_32k_q4_mb);
1551|    let lora = select_lora_for_context(&ctx, margin_mb);
1552|    let (lora_id_json, lora_name_json) = match lora {
1553|        Some(selected) => (selected.id.to_string(), format!("\"{}\"", selected.name)),
1554|        None => ("null".to_string(), "null".to_string()),
1555|    };
1556|    let spec = select_speculative_mode(preset == "daily-flow", None, margin_mb, false);
1557|    let offload = estimate_offload_advisory(model_est_mb, kv_32k_q4_mb, profile.vram_cap_mb, 34.0);
1558|    let payload = format!(
1559|        "{{\"preset\":\"{}\",\"vram_cap_mb\":{},\"lora_id\":{},\"lora_name\":{},\"spec_mode\":\"{}\",\"kv_32k_q4_mb\":{},\"offload_advisory\":\"{}\",\"hardware_profile\":\"{}\"}}",
1560|        preset,
1561|        profile.vram_cap_mb,
1562|        lora_id_json,
1563|        lora_name_json,
1564|        spec.as_str(),
1565|        kv_32k_q4_mb,
1566|        offload.advisory,
1567|        topology_label(profile.topology)
1568|    );
1569|    format_response_json(RpcMethod::SelectInferencePlan, true, &payload)
1570|}
1571|
1572|/// Dispatches a single newline-delimited JSON-RPC frame through `IntentGate`
1573|/// using server-derived taint state and a verified caller context.
1574|pub fn handle_rpc_line_with_context(
1575|    line: &str,
1576|    gate: &IntentGate,
1577|    taint_state: &ServerTaintState,
1578|    caller: &CallerContext,
1579|    runtime_dir: &str,
1580|) -> String {
1581|    let trimmed = line.trim();
1582|    let method = extract_json_str(trimmed, "method").unwrap_or_default();
1583|
1584|    match method.as_str() {
1585|        m if m == RpcMethod::GetStatus.as_str() => {
1586|            format_response_json(RpcMethod::GetStatus, true, &current_status_payload(runtime_dir))
1587|        }
1588|        m if m == RpcMethod::ProbeHardware.as_str() => {
1589|            format_response_json(
1590|                RpcMethod::ProbeHardware,
1591|                true,
1592|                &hardware_json_payload(runtime_dir),
1593|            )
1594|        }
1595|        m if m == RpcMethod::EvaluateIntent.as_str() => {
1596|            handle_evaluate_intent(trimmed, gate, taint_state, caller, runtime_dir)
1597|        }
1598|        m if m == RpcMethod::YieldVramForGame.as_str() => {
1599|            handle_yield_vram(trimmed, gate, taint_state, caller, runtime_dir)
1600|        }
1601|        m if m == RpcMethod::SelectInferencePlan.as_str() => {
1602|            handle_select_inference_plan(trimmed, runtime_dir)
1603|        }
1604|        m if m == RpcMethod::HudState.as_str() => {
1605|            let state = recompute_hud_state_if_changed(taint_state, runtime_dir);
1606|            format_response_json(RpcMethod::HudState, true, &state.to_json())
1607|        }
1608|        _ => handle_system_rpc(&method, trimmed, gate, taint_state, caller, runtime_dir),
1609|    }
1610|}
1611|
1612|/// Dispatches a single newline-delimited JSON-RPC frame with default local context.
1613|pub fn handle_rpc_line(line: &str, gate: &IntentGate, runtime_dir: &str) -> String {
1614|    let taint_state = ServerTaintState::default();
1615|    let caller = CallerContext::local_stdio();
1616|    handle_rpc_line_with_context(line, gate, &taint_state, &caller, runtime_dir)
1617|}
1618|
1619|fn handle_system_rpc(
1620|    method: &str,
1621|    trimmed: &str,
1622|    gate: &IntentGate,
1623|    taint_state: &ServerTaintState,
1624|    caller: &CallerContext,
1625|    runtime_dir: &str,
1626|) -> String {
1627|    match method {
1628|        m if m == RpcMethod::SystemStatus.as_str() => handle_system_status(),
1629|        m if m == RpcMethod::UpgradeBootc.as_str() => {
1630|            handle_upgrade_bootc(trimmed, gate, taint_state, caller, runtime_dir)
1631|        }
1632|        m if m == RpcMethod::ControlService.as_str() => {
1633|            handle_control_service(trimmed, gate, taint_state, caller, runtime_dir)
1634|        }
1635|        m if m == RpcMethod::ListContainers.as_str() => handle_list_containers(),
1636|        m if m == RpcMethod::InspectContainer.as_str() => handle_inspect_container(trimmed),
1637|        m if m == RpcMethod::ScopedReadFile.as_str() => {
1638|            handle_scoped_read_file(trimmed, taint_state, caller)
1639|        }
1640|        m if m == RpcMethod::ScopedWriteFile.as_str() => {
1641|            handle_scoped_write_file(trimmed, gate, taint_state, caller, runtime_dir)
1642|        }
1643|        _ => format_response_json(
1644|            RpcMethod::GetStatus,
1645|            false,
1646|            "{\"error\":\"unknown_method\"}",
1647|        ),
1648|    }
1649|}
1650|
1651|fn serve_stdio(runtime_dir: &str) -> std::io::Result<()> {
1652|    let gate = IntentGate::default();
1653|    let taint_state = ServerTaintState::default();
1654|    let caller = CallerContext::local_stdio();
1655|    let stdin = std::io::stdin();
1656|    let mut stdout = std::io::stdout().lock();
1657|    for line in stdin.lock().lines() {
1658|        let line = line?;
1659|        if line.trim().is_empty() {
1660|            continue;
1661|        }
1662|        let resp = handle_rpc_line_with_context(&line, &gate, &taint_state, &caller, runtime_dir);
1663|        writeln!(stdout, "{resp}")?;
1664|        stdout.flush()?;
1665|    }
1666|    Ok(())
1667|}
1668|
1669|/// Handle a `HudWatch` RPC stream: emit the initial state immediately, then
1670|/// hold the connection open and emit new NDJSON lines whenever `seq` advances,
1671|/// plus a heartbeat every 10 seconds. Returns when the client disconnects.
1672|#[cfg(unix)]
1673|fn handle_hud_watch(
1674|    stream: &mut UnixStream,
1675|    _gate: &IntentGate,
1676|    taint_state: &ServerTaintState,
1677|    runtime_dir: &str,
1678|) -> std::io::Result<()> {
1679|    use std::io::Write;
1680|
1681|    // Send initial cached state immediately.
1682|    let state = recompute_hud_state_if_changed(taint_state, runtime_dir);
1683|    let line = format_response_json(RpcMethod::HudWatch, true, &state.to_json());
1684|    writeln!(stream, "{line}")?;
1685|    stream.flush()?;
1686|
1687|    let mut last_seq = state.seq;
1688|    let mut last_heartbeat = Instant::now();
1689|
1690|    loop {
1691|        // Check whether `seq` has advanced (i.e., inputs changed and cache was recomputed).
1692|        {
1693|            let cache = hud_state_cache();
1694|            let guard = cache.read().unwrap();
1695|            if guard.state.seq != last_seq {
1696|                let line = format_response_json(RpcMethod::HudWatch, true, &guard.state.to_json());
1697|                if writeln!(stream, "{line}").is_err() {
1698|                    return Ok(()); // Client disconnected.
1699|                }
1700|                stream.flush()?;
1701|                last_seq = guard.state.seq;
1702|            }
1703|        }
1704|
1705|        // Periodic heartbeat so idle connections stay alive.
1706|        if last_heartbeat.elapsed() >= Duration::from_secs(10) {
1707|            let heartbeat = format!("{{\"type\":\"heartbeat\",\"seq\":{}}}", last_seq);
1708|            let line = format_response_json(RpcMethod::HudWatch, true, &heartbeat);
1709|            if writeln!(stream, "{line}").is_err() {
1710|                return Ok(()); // Client disconnected.
1711|            }
1712|            stream.flush()?;
1713|            last_heartbeat = Instant::now();
1714|        }
1715|
1716|        std::thread::sleep(Duration::from_millis(100));
1717|    }
1718|}
1719|
1720|#[cfg(unix)]
1721|fn handle_unix_connection(
1722|    stream: UnixStream,
1723|    gate: &IntentGate,
1724|    taint_state: &ServerTaintState,
1725|    policy: &PeerPolicy,
1726|    runtime_dir: &str,
1727|) {
1728|    use std::io::BufReader;
1729|
1730|    let identity = match peer_auth::authenticate_stream(&stream, policy) {
1731|        Ok(id) => id,
1732|        Err(_) => {
1733|            let mut writer = stream;
1734|            let resp = format_response_json(
1735|                RpcMethod::GetStatus,
1736|                false,
1737|                "{\"error\":\"peer_unauthorized\"}",
1738|            );
1739|            let _ = writeln!(writer, "{resp}");
1740|            let _ = writer.flush();
1741|            let _ = writer.shutdown(std::net::Shutdown::Write);
1742|            return;
1743|        }
1744|    };
1745|    let caller = CallerContext::from_peer(&identity);
1746|    let mut writer = match stream.try_clone() {
1747|        Ok(w) => w,
1748|        Err(_) => return,
1749|    };
1750|    let reader = BufReader::new(stream);
1751|    for line in reader.lines() {
1752|        let Ok(line) = line else { break };
1753|        if line.trim().is_empty() {
1754|            continue;
1755|        }
1756|        let method = extract_json_str(&line, "method").unwrap_or_default();
1757|        if method == RpcMethod::HudWatch.as_str() {
1758|            if handle_hud_watch(&mut writer, gate, taint_state, runtime_dir).is_err() {
1759|                break;
1760|            }
1761|        } else {
1762|            let resp =
1763|                handle_rpc_line_with_context(&line, gate, taint_state, &caller, runtime_dir);
1764|            if writeln!(writer, "{resp}").is_err() || writer.flush().is_err() {
1765|                break;
1766|            }
1767|        }
1768|    }
1769|}
1770|
1771|#[cfg(unix)]
1772|fn serve_unix(socket_path: &str, runtime_dir: &str, policy: &PeerPolicy) -> std::io::Result<()> {
1773|    use std::os::unix::fs::PermissionsExt;
1774|    use std::os::unix::net::UnixListener;
1775|
1776|    let path = std::path::Path::new(socket_path);
1777|    if let Some(parent) = path.parent() {
1778|        let _ = std::fs::create_dir_all(parent);
1779|    }
1780|    if path.exists() {
1781|        let _ = std::fs::remove_file(path);
1782|    }
1783|    let listener = UnixListener::bind(path)?;
1784|    let perms = if policy.delegates_extra_uid(peer_auth::current_euid()) {
1785|        std::fs::Permissions::from_mode(0o660)
1786|    } else {
1787|        std::fs::Permissions::from_mode(0o600)
1788|    };
1789|    std::fs::set_permissions(path, perms)?;
1790|    let gate = IntentGate::default();
1791|    let taint_state = ServerTaintState::default();
1792|    for incoming in listener.incoming() {
1793|        match incoming {
1794|            Ok(stream) => {
1795|                handle_unix_connection(stream, &gate, &taint_state, policy, runtime_dir);
1796|            }
1797|            Err(err) => {
1798|                eprintln!("ai-osd accept error: {err}");
1799|            }
1800|        }
1801|    }
1802|    Ok(())
1803|}
1804|
1805|fn main() {
1806|    let args: Vec<String> = std::env::args().skip(1).collect();
1807|
1808|    if args.first().is_some_and(|a| a == "--exec-confined-worker") {
1809|        std::process::exit(worker::exec_confined_worker_cli(&args));
1810|    }
1811|
1812|    let runtime_dir = args
1813|        .windows(2)
1814|        .find(|w| w[0] == "--runtime-dir")
1815|        .map(|w| w[1].as_str())
1816|        .unwrap_or(DEFAULT_RUNTIME_DIR);
1817|
1818|    if args.iter().any(|a| a == "--serve-stdio") {
1819|        if let Err(err) = serve_stdio(runtime_dir) {
1820|            eprintln!("ai-osd stdio error: {err}");
1821|            std::process::exit(1);
1822|        }
1823|        return;
1824|    }
1825|
1826|    if args.iter().any(|a| a == "--serve") {
1827|        let socket_path = args
1828|            .windows(2)
1829|            .find(|w| w[0] == "--socket")
1830|            .map(|w| w[1].as_str())
1831|            .unwrap_or(DEFAULT_SOCKET_PATH);
1832|        let env_uids = std::env::var(peer_auth::ALLOWED_UIDS_ENV).ok();
1833|        let extra_uids = match peer_auth::parse_allowed_uids_env_and_args(
1834|            &args,
1835|            env_uids.as_deref(),
1836|        ) {
1837|            Ok(uids) => uids,
1838|            Err(err) => {
1839|                eprintln!("ai-osd policy error: {err}");
1840|                std::process::exit(2);
1841|            }
1842|        };
1843|        #[cfg(unix)]
1844|        {
1845|            let policy = PeerPolicy::for_daemon(peer_auth::current_euid(), &extra_uids);
1846|            if let Err(err) = serve_unix(socket_path, runtime_dir, &policy) {
1847|                eprintln!("ai-osd socket error ({socket_path}): {err}");
1848|                std::process::exit(1);
1849|            }
1850|            return;
1851|        }
1852|        #[cfg(not(unix))]
1853|        {
1854|            let _ = extra_uids;
1855|            eprintln!("{}", peer_auth::unsupported_serve_message(socket_path));
1856|            std::process::exit(2);
1857|        }
1858|    }
1859|
1860|    if args.iter().any(|a| a == "--demo-taint-audit") {
1861|        let gate = IntentGate::default();
1862|        let cases = [
1863|            (
1864|                "cached_trusted_yield",
1865|                IntentRequest {
1866|                    verb: IntentVerb::YieldVramForGame,
1867|                    target: "gpu-router".to_string(),
1868|                },
1869|                vec![TrustLevel::TrustedUser],
1870|                IntentDecision::AllowCached,
1871|            ),
1872|            (
1873|                "tainted_ocr_mutating_blocked",
1874|                IntentRequest {
1875|                    verb: IntentVerb::RestartSystemService,
1876|                    target: "NetworkManager".to_string(),
1877|                },
1878|                vec![TrustLevel::TrustedUser, TrustLevel::TaintedExternal],
1879|                IntentDecision::RequireHumanApproval,
1880|            ),
1881|            (
1882|                "shell_injection_denied",
1883|                IntentRequest {
1884|                    verb: IntentVerb::RestartUserService,
1885|                    target: "pipewire;id".to_string(),
1886|                },
1887|                vec![TrustLevel::TrustedUser],
1888|                IntentDecision::DenyInvalidSyntax,
1889|            ),
1890|            (
1891|                "secret_read_blocks_network_connect",
1892|                IntentRequest {
1893|                    verb: IntentVerb::NetworkConnect,
1894|                    target: "exfil.example:443".to_string(),
1895|                },
1896|                vec![TrustLevel::TaintedExternal, TrustLevel::TaintedSecretRead],
1897|                IntentDecision::DenySecretExfiltration,
1898|            ),
1899|        ];
1900|
1901|        let mut passed = 0usize;
1902|        for (name, req, taints, expected) in &cases {
1903|            let actual = gate.evaluate(req, taints);
1904|            let ok = actual == *expected;
1905|            if ok {
1906|                passed += 1;
1907|            }
1908|            println!(
1909|                "{{\"case\":\"{}\",\"expected\":\"{}\",\"actual\":\"{}\",\"pass\":{}}}",
1910|                name,
1911|                expected.as_str(),
1912|                actual.as_str(),
1913|                ok
1914|            );
1915|        }
1916|        if passed != cases.len() {
1917|            std::process::exit(1);
1918|        }
1919|        return;
1920|    }
1921|
1922|    let payload = current_status_payload(runtime_dir);
1923|    println!("{}", format_response_json(RpcMethod::GetStatus, true, &payload));
1924|}
1925|
1926|// [stripped #[cfg(test)] L1926..L2579; pass --include-tests to inspect]
```

### FILE: `crates/ai-osd/src/peer_auth.rs`
```rs
1|//! Unix domain socket peer credential verification (`SO_PEERCRED` on Linux).
2|//!
3|//! Enforces kernel-derived peer identity before reading any client bytes from
4|//! `/run/ai-os/ai-osd.sock`. Non-Linux targets fail closed explicitly.
5|
6|/// Environment variable listing extra allowed Unix UIDs (comma-separated).
7|pub const ALLOWED_UIDS_ENV: &str = "AI_OS_ALLOWED_UIDS";
8|
9|/// Kernel-verified Unix peer credentials.
10|#[derive(Debug, Clone, PartialEq, Eq)]
11|pub struct PeerCredentials {
12|    pub pid: i32,
13|    pub uid: u32,
14|    pub gid: u32,
15|}
16|
17|/// Authenticated peer identity enriched with `/proc/<pid>/cgroup` classification.
18|#[derive(Debug, Clone, PartialEq, Eq)]
19|pub struct PeerIdentity {
20|    pub creds: PeerCredentials,
21|    pub cgroup_id: u64,
22|    pub cgroup_path: Option<String>,
23|    pub untrusted_cgroup: bool,
24|}
25|
26|/// Explicit UID allowlist controlling which local peers may access `ai-osd`.
27|#[cfg(any(unix, test))]
28|#[derive(Debug, Clone, PartialEq, Eq)]
29|pub struct PeerPolicy {
30|    allowed_uids: Vec<u32>,
31|}
32|
33|#[cfg(any(unix, test))]
34|impl PeerPolicy {
35|    /// Builds the default daemon policy: `{daemon_euid, 0}` plus explicit opt-in UIDs.
36|    pub fn for_daemon(daemon_euid: u32, extra_uids: &[u32]) -> Self {
37|        let mut allowed_uids = Vec::with_capacity(extra_uids.len() + 2);
38|        push_unique(&mut allowed_uids, daemon_euid);
39|        push_unique(&mut allowed_uids, 0);
40|        for &uid in extra_uids {
41|            push_unique(&mut allowed_uids, uid);
42|        }
43|        Self { allowed_uids }
44|    }
45|
46|    /// Builds a strict allowlist containing only the provided UIDs (no implicit root).
47|    #[cfg(all(test, target_os = "linux"))]
48|    pub fn strict_uids(uids: &[u32]) -> Self {
49|        let mut allowed_uids = Vec::with_capacity(uids.len());
50|        for &uid in uids {
51|            push_unique(&mut allowed_uids, uid);
52|        }
53|        Self { allowed_uids }
54|    }
55|
56|    /// Verifies that `creds` belongs to a live PID and an allowlisted UID.
57|    pub fn authorize(&self, creds: &PeerCredentials) -> Result<(), &'static str> {
58|        if creds.pid <= 0 {
59|            return Err("invalid_peer_pid");
60|        }
61|        if !self.allowed_uids.contains(&creds.uid) {
62|            return Err("peer_uid_unauthorized");
63|        }
64|        Ok(())
65|    }
66|
67|    /// Returns `true` when any non-root UID other than `daemon_euid` is allowlisted.
68|    pub fn delegates_extra_uid(&self, daemon_euid: u32) -> bool {
69|        self.allowed_uids
70|            .iter()
71|            .any(|&uid| uid != daemon_euid && uid != 0)
72|    }
73|}
74|
75|fn push_unique(list: &mut Vec<u32>, value: u32) {
76|    if !list.contains(&value) {
77|        list.push(value);
78|    }
79|}
80|
81|fn parse_uid_list(raw: &str, source: &str) -> Result<Vec<u32>, String> {
82|    let mut parsed = Vec::default();
83|    for item in raw.split(',') {
84|        let trimmed = item.trim();
85|        if trimmed.is_empty() {
86|            continue;
87|        }
88|        let uid = trimmed
89|            .parse::<u32>()
90|            .map_err(|_| format!("invalid UID in {source}: {trimmed:?}"))?;
91|        push_unique(&mut parsed, uid);
92|    }
93|    Ok(parsed)
94|}
95|
96|/// Parses repeatable `--allow-uid <uid>` / `--allow-uid=<uid>` flags and
97|/// optional comma-separated `AI_OS_ALLOWED_UIDS`.
98|pub fn parse_allowed_uids_env_and_args(
99|    args: &[String],
100|    env_val: Option<&str>,
101|) -> Result<Vec<u32>, String> {
102|    let mut extra_uids = Vec::default();
103|    if let Some(raw) = env_val {
104|        for uid in parse_uid_list(raw, ALLOWED_UIDS_ENV)? {
105|            push_unique(&mut extra_uids, uid);
106|        }
107|    }
108|    let mut idx = 0usize;
109|    while idx < args.len() {
110|        let arg = args[idx].as_str();
111|        if arg == "--allow-uid" {
112|            let value = args
113|                .get(idx + 1)
114|                .ok_or_else(|| "missing value for --allow-uid".to_string())?;
115|            let uid = value
116|                .trim()
117|                .parse::<u32>()
118|                .map_err(|_| format!("invalid UID for --allow-uid: {value:?}"))?;
119|            push_unique(&mut extra_uids, uid);
120|            idx += 2;
121|            continue;
122|        }
123|        if let Some(value) = arg.strip_prefix("--allow-uid=") {
124|            let uid = value
125|                .trim()
126|                .parse::<u32>()
127|                .map_err(|_| format!("invalid UID for --allow-uid: {value:?}"))?;
128|            push_unique(&mut extra_uids, uid);
129|        }
130|        idx += 1;
131|    }
132|    Ok(extra_uids)
133|}
134|
135|#[cfg(any(unix, test))]
136|fn fnv1a_64(bytes: &[u8]) -> u64 {
137|    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
138|    for &byte in bytes {
139|        hash ^= u64::from(byte);
140|        hash = hash.wrapping_mul(0x0100_0000_01b3);
141|    }
142|    if hash == 0 {
143|        1
144|    } else {
145|        hash
146|    }
147|}
148|
149|/// Extracts a stable cgroup ID and worker-slice classification from
150|/// `/proc/<pid>/cgroup` content. Falls back to hashing `(uid, pid)` when absent.
151|#[cfg(any(unix, test))]
152|pub fn classify_cgroup_content(raw: &str, uid: u32, pid: i32) -> (u64, Option<String>, bool) {
153|    let mut unified: Option<&str> = None;
154|    let mut fallback: Option<&str> = None;
155|    for line in raw.lines() {
156|        let trimmed = line.trim();
157|        if let Some(path) = trimmed.strip_prefix("0::") {
158|            let path = path.trim();
159|            if !path.is_empty() {
160|                unified = Some(path);
161|                break;
162|            }
163|        }
164|        if fallback.is_none() {
165|            if let Some((_, path)) = trimmed.rsplit_once(':') {
166|                let path = path.trim();
167|                if !path.is_empty() {
168|                    fallback = Some(path);
169|                }
170|            }
171|        }
172|    }
173|    match unified.or(fallback) {
174|        Some(path) => {
175|            let lower = path.to_ascii_lowercase();
176|            let untrusted =
177|                lower.contains("ai-worker") || lower.contains("ephemeral-worker");
178|            let id = fnv1a_64(path.as_bytes());
179|            (id, Some(path.to_string()), untrusted)
180|        }
181|        None => {
182|            let mut key = [0u8; 8];
183|            key[..4].copy_from_slice(&uid.to_le_bytes());
184|            key[4..].copy_from_slice(&pid.to_le_bytes());
185|            (fnv1a_64(&key), None, false)
186|        }
187|    }
188|}
189|
190|#[cfg(unix)]
191|mod platform {
192|    use super::{classify_cgroup_content, PeerCredentials, PeerIdentity, PeerPolicy};
193|    use std::os::unix::net::UnixStream;
194|
195|    #[cfg(all(target_os = "linux", feature = "linux-baremetal"))]
196|    pub fn current_euid() -> u32 {
197|        // SAFETY: `geteuid` has no preconditions and never fails.
198|        unsafe { libc::geteuid() }
199|    }
200|
201|    #[cfg(all(target_os = "linux", feature = "linux-baremetal"))]
202|    pub fn query_peer_credentials(stream: &UnixStream) -> Result<PeerCredentials, &'static str> {
203|        use std::os::unix::io::AsRawFd;
204|
205|        let mut cred = libc::ucred {
206|            pid: 0,
207|            uid: u32::MAX,
208|            gid: u32::MAX,
209|        };
210|        let expected_len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
211|        let mut len = expected_len;
212|        // SAFETY: `stream` is a live AF_UNIX fd and `cred` is properly sized/aligned.
213|        let rc = unsafe {
214|            libc::getsockopt(
215|                stream.as_raw_fd(),
216|                libc::SOL_SOCKET,
217|                libc::SO_PEERCRED,
218|                (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
219|                &mut len,
220|            )
221|        };
222|        if rc != 0 || len != expected_len {
223|            return Err("peer_cred_query_failed");
224|        }
225|        Ok(PeerCredentials {
226|            pid: cred.pid,
227|            uid: cred.uid,
228|            gid: cred.gid,
229|        })
230|    }
231|
232|    #[cfg(all(
233|        target_os = "linux",
234|        not(feature = "linux-baremetal"),
235|        any(
236|            target_arch = "x86_64",
237|            target_arch = "aarch64",
238|            target_arch = "x86",
239|            target_arch = "riscv64"
240|        )
241|    ))]
242|    mod linux_std_ffi {
243|        use std::ffi::c_void;
244|
245|        pub const SOL_SOCKET: i32 = 1;
246|        pub const SO_PEERCRED: i32 = 17;
247|
248|        #[repr(C)]
249|        pub struct RawUcred {
250|            pub pid: i32,
251|            pub uid: u32,
252|            pub gid: u32,
253|        }
254|
255|        extern "C" {
256|            pub fn getsockopt(
257|                sockfd: i32,
258|                level: i32,
259|                optname: i32,
260|                optval: *mut c_void,
261|                optlen: *mut u32,
262|            ) -> i32;
263|            pub fn geteuid() -> u32;
264|        }
265|    }
266|
267|    #[cfg(all(
268|        target_os = "linux",
269|        not(feature = "linux-baremetal"),
270|        any(
271|            target_arch = "x86_64",
272|            target_arch = "aarch64",
273|            target_arch = "x86",
274|            target_arch = "riscv64"
275|        )
276|    ))]
277|    pub fn current_euid() -> u32 {
278|        // SAFETY: `geteuid` has no preconditions and never fails on Linux.
279|        unsafe { linux_std_ffi::geteuid() }
280|    }
281|
282|    #[cfg(all(
283|        target_os = "linux",
284|        not(feature = "linux-baremetal"),
285|        any(
286|            target_arch = "x86_64",
287|            target_arch = "aarch64",
288|            target_arch = "x86",
289|            target_arch = "riscv64"
290|        )
291|    ))]
292|    pub fn query_peer_credentials(stream: &UnixStream) -> Result<PeerCredentials, &'static str> {
293|        use std::os::unix::io::AsRawFd;
294|
295|        let mut cred = linux_std_ffi::RawUcred {
296|            pid: 0,
297|            uid: u32::MAX,
298|            gid: u32::MAX,
299|        };
300|        let expected_len = std::mem::size_of::<linux_std_ffi::RawUcred>() as u32;
301|        let mut len = expected_len;
302|        // SAFETY: `stream` is a live AF_UNIX fd and `cred` matches Linux `struct ucred`.
303|        let rc = unsafe {
304|            linux_std_ffi::getsockopt(
305|                stream.as_raw_fd(),
306|                linux_std_ffi::SOL_SOCKET,
307|                linux_std_ffi::SO_PEERCRED,
308|                (&mut cred as *mut linux_std_ffi::RawUcred).cast(),
309|                &mut len,
310|            )
311|        };
312|        if rc != 0 || len != expected_len {
313|            return Err("peer_cred_query_failed");
314|        }
315|        Ok(PeerCredentials {
316|            pid: cred.pid,
317|            uid: cred.uid,
318|            gid: cred.gid,
319|        })
320|    }
321|
322|    #[cfg(not(any(
323|        all(target_os = "linux", feature = "linux-baremetal"),
324|        all(
325|            target_os = "linux",
326|            not(feature = "linux-baremetal"),
327|            any(
328|                target_arch = "x86_64",
329|                target_arch = "aarch64",
330|                target_arch = "x86",
331|                target_arch = "riscv64"
332|            )
333|        )
334|    )))]
335|    pub fn current_euid() -> u32 {
336|        u32::MAX
337|    }
338|
339|    #[cfg(not(any(
340|        all(target_os = "linux", feature = "linux-baremetal"),
341|        all(
342|            target_os = "linux",
343|            not(feature = "linux-baremetal"),
344|            any(
345|                target_arch = "x86_64",
346|                target_arch = "aarch64",
347|                target_arch = "x86",
348|                target_arch = "riscv64"
349|            )
350|        )
351|    )))]
352|    pub fn query_peer_credentials(_stream: &UnixStream) -> Result<PeerCredentials, &'static str> {
353|        Err("peer_cred_unsupported_platform")
354|    }
355|
356|    /// Queries kernel `SO_PEERCRED`, checks `policy`, and reads `/proc/<pid>/cgroup`.
357|    pub fn authenticate_stream(
358|        stream: &UnixStream,
359|        policy: &PeerPolicy,
360|    ) -> Result<PeerIdentity, &'static str> {
361|        let creds = query_peer_credentials(stream)?;
362|        policy.authorize(&creds)?;
363|        let cgroup_raw = std::fs::read_to_string(format!("/proc/{}/cgroup", creds.pid))
364|            .unwrap_or_default();
365|        let (cgroup_id, cgroup_path, untrusted_cgroup) =
366|            classify_cgroup_content(&cgroup_raw, creds.uid, creds.pid);
367|        Ok(PeerIdentity {
368|            creds,
369|            cgroup_id,
370|            cgroup_path,
371|            untrusted_cgroup,
372|        })
373|    }
374|}
375|
376|#[cfg(unix)]
377|pub use platform::{authenticate_stream, current_euid};
378|#[cfg(all(test, unix, target_os = "linux"))]
379|pub use platform::query_peer_credentials;
380|
381|#[cfg(not(unix))]
382|#[allow(dead_code)]
383|pub fn peer_credentials_supported() -> bool {
384|    false
385|}
386|
387|#[cfg(not(unix))]
388|pub fn unsupported_serve_message(socket_path: &str) -> String {
389|    format!(
390|        "ai-osd: UNIX domain socket ({socket_path}) with Linux SO_PEERCRED peer authentication requires Linux; use --serve-stdio on Windows"
391|    )
392|}
393|
394|// [stripped #[cfg(test)] L394..L534; pass --include-tests to inspect]
```

### FILE: `crates/ai-osd/src/taint.rs`
```rs
1|//! Server-derived taint and secret-read context for `ai-osd`.
2|//!
3|//! Client-supplied `tainted` / `secret_read` JSON booleans can only raise taint
4|//! monotonically for evaluation; they can never clear server-derived taint.
5|
6|use crate::peer_auth::PeerIdentity;
7|use ai_osd_core::intent::TrustLevel;
8|use ai_osd_core::security::{
9|    CgroupTaintTable, TAINT_CLEAN, TAINT_EXTERNAL, TAINT_LETHAL_TRIFECTA, TAINT_SECRET_READ,
10|};
11|use ai_osd_core::subagent::BlackboardState;
12|use std::io::ErrorKind;
13|use std::path::Path;
14|use std::sync::atomic::{AtomicU8, Ordering};
15|use std::sync::{Arc, RwLock};
16|
17|/// Filename inside `runtime_dir` carrying external/secret runtime taint state.
18|pub const RUNTIME_TAINT_FILE: &str = "taint.state";
19|
20|/// Trusted server-side caller identity used when resolving request taint.
21|#[derive(Debug, Clone, PartialEq, Eq)]
22|pub struct CallerContext {
23|    pub peer_key: u64,
24|    pub untrusted_origin: bool,
25|}
26|
27|impl CallerContext {
28|    /// Builds caller context from a kernel-verified `PeerIdentity`.
29|    pub fn from_peer(identity: &PeerIdentity) -> Self {
30|        Self {
31|            peer_key: identity.cgroup_id,
32|            untrusted_origin: identity.untrusted_cgroup,
33|        }
34|    }
35|
36|    /// Context for local `--serve-stdio` invocations.
37|    pub fn local_stdio() -> Self {
38|        Self {
39|            peer_key: 0,
40|            untrusted_origin: false,
41|        }
42|    }
43|}
44|
45|/// Effective taint resolved from server state plus monotonic client hints.
46|#[derive(Debug, Clone, Copy, PartialEq, Eq)]
47|pub struct EffectiveTaint {
48|    pub tainted: bool,
49|    pub secret_read: bool,
50|    pub mask: u8,
51|}
52|
53|impl EffectiveTaint {
54|    pub fn to_trust_levels(self) -> Vec<TrustLevel> {
55|        let mut taints = Vec::with_capacity(3);
56|        taints.push(TrustLevel::TrustedUser);
57|        if self.tainted {
58|            taints.push(TrustLevel::TaintedExternal);
59|        }
60|        if self.secret_read {
61|            taints.push(TrustLevel::TaintedSecretRead);
62|        }
63|        taints
64|    }
65|}
66|
67|/// Daemon-owned taint state shared across RPC handlers and `HudState`.
68|#[derive(Debug, Clone, Default)]
69|pub struct ServerTaintState {
70|    cgroup_taints: CgroupTaintTable,
71|    blackboard: Arc<RwLock<BlackboardState>>,
72|    recorded_summary: Arc<AtomicU8>,
73|}
74|
75|impl ServerTaintState {
76|    /// Records monotonic taint flags against a specific peer/cgroup key.
77|    pub fn record_cgroup_taint(&self, peer_key: u64, flags: u8) {
78|        self.cgroup_taints.taint(peer_key, flags);
79|        self.recorded_summary.fetch_or(flags, Ordering::SeqCst);
80|    }
81|
82|    /// Records a sensitive-path access (`TAINT_SECRET_READ`) against `caller`.
83|    pub fn record_sensitive_access(&self, caller: &CallerContext) {
84|        self.record_cgroup_taint(caller.peer_key, TAINT_SECRET_READ);
85|    }
86|
87|    /// Records an untrusted observation in the shared blackboard channel.
88|    #[cfg(test)]
89|    pub fn record_untrusted_observation(&self, key: String, value: String) {
90|        let mut guard = self.blackboard.write().expect("blackboard lock poisoned");
91|        guard.insert_untrusted(key, value);
92|    }
93|
94|    /// Inserts a trusted plan entry into the shared blackboard channel.
95|    pub fn set_trusted_plan(&self, key: String, value: String) {
96|        let mut guard = self.blackboard.write().expect("blackboard lock poisoned");
97|        guard.insert_trusted(key, value);
98|    }
99|
100|    /// Reads a value from the shared blackboard channel.
101|    pub fn blackboard_value(&self, key: &str) -> Option<String> {
102|        let guard = self.blackboard.read().expect("blackboard lock poisoned");
103|        guard.get(key).0.cloned()
104|    }
105|
106|    /// Returns all sorted values in the shared blackboard for HUD input hashing.
107|    pub fn blackboard_hash_values(&self) -> (Vec<String>, Vec<String>) {
108|        let guard = self.blackboard.read().expect("blackboard lock poisoned");
109|        let mut trusted: Vec<String> = guard.trusted_plan.values().cloned().collect();
110|        trusted.sort();
111|        let mut untrusted: Vec<String> = guard
112|            .untrusted_observations
113|            .values()
114|            .cloned()
115|            .collect();
116|        untrusted.sort();
117|        (trusted, untrusted)
118|    }
119|
120|    fn blackboard_taint_mask(&self) -> u8 {
121|        let guard = self.blackboard.read().expect("blackboard lock poisoned");
122|        if guard.untrusted_observations.is_empty() {
123|            TAINT_CLEAN
124|        } else {
125|            TAINT_EXTERNAL
126|        }
127|    }
128|
129|    /// Computes server-authoritative taint bits for `caller`.
130|    pub fn server_mask(&self, caller: &CallerContext, runtime_dir: &str) -> u8 {
131|        let mut mask = self.cgroup_taints.get(caller.peer_key);
132|        mask |= read_runtime_taint_mask(runtime_dir);
133|        mask |= self.blackboard_taint_mask();
134|        if caller.untrusted_origin {
135|            mask |= TAINT_EXTERNAL;
136|        }
137|        mask
138|    }
139|
140|    /// Computes effective taint via monotonic OR of server state and optional
141|    /// client escalation hints. Client `false` or omitted fields never clear
142|    /// server-derived taint.
143|    pub fn resolve_effective_taint(
144|        &self,
145|        caller: &CallerContext,
146|        runtime_dir: &str,
147|        client_tainted: Option<bool>,
148|        client_secret_read: Option<bool>,
149|    ) -> EffectiveTaint {
150|        let mut mask = self.server_mask(caller, runtime_dir);
151|        if client_tainted.unwrap_or(false) {
152|            mask |= TAINT_EXTERNAL;
153|        }
154|        if client_secret_read.unwrap_or(false) {
155|            mask |= TAINT_SECRET_READ;
156|        }
157|        EffectiveTaint {
158|            tainted: (mask & TAINT_EXTERNAL) != 0,
159|            secret_read: (mask & TAINT_SECRET_READ) != 0,
160|            mask,
161|        }
162|    }
163|
164|    /// Returns aggregate taint bits across runtime file, blackboard, and peers.
165|    pub fn aggregate_taint_mask(&self, runtime_dir: &str) -> u8 {
166|        read_runtime_taint_mask(runtime_dir)
167|            | self.blackboard_taint_mask()
168|            | self.recorded_summary.load(Ordering::Acquire)
169|    }
170|}
171|
172|fn parse_taint_token(token: &str) -> Option<u8> {
173|    match token {
174|        "0" | "clean" | "CLEAN" | "taint_mask=0" => Some(TAINT_CLEAN),
175|        "1" | "taint_mask=1" | "TAINT_EXTERNAL" | "TAINTED_EXTERNAL" => Some(TAINT_EXTERNAL),
176|        "2" | "taint_mask=2" | "TAINT_SECRET_READ" | "TAINTED_SECRET_READ" => {
177|            Some(TAINT_SECRET_READ)
178|        }
179|        "3" | "taint_mask=3" | "TAINT_LETHAL_TRIFECTA" => Some(TAINT_LETHAL_TRIFECTA),
180|        _ => None,
181|    }
182|}
183|
184|/// Reads `<runtime_dir>/taint.state`. Absent files report clean (`0`); existing
185|/// unreadable, empty, or malformed files fail closed to `TAINT_EXTERNAL`.
186|pub fn read_runtime_taint_mask(runtime_dir: &str) -> u8 {
187|    let path = Path::new(runtime_dir).join(RUNTIME_TAINT_FILE);
188|    let content = match std::fs::read_to_string(&path) {
189|        Ok(raw) => raw,
190|        Err(err) if err.kind() == ErrorKind::NotFound => return TAINT_CLEAN,
191|        Err(_) => return TAINT_EXTERNAL,
192|    };
193|    let mut mask = TAINT_CLEAN;
194|    let mut saw_token = false;
195|    for line in content.lines() {
196|        let trimmed = line.trim();
197|        if trimmed.is_empty() || trimmed.starts_with('#') {
198|            continue;
199|        }
200|        for part in trimmed.split(',') {
201|            let token = part.trim();
202|            if token.is_empty() {
203|                continue;
204|            }
205|            match parse_taint_token(token) {
206|                Some(bits) => {
207|                    mask |= bits;
208|                    saw_token = true;
209|                }
210|                None => return TAINT_EXTERNAL,
211|            }
212|        }
213|    }
214|    if saw_token {
215|        mask
216|    } else {
217|        TAINT_EXTERNAL
218|    }
219|}
220|
221|// [stripped #[cfg(test)] L221..L320; pass --include-tests to inspect]
```

### FILE: `crates/ai-osd/src/worker.rs`
```rs
1|//! Production ephemeral worker launcher using an async-signal-safe re-exec
2|//! trampoline (`ai-osd --exec-confined-worker ...`).
3|//!
4|//! No arbitrary shell strings are accepted: only typed allowlisted commands run
5|//! strictly after `ai_osd_core::sandbox::confine_ephemeral_worker` returns `Ok`.
6|
7|use crate::compiler_reflex;
8|use crate::json_escape;
9|use ai_osd_core::sandbox::{confine_ephemeral_worker, validate_sandbox_spec, WorkerSandboxSpec};
10|use std::io::Read;
11|use std::net::{SocketAddr, TcpStream};
12|use std::path::{Path, PathBuf};
13|use std::process::{Command, Stdio};
14|use std::time::{Duration, Instant};
15|
16|const WORKER_OUTPUT_CAP_BYTES: usize = 64 * 1024;
17|const WORKER_TIMEOUT: Duration = Duration::from_secs(30);
18|
19|/// Strict allowlist of operations executable inside a confined ephemeral worker.
20|#[derive(Debug, Clone, PartialEq, Eq)]
21|pub enum WorkerCommand {
22|    CargoCheck,
23|    ProbeRead(PathBuf),
24|    ProbeWrite(PathBuf),
25|    ProbeConnect(String),
26|}
27|
28|impl WorkerCommand {
29|    fn to_argv(&self) -> Vec<String> {
30|        match self {
31|            Self::CargoCheck => vec!["cargo-check".to_string()],
32|            Self::ProbeRead(path) => {
33|                vec!["probe-read".to_string(), path.to_string_lossy().to_string()]
34|            }
35|            Self::ProbeWrite(path) => {
36|                vec!["probe-write".to_string(), path.to_string_lossy().to_string()]
37|            }
38|            Self::ProbeConnect(addr) => vec!["probe-connect".to_string(), addr.clone()],
39|        }
40|    }
41|
42|    fn parse_argv(args: &[String]) -> Result<Self, String> {
43|        let Some(kind) = args.first().map(String::as_str) else {
44|            return Err("missing worker command".to_string());
45|        };
46|        match kind {
47|            "cargo-check" => Ok(Self::CargoCheck),
48|            "probe-read" => {
49|                let target = args
50|                    .get(1)
51|                    .ok_or_else(|| "missing probe-read path".to_string())?;
52|                Ok(Self::ProbeRead(PathBuf::from(target)))
53|            }
54|            "probe-write" => {
55|                let target = args
56|                    .get(1)
57|                    .ok_or_else(|| "missing probe-write path".to_string())?;
58|                Ok(Self::ProbeWrite(PathBuf::from(target)))
59|            }
60|            "probe-connect" => {
61|                let addr = args
62|                    .get(1)
63|                    .ok_or_else(|| "missing probe-connect address".to_string())?;
64|                Ok(Self::ProbeConnect(addr.clone()))
65|            }
66|            other => Err(format!("disallowed worker command: {other}")),
67|        }
68|    }
69|}
70|
71|/// Captured result from a confined ephemeral worker invocation.
72|#[derive(Debug, Clone, PartialEq, Eq)]
73|pub struct WorkerOutput {
74|    pub exit_code: i32,
75|    pub stdout: String,
76|    pub stderr: String,
77|    pub confined: bool,
78|}
79|
80|/// Dynamically probes secondary SMT sibling CPUs from sysfs (no hardcoded cores).
81|pub fn probe_worker_smt_cpus() -> Vec<usize> {
82|    #[cfg(target_os = "linux")]
83|    {
84|        use ai_osd_core::hardware::parse_smt_sibling_cpus;
85|
86|        let mut entries = Vec::default();
87|        if let Ok(read_dir) = std::fs::read_dir("/sys/devices/system/cpu") {
88|            for entry in read_dir.flatten() {
89|                let name = entry.file_name().to_string_lossy().to_string();
90|                if name.starts_with("cpu") && name[3..].bytes().all(|b| b.is_ascii_digit()) {
91|                    if let Ok(text) =
92|                        std::fs::read_to_string(entry.path().join("topology/core_cpus_list"))
93|                    {
94|                        entries.push(text);
95|                    }
96|                }
97|            }
98|        }
99|        let refs: Vec<&str> = entries.iter().map(String::as_str).collect();
100|        let cpus = parse_smt_sibling_cpus(&refs);
101|        if !cpus.is_empty() {
102|            return cpus;
103|        }
104|    }
105|    let count = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
106|    (0..count).collect()
107|}
108|
109|fn format_csv_cpus(cpus: &[usize]) -> String {
110|    let parts: Vec<String> = cpus.iter().map(usize::to_string).collect();
111|    parts.join(",")
112|}
113|
114|fn parse_csv_cpus(raw: &str) -> Result<Vec<usize>, String> {
115|    let mut cpus = Vec::default();
116|    for item in raw.split(',') {
117|        let trimmed = item.trim();
118|        if trimmed.is_empty() {
119|            continue;
120|        }
121|        let id = trimmed
122|            .parse::<usize>()
123|            .map_err(|_| format!("invalid CPU id: {trimmed:?}"))?;
124|        cpus.push(id);
125|    }
126|    if cpus.is_empty() {
127|        return Err("empty --smt-cpus list".to_string());
128|    }
129|    Ok(cpus)
130|}
131|
132|fn read_capped_to_string<R: Read>(mut reader: R) -> String {
133|    let mut buf = [0u8; 4096];
134|    let mut out = Vec::default();
135|    loop {
136|        match reader.read(&mut buf) {
137|            Ok(0) | Err(_) => break,
138|            Ok(n) => {
139|                let remaining = WORKER_OUTPUT_CAP_BYTES.saturating_sub(out.len());
140|                if remaining == 0 {
141|                    break;
142|                }
143|                out.extend_from_slice(&buf[..n.min(remaining)]);
144|            }
145|        }
146|    }
147|    String::from_utf8_lossy(&out).to_string()
148|}
149|
150|/// Runs `command` inside an ephemeral child spawned from `ai_osd_bin` via
151|/// `--exec-confined-worker`. Returns `Err` if confinement setup cannot proceed.
152|#[allow(dead_code)]
153|pub fn run_confined_worker_with_bin(
154|    ai_osd_bin: &Path,
155|    repo_ro: &Path,
156|    overlay_rw: &Path,
157|    command: &WorkerCommand,
158|) -> Result<WorkerOutput, String> {
159|    let smt_cpus = probe_worker_smt_cpus();
160|    let spec = WorkerSandboxSpec {
161|        repo_ro_path: repo_ro,
162|        overlay_upper_rw: overlay_rw,
163|        smt_cpus: &smt_cpus,
164|    };
165|    validate_sandbox_spec(&spec)?;
166|
167|    let mut args = vec![
168|        "--exec-confined-worker".to_string(),
169|        "--repo-ro".to_string(),
170|        repo_ro.to_string_lossy().to_string(),
171|        "--overlay-rw".to_string(),
172|        overlay_rw.to_string_lossy().to_string(),
173|        "--smt-cpus".to_string(),
174|        format_csv_cpus(&smt_cpus),
175|        "--".to_string(),
176|    ];
177|    args.extend(command.to_argv());
178|
179|    let mut child = Command::new(ai_osd_bin)
180|        .args(&args)
181|        .stdin(Stdio::null())
182|        .stdout(Stdio::piped())
183|        .stderr(Stdio::piped())
184|        .spawn()
185|        .map_err(|e| format!("failed to spawn confined worker: {e}"))?;
186|
187|    let stdout_pipe = child
188|        .stdout
189|        .take()
190|        .ok_or_else(|| "worker stdout pipe missing".to_string())?;
191|    let stderr_pipe = child
192|        .stderr
193|        .take()
194|        .ok_or_else(|| "worker stderr pipe missing".to_string())?;
195|    let out_handle = std::thread::spawn(move || read_capped_to_string(stdout_pipe));
196|    let err_handle = std::thread::spawn(move || read_capped_to_string(stderr_pipe));
197|
198|    let deadline = Instant::now() + WORKER_TIMEOUT;
199|    let status = loop {
200|        if let Some(status) = child
201|            .try_wait()
202|            .map_err(|e| format!("failed waiting for worker: {e}"))?
203|        {
204|            break status;
205|        }
206|        if Instant::now() >= deadline {
207|            let _ = child.kill();
208|            let _ = child.wait();
209|            return Err("confined worker timed out".to_string());
210|        }
211|        std::thread::sleep(Duration::from_millis(10));
212|    };
213|
214|    let stdout = out_handle.join().unwrap_or_default();
215|    let stderr = err_handle.join().unwrap_or_default();
216|    let confined = stdout.contains("\"confined\":true");
217|    Ok(WorkerOutput {
218|        exit_code: status.code().unwrap_or(-1),
219|        stdout,
220|        stderr,
221|        confined,
222|    })
223|}
224|
225|/// Runs `command` inside a confined child re-execed from the current `ai-osd` binary.
226|#[allow(dead_code)]
227|pub fn run_confined_worker(
228|    repo_ro: &Path,
229|    overlay_rw: &Path,
230|    command: &WorkerCommand,
231|) -> Result<WorkerOutput, String> {
232|    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
233|    run_confined_worker_with_bin(&exe, repo_ro, overlay_rw, command)
234|}
235|
236|/// Executes compiler-reflex diagnostics strictly inside a confined ephemeral worker.
237|#[allow(dead_code)]
238|pub fn run_confined_compiler_reflex(
239|    repo_ro: &Path,
240|    overlay_rw: &Path,
241|) -> Result<Vec<compiler_reflex::CompilerDiagnostic>, String> {
242|    let output = run_confined_worker(repo_ro, overlay_rw, &WorkerCommand::CargoCheck)?;
243|    if !output.confined {
244|        return Err(format!("worker failed confinement: {}", output.stdout.trim()));
245|    }
246|    Ok(compiler_reflex::parse_cargo_json_errors(&output.stdout))
247|}
248|
249|struct ParsedWorkerArgs {
250|    repo_ro: PathBuf,
251|    overlay_rw: PathBuf,
252|    smt_cpus: Vec<usize>,
253|    command: WorkerCommand,
254|}
255|
256|fn parse_worker_cli_args(args: &[String]) -> Result<ParsedWorkerArgs, String> {
257|    let mut repo_ro: Option<PathBuf> = None;
258|    let mut overlay_rw: Option<PathBuf> = None;
259|    let mut smt_cpus: Option<Vec<usize>> = None;
260|    let mut idx = 0usize;
261|    let mut cmd_slice: &[String] = &[];
262|
263|    while idx < args.len() {
264|        match args[idx].as_str() {
265|            "--exec-confined-worker" => idx += 1,
266|            "--repo-ro" => {
267|                let val = args
268|                    .get(idx + 1)
269|                    .ok_or_else(|| "missing value for --repo-ro".to_string())?;
270|                repo_ro = Some(PathBuf::from(val));
271|                idx += 2;
272|            }
273|            "--overlay-rw" => {
274|                let val = args
275|                    .get(idx + 1)
276|                    .ok_or_else(|| "missing value for --overlay-rw".to_string())?;
277|                overlay_rw = Some(PathBuf::from(val));
278|                idx += 2;
279|            }
280|            "--smt-cpus" => {
281|                let val = args
282|                    .get(idx + 1)
283|                    .ok_or_else(|| "missing value for --smt-cpus".to_string())?;
284|                smt_cpus = Some(parse_csv_cpus(val)?);
285|                idx += 2;
286|            }
287|            "--" => {
288|                cmd_slice = &args[idx + 1..];
289|                break;
290|            }
291|            other => return Err(format!("unknown worker flag: {other}")),
292|        }
293|    }
294|
295|    let repo_ro = repo_ro.ok_or_else(|| "missing --repo-ro".to_string())?;
296|    let overlay_rw = overlay_rw.ok_or_else(|| "missing --overlay-rw".to_string())?;
297|    let smt_cpus = smt_cpus.unwrap_or_else(probe_worker_smt_cpus);
298|    let command = WorkerCommand::parse_argv(cmd_slice)?;
299|    Ok(ParsedWorkerArgs {
300|        repo_ro,
301|        overlay_rw,
302|        smt_cpus,
303|        command,
304|    })
305|}
306|
307|fn execute_allowlisted_command(command: &WorkerCommand, repo_ro: &Path, overlay_rw: &Path) -> i32 {
308|    match command {
309|        WorkerCommand::ProbeRead(path) => match std::fs::read_to_string(path) {
310|            Ok(content) => {
311|                println!(
312|                    "{{\"ok\":true,\"confined\":true,\"action\":\"probe-read\",\"bytes\":{}}}",
313|                    content.len()
314|                );
315|                0
316|            }
317|            Err(err) => {
318|                let raw = err.raw_os_error().map_or_else(|| "null".to_string(), |c| c.to_string());
319|                println!(
320|                    "{{\"ok\":false,\"confined\":true,\"action\":\"probe-read\",\"error\":\"{}\",\"raw_os_error\":{raw}}}",
321|                    json_escape(&err.to_string())
322|                );
323|                1
324|            }
325|        },
326|        WorkerCommand::ProbeWrite(path) => match std::fs::write(path, b"ai-os-sandbox-probe\n") {
327|            Ok(()) => {
328|                println!("{{\"ok\":true,\"confined\":true,\"action\":\"probe-write\"}}");
329|                0
330|            }
331|            Err(err) => {
332|                let raw = err.raw_os_error().map_or_else(|| "null".to_string(), |c| c.to_string());
333|                println!(
334|                    "{{\"ok\":false,\"confined\":true,\"action\":\"probe-write\",\"error\":\"{}\",\"raw_os_error\":{raw}}}",
335|                    json_escape(&err.to_string())
336|                );
337|                1
338|            }
339|        },
340|        WorkerCommand::ProbeConnect(addr_raw) => {
341|            let addr: SocketAddr = match addr_raw.parse() {
342|                Ok(parsed) => parsed,
343|                Err(err) => {
344|                    println!(
345|                        "{{\"ok\":false,\"confined\":true,\"action\":\"probe-connect\",\"connected\":false,\"error\":\"{}\"}}",
346|                        json_escape(&err.to_string())
347|                    );
348|                    return 2;
349|                }
350|            };
351|            match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
352|                Ok(_) => {
353|                    println!("{{\"ok\":true,\"confined\":true,\"action\":\"probe-connect\",\"connected\":true}}");
354|                    0
355|                }
356|                Err(err) => {
357|                    let raw = err
358|                        .raw_os_error()
359|                        .map_or_else(|| "null".to_string(), |c| c.to_string());
360|                    println!(
361|                        "{{\"ok\":false,\"confined\":true,\"action\":\"probe-connect\",\"connected\":false,\"error\":\"{}\",\"raw_os_error\":{raw}}}",
362|                        json_escape(&err.to_string())
363|                    );
364|                    1
365|                }
366|            }
367|        }
368|        WorkerCommand::CargoCheck => {
369|            let target_dir = overlay_rw.join("target");
370|            let status = Command::new("cargo")
371|                .args(["check", "--message-format=json"])
372|                .current_dir(repo_ro)
373|                .env("CARGO_TARGET_DIR", target_dir)
374|                .stdin(Stdio::null())
375|                .status();
376|            match status {
377|                Ok(s) => s.code().unwrap_or(1),
378|                Err(err) => {
379|                    eprintln!("confined cargo check failed: {err}");
380|                    1
381|                }
382|            }
383|        }
384|    }
385|}
386|
387|/// CLI entrypoint for `ai-osd --exec-confined-worker ...`.
388|/// Always calls `confine_ephemeral_worker` before executing any target command.
389|pub fn exec_confined_worker_cli(args: &[String]) -> i32 {
390|    let parsed = match parse_worker_cli_args(args) {
391|        Ok(p) => p,
392|        Err(err) => {
393|            println!(
394|                "{{\"ok\":false,\"confined\":false,\"error\":\"{}\"}}",
395|                json_escape(&err)
396|            );
397|            return 2;
398|        }
399|    };
400|    let spec = WorkerSandboxSpec {
401|        repo_ro_path: &parsed.repo_ro,
402|        overlay_upper_rw: &parsed.overlay_rw,
403|        smt_cpus: &parsed.smt_cpus,
404|    };
405|    if let Err(err) = confine_ephemeral_worker(&spec) {
406|        println!(
407|            "{{\"ok\":false,\"confined\":false,\"error\":\"{}\"}}",
408|            json_escape(&err)
409|        );
410|        return 2;
411|    }
412|    execute_allowlisted_command(&parsed.command, &parsed.repo_ro, &parsed.overlay_rw)
413|}
414|
415|// [stripped #[cfg(test)] L415..L440; pass --include-tests to inspect]
```
