# ADR-002: Hardware Laws, Dynamic P-Core Affinity & Calibrated Model Matrix

- **Status:** Accepted (v2.4 Production Baseline)
- **Date:** 2026-12-23

## Context
Auditing the v2.3 blueprint against real GGUF sizes, model architectures, and Tiger Lake laptop hardware exposed three failure modes:
1. Three of five scenarios (`Qwen3.5-9B` IQ4_XS, `Gemma 4 E4B` Q4_K_M + `mmproj` with PLE tables, and `Qwen3-Coder-30B-A3B` IQ4_XS on 16 GB RAM) exceed the RTX 3060 6 GB / 16 GB RAM envelope.
2. Hardcoding `CPUAffinity=0,2,4,6` and `8,10` collides with SMT siblings on Tiger Lake CPUs where Linux often numbers physical cores `0..7` and SMT siblings `8..15`.
3. External HDMI/USB-C DisplayPort outputs are physically wired to the NVIDIA dGPU on most RTX 3060 laptops, holding scanout FDs open and blocking `D3cold`.

## Decision
1. **Strict Memory Envelopes (6 GB dGPU / 16 GB RAM):**
   - Internal display VRAM cap: **5,300 MB**.
   - External dGPU display VRAM cap: **4,800 MB**.
   - Host total peak RAM ceiling: **13,500 MB** (`ai-core.slice` `MemoryHigh=11G` soft cap, never Figure 1's contradictory `4.0 GB Max`).
   - Unified-memory APUs: GPU pool capped at **≤ 45% usable RAM** after UMA carve-out.
   - Tier 0 Safe Floor: `< 8,192 MB` RAM or `< 4` physical cores suspends autonomous AI daemons.
2. **Calibrated v2.4 Scenario Matrix:**
   - **Scenario 1 (Daily Flow):** `Qwen3.5-4B` Q4_K_M (benchmark bare vs `ngram-simple` vs `0.8B` Q8_0 draft due to Gated DeltaNet rollback overhead; realistic target 90–120 tok/s pending Stage 0 measurement).
   - **Scenario 2 (Deep Architect / Coding):** `Qwen3.5-9B` **UD-IQ3_XXS** (~4.0 GB weights, preserving sensitive `ssm_beta_alpha` tensors) or `Qwen3.5-4B` Q8_0 when external display is active.
   - **Scenario 3 (Vision Copilot):** `Qwen3.5-4B` Q4_K_M + native `mmproj` (~3.5–4.1 GB) or `Gemma 4 E2B` (replacing un-offloaded `Gemma 4 E4B` PLE ~6.3–7.5 GB).
   - **Scenario 4 (30B MoE Audit):** Gated to **≥ 24 GB RAM** tier (`Qwen3-Coder-30B-A3B-Instruct` UD-IQ3_XXS/IQ4_XS). On 16 GB laptops, fall back to Scenario 2.
   - **Scenario 5 (Gaming / Battery):** `0 MB` GPU VRAM; `LFM3-1.7B` Q4_K_M + `nomic-embed-text-v1.5` on CPU (~1.45 GB RAM).
3. **Dynamic Topology Probing:** `ai-hw-probe` parses `/sys/devices/system/cpu/cpu*/topology/core_cpus_list` to select disjoint physical cores (4 for `ai-cpu-router`, 2 for `ai-voice`), leaving remaining physical cores and all SMT siblings free for UI and audio IRQs.
4. **Honest `D3cold` Policy:** `d3cold_eligible = (!on_ac_power) && (!external_dgpu_display_connected)`.

## Consequences
- Zero PCIe 17× VRAM spill cliffs and zero OOM thrashing on 16 GB laptops.
- Stage 0 bare-metal benchmarks (`benchmarks/bench_matrix.py`) lock exact quantization winners and SHA256 hashes before Stage 1 deployment.
