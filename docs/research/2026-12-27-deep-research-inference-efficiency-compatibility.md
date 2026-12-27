# Research Packet: Inference Efficiency, Runtime Performance & Multi-Silicon Compatibility

- **Date:** 2026-12-27
- **Status:** `TAINTED_EXTERNAL` (web primary-source research; pending human & bare-metal verification)
- **Method:** Live web primary-source research (`search_web`).
- **Target Hardware Baseline:** RTX 3060 Laptop 6 GB (`sm_86`, 5,300 MB hard VRAM cap, 4,800 MB usable cap) / 16 GB RAM (13,500 MB ceiling); future profiles for 12–24 GB NVIDIA (`sm_89`/`sm_90`) and Unified APUs.

---

## Primary Source URLs Retrieved
- `llama.cpp` KV-cache quantization (`-ctk`/`-ctv`, `q8_0`/`q4_0`, perplexity, Flash Attention):
  - `sotaaz.com` KV cache guide: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHTDaoZF3UELRAoj35JVHrTDr87g53K4bEjO_kLuZlG72u8qjzM-LH_bOqgRbrIrvGsuuhArytb70mYzIIiiYYbZGblOA2eWL28kg41kfRDgJTAHmOa1SYPZw70QWk4MTabjYLggB_V89czpB7ubHQuL_Obbw==`
  - `github.com` (`llama.cpp` asymmetric KV cache discussion): `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEjKzqGSPESLeCrnNKNYH4Glnv9S4rrcC1FOTmbuf0NEOoR_jrf_gmJu97I_XPdu2q67eZzrOi_zVRBHLDjVs2SAyTTCAM5GKeZHvDXQriGhy4gIBFOwBt9iJ-1bqcJqLPmtzmp8RbQW2qDBc0=`
  - `omniforge.online` KV quant memory/PPL tradeoffs: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQE5b1t17Cyk4Trvc5KMayBOOY_v0D3m0pxoaCMOC_8w9ILIcrfQorOFMpVSsUCC7FueORM3jFoi7u0_sTmgNYh4NmXOZcLqJia-36K3gsHRcJi0dhK8sWTCU6RJ5K8mf0tdbrOeNFPvXlGMVEefWN0ekVqYhHmUFlo9-NCWnPiaLSYrUDp0jw==`
  - `nvidia.com` KV dequantization overhead discussion: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGvbWF8bB6qC3S8_rV2nclItQa9nbOAJ891S4jbM8djPJiY8sVtbvnXIc_NATFLU3-HFb7QKP3q4_7UXUzsljSVwBgyEnHiInBcw-B9-b_jg5mU6hIimIPvptwy-zijbdj4MatgC2WmJilGsbkq4dkovEByWQL3sDrYhjeOsF1GTav7EkFTWxut0IMHAL9W_pdtyT1CX-fm6v6b9vhFiU4Lk4UNkI6giIKXtP5n9sLRkIs0s6GuOugUnpUrBwGFFNHZVJPqIwGpZSw==`
- `llama-server` router mode (`/models`, `/models/unload`, LoRA hot-swap):
  - `huggingface.co` `llama-server` router guide: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFLL73ijuYoFke1Z6Swzv13bRj2KHG4CXW_qcbYYddKiE8BoV_kcXWzB33F3rUKGxt0VIZEYTZ6HDtsvJiD6Nd3LCI1tn7P61VM-_b3UNaWKRHk_hM4Ww2UNzmd3rK3nFlx3DhlNX_0yX8MJNyqaZK0Je_eYkhi5g==`
  - `github.com` LoRA slot invalidation: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHKn0P4Wy9mOKHWAjZgxm_wRd-uizdQgKeedZBzZTlWNCshUKvDn5AZwEjGBHAvv6oUJJXuZPnvsV9DHjLA7Wz8QJiVMiOmmvBarhQfbBUHJNcx4wwmc0WlIvE_lgz8FsoJXQrHBUqe5w==`
- `sched_ext` / `scx_lavd` / `intel_pstate=passive`:
  - `lwn.net` `scx_lavd` architecture: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEsN8Nw-j73sl9-pHVGCvPrIB-tmCqHVbHrMD3kfBKMKTLZKF0ZP_-6LMS9II_p-ESiWvqJzKAV2POrR-7CPE14gnDbuUFlYvHGgstzh9V6XE4NOmr-4lg=`
  - `igalia.com` `scx_lavd` latency/core compaction: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEaHlzcKRtQbxRRRedYFDjnImkrVtzPzxKpfymHP4IXzhh7TIFpjASoH5mOOkeV-9XvbnL4U1grwuXQNTMltP3ZO4p4n9XmTRYk_Y_7H3LDyCrbBwMgjChBkkELyHo1v7wjChpw6Hv_7BzDPFMIVBFm0cSuNjIaJhaByiJS2McfUDwge67ChIlNc0QNg==`
  - `lpc.events` gaming tail latency: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHn6Pp6jr2jpgIlRXjBSt7XmapHbLlgY8arnj5qVdeJmZATDPAlJDCCwzZetBcqYvRBuev4O-BXIYjX5XVoKjXamWVSI4j9lK3g0e25qG7v_zkrBN9HM7v54gR0Dn1L0CG_Ew==`
- SQLite `FTS5` + `sqlite-vec` vs Qdrant (embedded):
  - `joinloop.co.in` scaling/latency analysis: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHBfauxtFD2cIE78zGgcOspBYiBCZ1zSCG7Ma7LhvdEKbBsv7q683VeMHAfOV76dzgSIGJ5voN3JhEiGcMRdydzaOlvB4acKHTkCsyUQdUZe4YEnbrilA_mHqQcXVH76DAJn84H36p-xZTHBWAibuCxMVYUyPwlGJuiVsB5idu-`
  - `kanopylabs.com` local RAG comparison: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFGYIsvTmujQLigdY1cgwjqXh_c3sUDMb8kiug_z-VCcl1ZqaszJweCT8SmJGr6SbqAgZBoRf6a4QnRu2Pl4mnxf00THtgxWDhsXTJeiUGQBi5erWiVHpzsoCxdVzMIsWJnLsRX4GJSzMBgJGB_GdsL4g==`
  - `qdrant.tech`: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEHoSR_dTCvMwWCc7VlukJbMIjRRaCOMBk2svm_KmNf-IYDAHFO6BX-p39yPwQWjyhRg1XQg-G7nr3U9mZSMiPBavrE7GtMy0JNFkhmVVGNrhR0MyQh`
- ZRAM `zstd` + `vm.swappiness=100` + Btrfs `nodatacow` (`+C`):
  - `dev.to` ZRAM/GGUF behavior: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQF3YL3mk3K-9q_UjqCIKAzp9KnW-iKMD6vX3nVut5mRsvfrXxTkvqUhby4pcXwBSZ7cuvjvvn0eORzBSP4U7BkUyP3M9R-IM3gIsnclQN6Go3P8-ukzXHfuFXTFuwO36-Qi0Dl-4ZNiD9iFFyH2OfBud0BvDQFRRb17vpWqMrkAnC9A2dBHCkKMnT9ENJBSIhkk88Nn_d2-VOqBRg==`
  - `endeavouros.com` `zram-generator` / `sysctl`: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFy1qtZIaCgcxGH5ou2f_8Qy7FHjwpRG_TPh3BfILJHCHW9kVKkSlw-MldrNk1SNVYKgzMuDikqwjoWtB1cUJjyN7lOOym-hqh1vjY2iyxro0VudxURfc5BdMWFUn7TVW8zBRUn828wCIOkHWpI52uOci8t4CKF1S-mDicLPCtiIBprXDY9uxgdwgJlgJNN`
- Multi-silicon reality on Bazzite / Fedora Atomic:
  - `bazzite.gg` official docs: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGhsGzfNoqnF7OSdLKUaF2UzgHfM6QKTrHpfgAnhW9ViNxAz7aqa-JZCn389vKOTUBiIfLGw2yDyzxmx6TvRhVf3FerD-QwF973tmnAEcje6DEGMHvdXJGq0E=`
  - `frame.work` Strix Halo Linux/ROCm/TTM tuning: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHeMO8PUp_2brFYguRnDprOpP-gWRpTd_2WWMQWZI1btEU4vo13jxRJ9-6ab9bitjLhM7M5LhzX3sSS8g1DUsxnT3X90o8EoT-lwxSquv9XP8aU0fhZ7BjXZ5QG7RcdJ8WEgzRo1NuQd1uHLbXDVNY4jSVnduifmJom6VmwO25NG6DLJbzSwl476FuPHo6tkUJanbg0`
  - `github.com` Bazzite/Immutable NVIDIA layering: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQH9nr2GIYCPI3j8ekeKm8CnXZPB8c9A0tMxwmi0vR9jOWC33oAe2lyINz5CMNjqrUU4RCcwKzARhvEHaicZu7CEzs8HS7319KJXOiHkrWKD-jiFSZ3Lgcpcyei4HSHlmiSCclm06Va5ZzBissYu0pBZTY9WlAT661Vn4rUnw9dy83RtPqPWlVldaZOm4dN0BqllceNRnfFHoDHugE4OkYe`

---

## Core Findings

### 1. KV-Cache Quantization Matrix (`llama.cpp`, 8B Reference Model)
| KV Mode (`-ctk` / `-ctv`) | Bytes / Element | VRAM vs `f16` | Reported PPL Delta | Risk / Guidance |
| :--- | :--- | :--- | :--- | :--- |
| `f16` / `f16` | 2 B | 100% (~1 GB / 8K tok; ~4 GB / 32K) | Baseline | Safe, too heavy for 32K on 6 GB VRAM |
| `q8_0` / `q8_0` | ~1 B | **~50% savings** | `+0.005` to `+0.01` (near-lossless), <5% speed impact | **Primary Stage 0 benchmark default** |
| `q8_0` / `q4_0` (asymmetric) | ~0.75 B | **~62.5% savings** | Intermediate (needs local task eval) | **Secondary Stage 0 candidate** for `deep-architect` |
| `q4_0` / `q4_0` | ~0.5 B | **~75% savings** | `+0.1` to `+0.2+`; degrades needle/reasoning >32K | High-risk fallback only for constrained short context |

- **Hard Prerequisite:** `-fa on` + compile flag **`-DGGML_CUDA_FA_ALL_QUANTS=ON`** (without it, quantized KV caches silently fall back to CPU during long-context prefill, ~30x slower!).
- **Action for `crates/ai-osd-core/src/hardware.rs`:** Stage 0 `--live` on RTX 3060 must benchmark `q8_0/q8_0` vs `q8_0/q4_0` vs `q4_0/q4_0` before locking production `deep-architect` defaults.

### 2. `llama-server` Router Mode & Zero-VRAM Gaming Yield
- Router mode (omit `-m`, pass `--models-dir` + `--models-max`) runs each loaded model in an **isolated child process**, auto-evicting LRU when exceeding `--models-max`, and exposing `GET /models` + `POST /models/unload` with `{"model": "<id>"}`.
- There is **no native "unload-all" endpoint** — confirming our `os/scripts/gaming_yield.py` per-model iteration loop + `nvidia-smi` 0 MB verification is the exact right upstream pattern.
- **LoRA Hot-Swapping:** Keeping a single resident base model and swapping LoRA adapters saves VRAM over full model reloads; note that changing LoRA config on a slot invalidates that slot's token prefix cache (re-evaluation cost).

### 3. Scheduling, ZRAM & Btrfs Storage Physics
- **`scx_lavd` (Linux 6.12+ `sched_ext`):** Tracks `futex` wait/wake chains to identify latency-critical game render threads, assigns virtual deadlines, and supports topology-aware P-core preference / E-core compaction.
- **`intel_pstate=passive`:** Keeps CPUfreq governors (`schedutil` or `performance` during GameMode) in control so hardware P-states don't fight `scx_lavd`. Best practice: invoke `scx_lavd` dynamically via GameMode (`scxctl switch -s lavd` / `default`) or `scx_loader` rather than forcing it globally for unrelated server loads.
- **ZRAM `zstd` + `vm.swappiness=100` + `vm.page-cluster=0`:** Quantized GGUF weights themselves don't compress well, *but* ZRAM compresses desktop/browser/background RAM so physical RAM stays free for GGUF `mmap` and avoids OOM thrash.
- **Btrfs `nodatacow` (`chattr +C`):** Essential on `/var/lib/ai-os/{memory,kv-cache,models,loras}` to prevent SQLite WAL fragmentation and write amplification.

### 4. Embedded Local Memory: SQLite (`FTS5` + `sqlite-vec`) vs Qdrant
| Dimension | SQLite (`FTS5` + `sqlite-vec`) | Qdrant (Embedded) |
| :--- | :--- | :--- |
| Indexing | Exact scan (`vec0`) + native BM25 (`FTS5`) | HNSW ANN graph + sparse/dense hybrid |
| RAM Footprint | **Minimal** (SQLite page cache + raw BLOBs; 100k x 384d ≈ ~150 MB disk) | **Higher** (holds HNSW graph in RAM unless quantized/mmapped) |
| Latency (<50K–100K chunks) | **1–5 ms** (zero IPC) | Sub-ms to single-digit ms |
| Latency (>500K chunks) | Scales linearly (slower without binary quantization) | Flat `O(log N)` |
| Backup / Ops | Single `.db` file, zero daemons | Dedicated directory layout & Rust binary dep |

- **Decision:** **ADOPT SQLite `FTS5` + `sqlite-vec`** for AI-OS Stage 1+ (fits 16 GB ceiling cleanly with single-file backups and zero background daemon RAM tax). Revisit Qdrant *only* for >500K-chunk enterprise profiles with ≥32–64 GB RAM.

### 5. Multi-Silicon Compatibility Matrix on Bazzite / Fedora Atomic
| Platform | Upstream Status (2025–2026) | AI-OS Track Verdict |
| :--- | :--- | :--- |
| **NVIDIA Open (`nvidia-open`, RTX 3060+ `sm_86`/`sm_89`/`sm_90`)** | Mature via pre-baked signed `bazzite-nvidia-open` images; avoids manual DKMS/MOK breaks. | **ADOPT (Production)** — primary reference track |
| **AMD Strix Halo Unified APU (`gfx1151`, up to 128 GB unified)** | Requires bleeding-edge kernel (v6.18+), ROCm 7.1+, `ttm.pages_limit` / `amdgpu.gttsize` tuning, and **Distrobox/Toolbox** isolation (firmware/VGPR regressions seen on early combos). | **LAB ONLY** — declarative future profile in Distrobox |
| **Intel Arc dGPU (Mesa)** | Good gaming/graphics acceleration on Fedora/Bazzite. | **LAB ONLY** — compute backend pending Vulkan/SYCL bench |
| **Intel NPU (`intel-vpu` / Level Zero / OpenVINO)** | Fragmented on immutable gaming distros; often needs out-of-tree DKMS or specialized runtimes. | **REJECT for v2.x production** (lab watch only) |

---

## 5-Point Adversarial Verification Gate

| Criterion | Verified Fact | Evidence / Link |
| :--- | :--- | :--- |
| **1. Upstream Status** | `llama.cpp` KV quant + router mode, `sched_ext`/`scx_lavd` (Linux 6.12+), `sqlite-vec`+`FTS5`, `zram-generator`, `bazzite-nvidia-open` are all upstream. AMD Strix Halo ROCm needs bleeding-edge kernel/Distrobox; Intel NPU needs out-of-tree tooling. | Primary docs listed above |
| **2. Maintenance Pulse** | Very high activity across `llama.cpp`, `scx-scheds`, Bazzite/OGC kernel, `sqlite-vec`. | Retrieved 2026-12-27 |
| **3. Exact Physics Budget** | RTX 3060 laptop measured tok/s, TTFT, exact 0 MB gaming yield latency, and `q8_0/q8_0` vs `q8_0/q4_0` task accuracy: **`unknown`** until Stage 0 `bench_matrix.py --live`. Reference literature: 8B `f16` KV ≈ 1 GB/8K, `q8_0` ≈ 50% less, `q4_0` ≈ 75% less. | Pending Phase B live GPU bench |
| **4. Failure Mode** | Missing `GGML_CUDA_FA_ALL_QUANTS=ON` causes ~30x silent CPU fallback; `q4_0` KV can loop/degrade >32K; early Strix Halo firmware/ROCm combos caused hard freezes; LoRA swap invalidates prefix cache. | `llama.cpp`, Framework/ROCm docs |
| **5. Rollback Cost** | Low: KV flags & presets live in manifest/Rust config; `scx_lavd` toggles via `scxctl switch -s default`; `sqlite-vec` is a single `.db` file. | Local config / `bootc` rollback |

## Verdict
- [x] **ADOPT (Production)** — `nvidia-open` base, `llama-server` router `/models/unload` loop, `scx_lavd` + `intel_pstate=passive` (dynamic via GameMode), ZRAM `zstd` + `vm.swappiness=100` + Btrfs `+C`, and SQLite `FTS5` + `sqlite-vec`.
- [x] **BENCHMARK FIRST (Stage 0 `--live`)** — `q8_0/q8_0` vs `q8_0/q4_0` vs `q4_0/q4_0` (with `-DGGML_CUDA_FA_ALL_QUANTS=ON`).
- [x] **LAB ONLY** — AMD Strix Halo ROCm (in Distrobox with TTM tuning) and Intel Arc compute profiles.
- [x] **REJECT (v2.x Production)** — Qdrant daemon on 16 GB baseline hosts and Intel NPU host DKMS integration.

**Rationale (2–3 sentences):** Primary sources validate our core 6 GB VRAM / 16 GB RAM physics decisions (single-resident router unload loop, ZRAM/Btrfs `+C`, SQLite `FTS5`+`sqlite-vec`, NVIDIA `nvidia-open` only for production) while exposing two actionable traps: compiling without `-DGGML_CUDA_FA_ALL_QUANTS=ON` and blindly defaulting to `q4_0/q4_0` KV caches at long context. AMD Strix Halo and Intel NPU should stay gated behind lab profiles to protect atomic `bootc` stability.
