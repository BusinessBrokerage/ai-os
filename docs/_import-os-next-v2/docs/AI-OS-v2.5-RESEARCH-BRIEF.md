# AI-OS v2.5 Architecture & 2025–2026 Research Brief

**Repository:** `BusinessBrokerage/ai-os`  
**Target Substrate:** Immutable Linux (`ghcr.io/ublue-os/bazzite-nvidia-open:stable`, stock kernel, zero out-of-tree forks)  
**Reference Hardware:** Intel i7-11800H (8C/16T split-SMT `(0,8)..(7,15)`, AVX-512 VNNI, 16 GB DDR4-3200) + NVIDIA RTX 3060 Laptop (6,144 MB GDDR6, `sm_86`) + NVMe

---

## 1. Executive Summary

`ai-os` replaces monolithic, always-resident Python agent loops with an **Event-Driven Rust Microkernel (`ai-osd`, ~10–25 MB RSS)**, **provable kernel-enforced prompt-injection defense (`CaMeL` + `BPF_LSM` + `Landlock V5`)**, **adaptive multi-tier local inference (`:8080` GPU / `:8081` CPU / `:8082` 1.58-bit battery)**, and a **stateless Intel iGPU Wayland HUD (`Quickshell` + `A2UI v1.0`)**.

---

## 2. Core Research Pillars & Architectural Mapping

### A. OS-Level Agent Microkernel
* **AIOS (COLM 2025):** Separates agent logic from LLM resources via six kernel modules (Scheduler, Context Snapshot/Restore, Memory Pager, Storage, Tool, Access), delivering up to **2.1x** concurrent throughput.
* **AgentsOS (Dec 2026) & EdgeAgent (Oct 2026):** Proved that event-driven, zero-resident agents with **suspend-and-yield scheduling** cut peak RAM by **3.4x–9.9x** and CPU usage by **1.7x–5.4x**.
* **Implementation in `ai-os`:**
  * `ai-osd` wakes ephemeral `Landlock V5` workers strictly on `fanotify`, `Hyprland`, or `Varlink` events.
  * Slow tool calls save KV state via `llama-server --slot-save-path /var/lib/ai-os/kv-cache` and yield `:8080`/`:8081` slots immediately.

### B. Reactive Behavior Tree Logic Engine
* **2026 Control Research & Kolibrie (Oct 2026):** Reactive **Behavior Trees (BTs)** with a shared **Temporal Blackboard** eliminate finite-state-machine transition explosion and evaluate sliding-window rules (e.g., typing cadence, compiler error bursts) in `< 50 µs` without waking an LLM.
* **Strict 6-Tier Preemption Order (`crates/ai-osd-core`):**
  1. **Hardware Gaming Yield:** Vulkan/DRM > 150 MB -> unload `:8080` (`< 300 ms`, **`0 MB` VRAM**) & unmap Quickshell.
  2. **CaMeL Security Quarantine:** Active taint (`0x1` / `0x3`) -> recoil HUD, chromatic fracture, block non-`AF_UNIX` sockets (`-EPERM`), spawn `ApprovalShield`.
  3. **Fast-Typing Flow Guard:** `typing_wpm > 45.0` -> retreat HUD quietly to far bezel corner.
  4. **Verified Compiler Reflex:** `OverlayFS` `cargo check` pass -> emit `GhostPillVerified`.
  5. **Signal-Driven Inference Routing:** Dispatch across `:8081` (CPU), `:8080` (GPU), or `:8082` (Battery) based on task difficulty, VRAM, and AC power.
  6. **Symbiotic Bezel Perch:** Dormant `2px` laminar filament on active window border.

### C. Provable Prompt-Injection Defense (Outside the LLM)
* **CaMeL (Google DeepMind / ETH Zurich, SaTML 2026) & Stateful Neuro-Symbolic Oversight (Dec 2026):** Isolates control flow from untrusted data flow and tracks capabilities deterministically at the tool boundary.
* **Implementation in `ai-os`:**
  * Pure-`std` per-cgroup taint table (`CLEAN = 0x0`, `EXTERNAL = 0x1`, `SECRET_READ = 0x2`).
  * **Lethal Trifecta (`0x3`):** Sleepable `BPF_LSM` (`lsm.s/file_open` + `lsm/socket_connect`) returns `-EPERM` on all non-`AF_UNIX` sockets; mutating intents downgrade to `RequireHumanApproval`.

### D. Safe Generative UI & Intel iGPU Spatial Surface
* **A2UI v0.9/v1.0 & AG-UI Protocol:** Agents stream declarative JSON adjacency lists (`createSurface`, `updateComponents`, `updateDataModel`) and `STATE_SNAPSHOT` / `input_required` events against a pre-approved catalog—never executable UI code.
* **Wayland & Quickshell v0.3 Physics:**
  * Pinned to Intel Iris Xe iGPU (`AQ_DRM_DEVICES` card0, **`0 MB` dGPU VRAM**).
  * Single-pass Qt 6 QRHI `.frag.qsb` 3D Fresnel ferrofluid shader (`< 0.4 ms/frame`).
  * Nested `Quickshell.Region` hit-masks keep 100% of screen space click-through outside spawned cards; `4px`-inset `BackgroundEffect.blurRegion` eliminates `wl_region` corner aliasing.
  * Mutating A2UI actions enforce `AllowedCallers::RendererOnly` + physical hardware gesture verification.

---

## 3. Calibrated Hardware & Multi-Tier Inference Matrix

| Tier / Port | Hardware Target | Model Stack (Late 2026) | Speculative Strategy | Memory Budget |
| :--- | :--- | :--- | :--- | :--- |
| **Kernel Spine** | CPU (All OS CI) | `ai-osd` + `ai-osd-core` (Pure Rust `std`) | N/A (`< 1 ms`) | ~15 MB RAM |
| **CPU Router (`:8081`)** | i7-11800H P-Cores `1–6` (`AVX-512 VNNI`, `--mlock`) | `FunctionGemma-270M` + `LFM3 1.7B` + `Granite 4.2 3B` (or `Gemma 4 E2B`) + `Harrier-OSS-V1-270M` / `EmbeddingGemma 2` | Zero-RAM `n-gram` only (skip standalone CPU drafts) | ~1.7–3.2 GB RAM, **0 MB VRAM** |
| **Voice (`sherpa-onnx`)** | CPU P-Cores `1–6` | `Moonshine v2 Streaming` (STT) + `Kitten TTS 2 Mini` / `Kokoro-82M` (TTS) | Streaming chunked ONNX | ~250–450 MB RAM, **0 MB VRAM** |
| **Battery / Gaming (`:8082`)** | CPU (`D3cold` / Vulkan active) | `BitNet-b1.58-2B-4T` (`I2_S` via `bitnet.cpp`) + `BitNet-embedding-270M` | 1.58-bit ternary kernels | ~0.5 GB RAM, **0 MB VRAM** |
| **GPU Router (`:8080`)** | RTX 3060 6 GB (`sm_86`, `--flash-attn`, `q4_0/q8_0` KV) | Internal: `Qwen3.5-4B` + `UI-TARS-2B-SFT` (`1.12 GB`)<br>External: `Qwen3.5-4B Q8_0` (`4.75 GB`) | `draft-mtp` (`n=2`) or `draft-eagle3` (1.5x–2.2x at batch 1) | `<= 5,300 MB` int / `<= 4,800 MB` ext / **`0 MB` gaming** |

---

## 4. Non-Negotiable Engineering Invariants

1. **Cross-Platform Pure-`std` Default CI:** `cargo test --workspace` MUST pass offline on Windows, macOS, and Linux with zero C toolchains. Gate Linux crates (`aya`, `landlock`, `seccompiler`, `nix`, `nvml-wrapper`, `evdev`, `atspi`, `rusqlite`) behind `#[cfg(target_os = "linux")]` + `--features linux-baremetal`.
2. **Host RAM & Split-SMT Isolation:** Enforce `MemoryMax=13500M` and `AllowedCPUs=1-6,9-15` in `os/systemd/ai-core.slice` (reserving `(0,8)` for IRQs and compositor).
3. **Immutable Root Boundary:** Store all models, `Btrfs` snapshots (`BTRFS_IOC_SNAP_CREATE_V2`), SQLite indexes (`sqlite-vec` + `FTS5`), and KV caches strictly under `/var/lib/ai-os/` (`chattr +C` on `models/`), never `/opt/ai-os/`.
4. **Bootc Kernel Args:** `intel_pstate=passive psi=1 lsm=lockdown,yama,integrity,selinux,bpf`.
