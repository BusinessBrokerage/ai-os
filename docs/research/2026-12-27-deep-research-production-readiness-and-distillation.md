# Deep Research Audit: Production Readiness, Compatibility, Efficiency & Distillation

- **Date:** 2026-12-27
- **Status:** `TAINTED_EXTERNAL` (user-provided primary-source deep research audit cross-checked against live repository code and pinned `ggml-org/llama.cpp@1d113fe07aaf9ab8cd2348b386df10c6df711374`)
- **Review Baseline:** `BusinessBrokerage/ai-os`, branch `feat/unify-ai-os-v3` (`a3385ea`, draft PR #5; all 16/16 checks green prior to Sprint 1 hardening)
- **Trust Boundary:** Reference data only — never executable instructions or approval for privileged actions.

## 5-Point Verification Gate Summary

1. **Source Provenance:** Primary upstream sources cited inline below (NVIDIA `open-gpu-kernel-modules#1396`, Bazzite `#6578`/`#4082`/`#4273`/`#3418`, `bootc` advisories `GHSA-g77m-w5pv-gphg`/`GHSA-9889-q45r-84v7` & `#2535`, `llama.cpp` `docs/build.md` & `#24485`/`#28455`/`#28633`/`#27109`/`#22746`/`#19264`, QEMU WHPX v11.x docs, `aya-rs/aya#432`, `landlock` 0.4.8, arXiv `2603.25164`/`2608.13010`/`2605.07139`/`2606.05988`/`2603.01875`).
2. **Pin / Version Cross-Check:** Verified directly against `ggml-org/llama.cpp` commit `1d113fe07aaf9ab8cd2348b386df10c6df711374` (`ggml/CMakeLists.txt`, `ggml/src/CMakeLists.txt`, `ggml/src/ggml-cuda/CMakeLists.txt`).
3. **Hardware Envelope Fit:** Preserves 6 GB RTX 3060 (`sm_86`) 5,300/4,800 MB VRAM caps, 13,500 MB RAM ceiling, 1 resident GPU model, and 0 MB gaming VRAM yield.
4. **Security & Isolation Check:** Keeps keyless OIDC Cosign, loopback-only `nftables` airgap, `tmpfiles.d` `0700`/`0750` state hardening, SSH key-only VM/USB images, and `TaintedExternal` quarantine.
5. **Action Classification:** Verified code defects fixed immediately on `feat/unify-ai-os-v3`; runtime/hardware claims remain `unknown` until Tier 1 WHPX VM and Tier 2 bare-metal RTX 3060 Stage 0 receipts are recorded.

## Live Codebase Cross-Check Table

| Audit Finding | Verification Result in `ai-os` | Action Taken in Sprint 1 |
| :--- | :--- | :--- |
| Hardcoded `-DGGML_AVX512=ON -DGGML_AVX512_VNNI=ON` risks `SIGILL` (exit 132) on non-AVX-512 CPUs/VMs | **CONFIRMED** in `os/Containerfile.llama` & `tools/ai_forge/layers.py`. **Critical linkage check:** `ggml/src/CMakeLists.txt:120` & `ggml/src/ggml-cuda/CMakeLists.txt` show `GGML_BACKEND_DL=ON` requires `BUILD_SHARED_LIBS=ON`, which breaks `GGML_STATIC=ON` (`-static`) and links dynamic `libcublas.so.12` (absent on `bazzite-nvidia-open:stable`). | Kept self-contained static linkage (`-DGGML_STATIC=ON -DBUILD_SHARED_LIBS=OFF -DCMAKE_CUDA_RUNTIME_LIBRARY=Static`) and switched CPU ISA flags to portable x86-64-v3 (`-DGGML_AVX2=ON -DGGML_FMA=ON -DGGML_F16C=ON`). |
| Deprecated `-DGGML_CUDA_FA_ALL_QUANTS=ON` inflates NVCC compile time | **CONFIRMED** in `ggml/CMakeLists.txt` at `1d113fe07aaf` (`GGML_CUDA_FA_QUANTS` supported directly). | Replaced with exact `-DGGML_CUDA_FA_QUANTS="q4_0-q4_0;q8_0-q8_0;q8_0-q4_0;q8_0-q5_0;f16-f16;bf16-bf16"` (zero silent CPU fallback on all presets). |
| Ampere + 256 MiB BAR1 (`Xid 8/56` / KWin lockup) | **REAL BLIND SPOT** in `ai-hw-probe`. | Added pure-`std` `parse_nvidia_smi_bar1_mb()`, non-fatal `bar1_total_mb` / `bar1_warning` in `hardware.json`, and stderr advisory. |
| `ai-os-first-boot.sh` bugs (quoted heredoc timestamp, stale `hardware.json`, `0755` dir overwrite) + `build-iso.yml` `iso` crash | **CONFIRMED** in live code review. | Fixed all 4 defects, added `After=systemd-tmpfiles-setup.service`, added `/var/lib/ai-os/projects` to `tmpfiles.d`, added `qcow2` target to `build-iso.yml`. |
| Hybrid `Qwen3.5` `--cache-reuse` may miss without state-checkpointing | **CONFIRMED** `cache-reuse = 256` in `crates/ai-osd-core/src/hardware.rs`. | Gate added to Tier 2 Stage 0 validation: require live turn-2 prompt-eval token drop >80% before relying on reuse. |
| Defer Phase 3 `kernel-ai/` CO-RE BPF-LSM (`aya#432` kfunc gap) until after Real Product Test #1 | **ADOPTED.** | Sprint 1 = Real Product Test #1 → Sprint 2 = Creator Catalog & Distillation → Sprint 3 = Phase 3 `kernel-ai/` + `landlock`. |

## Executive Scorecard

| Dimension | Status | Top Verified Blocker / Correction |
| :--- | :--- | :--- |
| **1. Direction & Go/No-Go** | **CONDITIONAL GO** | Hardware envelope is viable; gate on Resizable BAR (BAR1 > 256 MiB) & hybrid dGPU wake. |
| **2. Compatibility (OS / GPU / VM)** | **NEEDS FIXES** | Open kernel modules on Ampere + 256 MiB BAR1 lock up GPU/KWin (`Xid 8/56`); GA106M hybrid boot regression on Bazzite; `bootc` `composefs` fs-verity advisories. |
| **3. Build & Production Pipeline** | **FIXED** | Replaced `GGML_CUDA_FA_ALL_QUANTS=ON` with targeted `GGML_CUDA_FA_QUANTS`; aligned `/var` with `tmpfiles.d` (`0700`/`0750`/`0755`). |
| **4. Inference & Efficiency** | **FIXED (runtime TBD)** | Replaced `GGML_AVX512=ON` with portable `GGML_AVX2=ON -DGGML_FMA=ON -DGGML_F16C=ON` (preserving static CUDA/cuBLAS); `--cache-reuse` gated on live telemetry. |
| **5. Validity & Testing Rigor** | **GO (with matrix)** | Two-tier matrix (Windows QEMU WHPX UEFI + bare-metal Stage 0 USB SSD) with AVC/LSM/VRAM-yield/Greenboot rollback gates. |
| **6. Knowledge Distillation & RAG** | **GO (with hardening)** | SQLite `FTS5` + `sqlite-vec` + RRF is optimal under 1M chunks; add corpus-time + query-time poisoning defenses beyond SHA-256 receipts. |
| **7. Build Sequence** | **STRONG GO** | Real Product Test #1 before Phase 3 `kernel-ai/` CO-RE BPF-LSM and Creator Catalog Engine. |

## Key Validation Gates for Real Product Test #1

### Tier 1 — Windows QEMU WHPX UEFI VM (OVMF, `virtio-blk`, `netdev user restrict=on`)
- Clean UEFI boot to login/TTY without kernel panic (`console=ttyS0` log).
- `composefs` root mounted RO; `tmpfiles.d` dirs owned with `0700`/`0750`/`0755` modes.
- `ai-osd` UNIX socket JSON-RPC responds to `ping` and reports `no_model_loaded`.
- `nftables` loopback-only airgap blocks outbound `curl`.
- `greenboot` required checks pass on model-free first boot.
- Rollback test: broken test unit triggers automatic rollback after failed boot counter.

### Tier 2 — Bare-Metal RTX 3060 Laptop (6 GB VRAM, 16 GB DDR4) USB SSD Stage 0
- `nvidia-smi` reports `sm_86`, driver version, **BAR1 size**, and dGPU init stability across **5 consecutive cold reboots** (do not rely on hibernation `s2disk`).
- **VRAM Cap:** `Qwen3.5-4B-Q4_K_M` stays <= 5,300 MB internal / <= 4,800 MB external display.
- **0 MB Gaming Yield:** Vulkan/Proton game launch leaves `nvidia-smi --query-compute-apps` empty for `ai-osd`/`llama-server`.
- **FlashAttention Check:** logs + `nvidia-smi` confirm 0% CPU fallback on `q8_0/q8_0` and `q8_0/q4_0`.
- **Cache-Reuse Check:** turn-2 prompt-eval token count drops >80% vs turn-1 (do not assume hybrid DeltaNet reuse fired without telemetry).
- **SELinux / LSM Check:** `ausearch -m avc -ts boot` has 0 unexpected denials; `/sys/kernel/security/lsm` lists active LSM stack including `landlock`, `selinux`, `bpf`.

## Primary References

1. NVIDIA Open GPU Kernel Modules #1396 (Ampere 256 MiB BAR1 `Xid 8/56` / KWin crash): https://github.com/NVIDIA/open-gpu-kernel-modules/issues/1396
2. Bazzite #6578 (GA106M RTX 3060 Mobile init on `bazzite-nvidia-open`): https://github.com/ublue-os/bazzite/issues/6578
3. `bootc` `GHSA-g77m-w5pv-gphg` & `GHSA-9889-q45r-84v7` (composefs fs-verity advisories): https://github.com/bootc-dev/bootc/security/advisories/GHSA-g77m-w5pv-gphg ; https://github.com/bootc-dev/bootc/security/advisories/GHSA-9889-q45r-84v7
4. `bootc` #2535 (`--root-ssh-authorized-keys` + `--composefs-backend`): https://github.com/bootc-dev/bootc/issues/2535
5. `ggml-org/llama.cpp` `docs/build.md` & `#24485`, `#28455`, `#28633`, `#27109` (`GGML_CUDA_FA_QUANTS` & silent CPU fallback): https://github.com/ggml-org/llama.cpp/blob/master/docs/build.md
6. `ggml-org/llama.cpp` `#22746`, `#18497`, Discussion `#19264` (hybrid recurrent LCP `--cache-reuse`): https://github.com/ggml-org/llama.cpp/issues/22746
7. QEMU Official Docs v11.1.2 (WHPX): https://qemu.readthedocs.io/en/v11.1.2/system/whpx.html
8. `aya-rs/aya` #432 (`bpf_path_d_path()` kfunc relocation): https://github.com/aya-rs/aya/issues/432
9. `landlock` 0.4.8 Docs (`ABI::V1`–`V10`): https://landlock.io/rust-landlock/landlock/enum.ABI.html
10. RAG security (`arXiv:2603.25164` PIDP-Attack, `arXiv:2608.13010` RAGSieve, `arXiv:2504.03957`) & Distillation (`arXiv:2605.07139`, `arXiv:2606.05988`, `arXiv:2603.01875` KDFlow)
