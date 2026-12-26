# ADR-001: Immutable OS Base, Mainline Kernel Policy & Gaming VRAM Yield

- **Status:** Accepted (v2.4 Production Baseline)
- **Date:** 2026-12-23

## Context
The v2.3 blueprint proposed combining `ublue-os` / `bootc` atomic updates with out-of-tree academic kernel patches (`cache_ext` pinned to Linux v6.6.8 and `gpu_ext` requiring patched `nvidia-open` + Linux 6.15+ verifier hooks), block-level `dm-verity` on Btrfs, and a claimed `312 µs` `gpu_ext` TSG preemption for gaming VRAM release.

## Decision
1. **Base Image:** Derive `os/Containerfile` from **`ghcr.io/ublue-os/bazzite-nvidia-open:stable`** using **`bootc`** and **`composefs`** (`fs-verity` digests) instead of block `dm-verity` on Btrfs.
2. **Mainline Kernel Only (v2.4):** Use the stock Fedora/Bazzite kernel with upstream **`sched_ext` (`scx_lavd`)**, **`MGLRU`**, **`Landlock`**, **`SELinux`**, and (in Stage 4) a single minimal non-sleepable **`BPF LSM`** via `aya`.
3. **Gaming VRAM Yield:** Hook `gamemoded` / Steam launch wrapper to call `POST http://127.0.0.1:8080/models/unload` with a 500 ms timeout fallback to `systemctl stop ai-gpu-router.service`, verifying 0 MB AI VRAM before launching Vulkan/Proton.
4. **Mutable Boundary:** Store models, skills, and memory under **`/var/lib/ai-os/`** (never `/opt/ai-os/`).
5. **Fast Dev Loop:** Use **`systemd-sysext` + `virtiofs`** for ~20–30 s hot-reload iteration during development; reserve full `bootc` OCI builds for integration and release CI.

## Evidence & Rejected Alternatives
- **`cache_ext` (v6.6.8 fork):** Rejected for production because it is not merged in mainline Linux and cannot share a kernel tree with `sched_ext` (6.12+) or `gpu_ext` (6.15+). Replaced by mainline `MGLRU` + cgroup v2 `memory.low`.
- **`gpu_ext` in v2.4:** Rejected because every kernel update breaks out-of-tree `nvidia-open` + verifier patches unless maintaining a custom kernel/kmod/MOK CI pipeline. Deferred to an isolated v3.0 `:lab` branch.
- **312 µs VRAM eviction claim:** Rejected on PCIe physics — TSG preemption suspends compute timeslices, not 5.25 GB of pinned `cudaMalloc` weights. Moving 5.25 GB across PCIe 4.0 x16 takes ~220–400 ms; explicit model unload is deterministic and zero-patch.

## Re-evaluate Trigger
Re-evaluate `gpu_ext` and `cache_ext` only after v2.4 completes Stage 5 daily-driver burn-in, or if upstream mainline merges equivalent hooks.
