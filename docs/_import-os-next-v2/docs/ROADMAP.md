# AI-OS v2.4 — 4-Phase Execution Roadmap

> Reference Hardware: Intel Core i7-11800H (8C/16T, split-SMT `(0,8)`, AVX-512 VNNI) • NVIDIA RTX 3060 Laptop (6,144 MB GDDR6, `sm_86`, `nvidia-open`) • 16 GB DDR4-3200 • NVMe
> Architecture Baseline: [ARCHITECTURE.md](ARCHITECTURE.md)

## Phase 1: Foundation (Weeks 1–3) — Bootable `bootc` Image + Resource Arbiter
- [x] Custom `bootc` `Containerfile` on `bazzite-nvidia-open:stable` with stripped Rust binaries + shallow-cloned `llama.cpp` (`sm_86` + AVX-512 VNNI + Flash Attention) + `bootc container lint`
- [x] Cloud CI (`ci-bootc.yml`) green with GHA layer cache (~7 min rebuilds) + weekly `cron` + Renovate + Cosign signing
- [x] `systemd` slices (`ai-core.slice`), dynamic split-SMT `(0,8)` pinning (`ai-hw-probe`), `5,300 / 4,800 MB` VRAM caps, `D3cold` battery rule
- [x] PSI memory pressure parser & eviction policy (`parse_psi_memory`, `evaluate_memory_pressure`)
- [x] `intel_pstate=passive` + `psi=1` kernel arg setup in `bootstrap-bazzite-dualboot.sh`
- [ ] **Hardware Gate:** Boot bare-metal on i7-11800H / RTX 3060, run `benchmarks/bench_matrix.py --live`, and verify Vulkan game launch drops AI VRAM to `0 MB` in `< 300 ms`

## Phase 2: IntentGate (Weeks 4–6) — Zero-Trust Kernel Sandbox
- [x] Pure-`std` `IntentGate` with allowlisted verbs, `TaintedExternal` HITL privilege drop, and 3-strike circuit breaker
- [x] `TAINT_SECRET_READ` (`is_sensitive_path`) blocking `network_connect` (`DenySecretExfiltration`) + automated red-team test & `--demo-taint-audit`
- [x] `nftables` per-cgroup egress air-gap ruleset (`os/nftables/ai-os-airgap.nft`, `< 1 ms`, zero `veth` overhead) + loader unit (`ai-os-airgap.service` enabled in `bootc` image)
- [x] Boot & eBPF/LSM readiness check helpers (`os/scripts/ai-os-boot-verify.sh`, `os/scripts/ai-os-ebpf-check.sh`)
- [x] Atomic Btrfs CoW checkpoint helper (`os/scripts/ai-os-checkpoint.sh`)
- [x] Split `BPF_LSM` (`bpf_d_path()`) + `seccomp_unotify`/`ADDFD` enforcement spec ([ADR-003](adr/003-taint-security-and-sandbox.md))
- [ ] **Linux Runtime Gate:** Load `BPF_PROG_TYPE_LSM` bytecode (`lsm=...,bpf`), `seccomp_unotify` + `ADDFD` network broker, and pass kernel-level red-team suite (`~/.ssh` read → `connect()` blocked)

## Phase 3: Sensory & Memory (Weeks 7–10) — Ambient Context & Local Recall
- [x] Pure-`std` hybrid BM25 + vector RRF + FSRS `consolidate_entries()` memory module
- [ ] `fanotify` + embedded `sqlite-vec` + `FTS5` indexer (`< 5 ms` recall)
- [ ] Headless `EGLImage` + `DMA-BUF` Wayland damage vision (auto-tagged `TaintedExternal`, `< 2 ms` diff)
- [x] PipeWire AEC push-to-talk audio ducking + persistent NVMe KV-cache (`< 150 ms` TTFT)
- [x] Thermal & Power Governor policy (`evaluate_thermal_policy`) + `ai-os-thermal-guard.timer` wired into `bootc` image
- [x] Next-gen 6 GB inference policies: adaptive quant selector, hybrid Gated DeltaNet `q4_0` 32K KV math, DDR4 spill bandwidth guard, LoRA hot-swap (`adapters.manifest.json`, `ai-os-lora-swap`), NVMe KV-slot Btrfs clone (`ai-os-kv-slot`), MTP/EAGLE-3/ngram selector, and Best-of-3 Compiler Oracle (`T=0.25/0.55/0.80`, `min_p=0.05`)

## Phase 4: Polish & SDK (Weeks 11–14) — Developer SDK & Desktop UX
- [x] **AI-OS Studio** (v5.5 standalone Node.js/Express 5 dashboard separated into Before Boot & After Boot, automated tests, security headers/Origin/rate-limit hardening, URL scheme safety, and [SPRINT_60_BACKLOG.md](SPRINT_60_BACKLOG.md))
- [x] Persistent `ai-osd` UNIX-socket (`--serve`) & cross-platform `--serve-stdio` JSON-RPC daemon
- [x] Zero-dependency Python `libaios` client SDK ([sdk/python/libaios.py](../sdk/python/libaios.py))
- [x] Typed `libaios` RPC request framing (`RpcRequest`, `format_request_json`, `parse_response_ok`)
- [x] Wayland HUD offline status & taint badge JSON helpers (`hud/ai-os-status.sh`, `hud/ai-os-taint-badge.sh`)
- [x] C ABI header for `libaios` ([sdk/c/libaios.h](../sdk/c/libaios.h))
- [ ] Rust/C ABI compiled library bindings for `libaios` & full QML Wayland overlay widget
- [ ] Reproducible direct-boot USB image / ISO installer (`build-iso.yml`)
