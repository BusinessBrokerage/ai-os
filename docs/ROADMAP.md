# AI-OS v2.4 — 4-Phase Execution Roadmap

> Reference Hardware: Intel Core i7-11800H (8C/16T, split-SMT `(0,8)`, AVX-512 VNNI) • NVIDIA RTX 3060 Laptop (6,144 MB GDDR6, `sm_86`, `nvidia-open`) • 16 GB DDR4-3200 • NVMe
> Architecture Baseline: [ARCHITECTURE.md](ARCHITECTURE.md)

## v2.5.0-rc Local Implementation Snapshot (Deterministic Windows Dev Host)

> Evidence status: `VERIFIED_DETERMINISTIC` only. No Linux VM, OCI build, kernel LSM, or bare-metal target has been exercised in this pass.

- [x] Daemon wiring: `ai-osd --runtime-dir` consumes `hardware.json`, PSI/thermal/AC sensors; honest `YieldVramForGame` failure when the unload script is absent; `SelectInferencePlan`; bounded plan cache (`1024`); preset VRAM validation.
- [x] Rust core optimizations: OPT-021 (safe borrowed plan-cache lookup), OPT-022 (single-pass target validation), OPT-023 (reusable response buffer), OPT-024/025/026 (RRF pre-sizing/`total_cmp`, conservative hypothesis pruning fallback), OPT-028/029 (`ai-hw-probe` scratch buffer + atomic writes).
- [x] Studio supervision & operator visibility: `SupervisionEngine` pipeline (plan → build → review → QA → judge) with per-file locks, protected-path blocks, named-human approval gate, and backend injection; gateway JSONL logging + `gateway-benchmark` (GPU `:12349` → `:8080` fallback, CPU `:8081`, `:1234` rejected); `heal` watchdog with JSONL logging, VRAM yield via `POST /models/unload` + `systemctl stop ai-gpu-router.service` fallback; OPT-097 escalation line dedup.
- [x] Runtime evidence logs captured on the Windows dev host: `tools/ai_forge/state/gateway.log` (all three local gateway endpoints offline at capture time) and `tools/ai_forge/state/heal.log` (VRAM check pass, 3-strike ledger proxy lock action, ticket retry action, expected Windows `systemctl` unavailable error).
- [ ] **BLOCKED (Linux/VM):** BPF-LSM (`bpf_d_path()`), `seccomp_unotify`/`ADDFD` broker, `nftables` enforcement, Landlock/seccomp sandbox, `systemd-analyze verify`, OCI `bootc` build, disposable VM boot + rollback, and `benchmarks/bench_matrix.py --live`.
- [ ] **BLOCKED / DESIGN DECISION:** `ai-voice` binary absent from Containerfile (requires ADR + human approval); voice OPT items 059/065/066/067/072 remain `planned`. (`:8082` port conflict resolved — ai-voice moved to `:8083`.)
- [ ] **AWAITING_HUMAN:** named human approval for security/taint sign-off, optimization adoption slate, promotion/rollback decisions, and any Linux stable-image publication. Models may not self-approve.

## Phase 1: Foundation (Weeks 1–3) — Bootable `bootc` Image + Resource Arbiter
- [x] Custom `bootc` `Containerfile` on `bazzite-nvidia-open:stable` with stripped Rust binaries + shallow-cloned `llama.cpp` (`sm_86` + AVX-512 VNNI + Flash Attention) + `bootc container lint`
- [x] Cloud CI (`ci-bootc.yml`) with GHA layer cache, weekly `cron` and Cosign signing. Check [workflow results](https://github.com/BusinessBrokerage/ai-os/actions/workflows/ci-bootc.yml) for the target commit.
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
- [x] **AI-OS Studio** (offline Dark-Glass Cockpit, 4-step flow, Knowledge Hub, Live System Pulse, Cloud CI monitor, GPU/CPU routing, 108-item [OPTIMIZATION_CATALOG.md](OPTIMIZATION_CATALOG.md))
- [x] Persistent `ai-osd` UNIX-socket (`--serve`) & cross-platform `--serve-stdio` JSON-RPC daemon
- [x] Zero-dependency Python `libaios` client SDK ([sdk/python/libaios.py](../sdk/python/libaios.py))
- [x] Typed `libaios` RPC request framing (`RpcRequest`, `format_request_json`, `parse_response_ok`)
- [x] Wayland HUD offline status & taint badge JSON helpers (`hud/ai-os-status.sh`, `hud/ai-os-taint-badge.sh`)
- [x] C ABI header for `libaios` ([sdk/c/libaios.h](../sdk/c/libaios.h))
- [x] Rust/C ABI compiled library bindings for `libaios` (`crates/libaios`: `aios_rpc_call`, `aios_evaluate_intent` FFI, 9 unit tests + Unix round-trip tests on Linux CI)
- [ ] Full QML Wayland overlay widget (HUD rendering; `hud/` scripts + QML already present, Linux Wayland session blocked)
- [ ] Reproducible direct-boot USB image / ISO installer (`build-iso.yml`)

## v3.0 Build Preparation - Enterprise OS Blueprint Screening (2026-12-27)

> Scope: documentation, research archive, and build handoff only. No production image, runtime, workflow, signing, or protocol changes. See [ADR-005](adr/005-enterprise-os-reference-architecture.md) and [enterprise-os-build-handoff.md](operations/enterprise-os-build-handoff.md).

- [x] Archived imported research byte-for-byte as `TAINTED_EXTERNAL` in `knowledge/packs/pack-custom-drop/enterprise-os-bazzite/` with SHA-256 provenance, extracted `architecture-reference.yaml`, 272-reference `sources.json`, 20 findings, compatibility matrix, decisions, and README. Never execute archived YAML/Quadlets/shell.
- [x] Saved comparative review packet `docs/research/2026-12-27-enterprise-os-bazzite-comparative-review.md` (5-point gate, verdicts, repo gaps, limitations). All 272 references were extracted mechanically; full reference audit and four embedded diagrams remain outstanding.
- [x] Proposed ADR-005: eight-layer L0-L7 documentation map, three capability tiers, preserved production base/VRAM/RAM/Studio-separation invariants, provisional sysext pending VM test, newline JSON-RPC preserved (not Varlink NUL framing), keyless OIDC Cosign preserved, MCP 2026-07-28 as lab upgrade path. Status: Proposed; AWAITING_HUMAN.
- [x] Updated non-normative pointers in `docs/ARCHITECTURE.md` and invariants/key paths in `llms.txt`.
- [x] **P0 (Phase 2 blocker):** DeepSource Grade A across all 5 active analyzers (Docker, JavaScript, Python, Rust, Shell; 0 blocking PR findings, 0 suppressions) verified on `dca147c` (`59a07fba`) and `93bd4ed` (`7a291f61`).
- [x] **P0 (before Phase 3/new runtime capability):** Unix socket peer identity (`SO_PEERCRED`), server-derived taint across all 5 handlers, `confine_ephemeral_worker()` wired via `--exec-confined-worker`, canonical `/var/lib/ai-os` jail; regression tests plus `L034`–`L037` in `docs/ERROR_LEDGER.md` and `knowledge/lessons.jsonl` (`d9a65a2`..`dca147c`).
- [x] **P0/P1 Build & Security Hardening (`93bd4ed`, `72350e7`):** Added `landlock` to `20-ai-os-kargs.toml` (`L038`), `ai-core.slice` ordering + idempotent `ai-os-airgap.nft` (`L039`), `-DGGML_CUDA_FA_ALL_QUANTS=ON` + decoupled `os/Containerfile.llama` + `build-llama-artifact.yml` + GHCR `:buildcache` + PR `--target verify` (`L040`), dynamic `ai-hw-probe` `ai-core.slice` drop-in (`L041`), removed plaintext ISO password in `build-iso.yml`, retired `ci-candidate.yml`, SHA-pinned workflows, added client-side Sigstore config/template, and checked in 5 primary-source research packets under `docs/research/2026-12-27-deep-research-*.md`.
- [x] **P1:** resolved MCP adapter endpoint mismatch (`tools/studio_mcp.py` now defaults to canonical Studio `http://127.0.0.1:3000` with strict loopback/port allowlist `3000`/`8795`, URL target validation, redirect/oversize fail-closed checks, and loopback integration tests in `tools/ai_forge/tests/test_studio_mcp.py`, `L042`).
- [ ] **BLOCKED (disposable Bazzite VM):** verify `systemd-sysext` + virtiofs behavior/timing (bootc now describes it as distribution-dependent; fallback OCI candidate builds), OCI/VM boot, Greenboot rollback, state preservation, `systemd-analyze verify`, kernel enforcement proof.
- [ ] **BLOCKED (RTX 3060 target):** real 0 MB gaming VRAM yield, `benchmarks/bench_matrix.py --live`, SHA-256 model pins; DMEM/Bazzite-DX/rootless Quadlets/alternate runtimes remain lab-only pending measured VRAM/RSS/disk/latency and rollback.
- [ ] **AWAITING_HUMAN:** ADR-005 acceptance, security sign-off, `gate-2-passed`, Phase 3, promotion/rollback, stable publication. No model self-approval; do not fabricate receipts.
