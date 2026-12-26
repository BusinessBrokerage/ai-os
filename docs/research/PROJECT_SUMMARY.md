# AI-OS — Deep Research Summary & Directory Index

**Generated:** Sat Dec 26 2026  
**Project:** AI-OS v2.5.0-rc (v2.4 architecture baseline + local deterministic v2.5 work)  
**Reference Hardware:** Intel Core i7-11800H (8C/16T, split-SMT) · NVIDIA RTX 3060 Laptop (6,144 MB GDDR6, sm_86, nvidia-open) · 16 GB DDR4-3200 · NVMe

---

## 1. Project Overview

AI-OS is a local-first, zero-token AI operating system built as an immutable **bootc** container image on top of Universal Blue `bazzite-nvidia-open:stable`. It runs a pure-`std` Rust control plane (`ai-osd`) with an intent-based security gate, hybrid BM25+vector memory, VRAM yield-for-gaming, and a Wayland HUD.

The project follows a strict **4-tier local-first ladder** (AGENTS.md) — Tier 0 deterministic checks (compiler/tests) run locally before any cloud model is consulted. Cloud escalation (Tier 3) is reserved for architecture decisions, security/taint reviews, and multi-file refactors only after 2 failed local attempts.

---

## 2. Current Status — All 4 Phases

### Phase 1: Foundation — Bootable `bootc` Image + Resource Arbiter (Weeks 1–3)
**Status: Substantially complete; hardware gate blocked on Linux/VM.**

| Item | Status | Location |
|------|--------|----------|
| Custom bootc `Containerfile` on `bazzite-nvidia-open:stable` | ✅ Done | `os/Containerfile` |
| Stripped Rust binaries + shallow-cloned `llama.cpp` (sm_86 + AVX-512 VNNI + Flash Attention) | ✅ Done | `os/Containerfile` Stages 1–2 |
| `bootc container lint` in build | ✅ Done | `os/Containerfile` line 113 |
| Cloud CI (`ci-bootc.yml`) green with GHA layer cache, weekly cron, Renovate, Cosign signing | ✅ Done | `.github/workflows/ci-bootc.yml` |
| `systemd` slices (`ai-core.slice`), dynamic split-SMT `(0,8)` pinning | ✅ Done | `os/systemd/ai-core.slice`, `crates/ai-hw-probe/` |
| VRAM caps `5,300 / 4,800 MB` (internal/external display), `D3cold` battery rule | ✅ Done | `llms.txt` invariants |
| PSI memory pressure parser & eviction policy | ✅ Done | `crates/ai-osd-core/src/memory.rs` |
| `intel_pstate=passive` + `psi=1` kernel args | ✅ Done | `os/scripts/bootstrap-bazzite-dualboot.sh`, `os/bootc/20-ai-os-kargs.toml` |
| **Hardware Gate — bare-metal boot on i7-11800H / RTX 3060, run `bench_matrix.py --live`** | ❌ BLOCKED | `docs/ROADMAP.md` line 24 |

### Phase 2: IntentGate — Zero-Trust Kernel Sandbox (Weeks 4–6)
**Status: Complete; Linux runtime gate blocked.**

| Item | Status | Location |
|------|--------|----------|
| Pure-`std` `IntentGate` with allowlisted verbs, TaintedExternal HITL privilege drop, 3-strike circuit breaker | ✅ Done | `crates/ai-osd-core/src/intent.rs` |
| `TAINT_SECRET_READ` blocking `network_connect` (DenySecretExfiltration), `--demo-taint-audit` | ✅ Done | `crates/ai-osd-core/src/intent.rs` |
| `nftables` per-cgroup egress air-gap ruleset (< 1 ms) | ✅ Done | `os/nftables/ai-os-airgap.nft` |
| Boot & eBPF/LSM readiness check helpers | ✅ Done | `os/scripts/ai-os-boot-verify.sh`, `ai-os-ebpf-check.sh` |
| Atomic Btrfs CoW checkpoint helper | ✅ Done | `os/scripts/ai-os-checkpoint.sh` |
| BPF_LSM + seccomp_unotify/ADDFD enforcement spec | ✅ Done | `docs/adr/003-taint-security-and-sandbox.md` |
| **Linux Runtime Gate — load BPF_PROG_TYPE_LSM bytecode, seccomp_unotify + ADDFD network broker** | ❌ BLOCKED | `docs/ROADMAP.md` line 33 |

### Phase 3: Sensory & Memory — Ambient Context & Local Recall (Weeks 7–10)
**Status: Mostly complete; fanotify/sqlite-vec and vision indexer pending.**

| Item | Status | Location |
|------|--------|----------|
| Pure-`std` hybrid BM25 + vector RRF + FSRS `consolidate_entries()` memory module | ✅ Done | `crates/ai-osd-core/src/memory.rs` |
| `fanotify` + embedded `sqlite-vec` + `FTS5` indexer (< 5 ms recall) | ❌ Pending | `docs/ROADMAP.md` line 37 |
| Headless EGLImage + DMA-BUF Wayland damage vision (< 2 ms diff) | ❌ Pending | `docs/ROADMAP.md` line 38 |
| PipeWire AEC push-to-talk audio ducking + persistent NVMe KV-cache (< 150 ms TTFT) | ✅ Done | `os/pipewire/ai-os-voice-duck.conf` |
| Thermal & Power Governor + `ai-os-thermal-guard.timer` in bootc image | ✅ Done | `os/systemd/ai-os-thermal-guard.*` |
| Next-gen 6 GB inference policies (quant selector, Gated DeltaNet, LoRA hot-swap, KV-slot Btrfs clone, Compiler Oracle) | ✅ Done | `os/lora/adapters.manifest.json`, `os/scripts/ai-os-lora-swap.sh`, `ai-os-kv-slot.sh` |

### Phase 4: Polish & SDK — Developer SDK & Desktop UX (Weeks 11–14)
**Status: SDK complete; QML overlay and ISO installer pending.**

| Item | Status | Location |
|------|--------|----------|
| AI-OS Studio (offline Dark-Glass Cockpit, 4-step flow, Knowledge Hub, Live System Pulse, Cloud CI monitor, GPU/CPU routing, 108-item OPTIMIZATION_CATALOG) | ✅ Done | `tools/ai_forge/`, `docs/OPTIMIZATION_CATALOG.md` |
| Persistent `ai-osd` UNIX-socket (`--serve`) + `--serve-stdio` JSON-RPC daemon | ✅ Done | `crates/ai-osd/` |
| Zero-dependency Python `libaios` client SDK | ✅ Done | `sdk/python/libaios.py` |
| Typed `libaios` RPC framing (`RpcRequest`, `format_request_json`, `parse_response_ok`) | ✅ Done | `sdk/python/libaios.py` |
| Wayland HUD offline status & taint badge JSON helpers | ✅ Done | `hud/ai-os-status.sh`, `hud/ai-os-taint-badge.sh` |
| C ABI header for `libaios` | ✅ Done | `sdk/c/libaios.h` |
| Rust/C ABI compiled library bindings (`crates/libaios`: FFI, 9 unit tests + Unix round-trip) | ✅ Done | `crates/libaios/` |
| **Full QML Wayland overlay widget** | ❌ Pending | `hud/MorphogenicShell.qml` |
| **Reproducible direct-boot USB image / ISO installer (`build-iso.yml`)** | ❌ Pending | `.github/workflows/build-iso.yml` |

---

## 3. End Goal (v2.5 Stable)

A **bootable, immutable AI-OS image** that:

1. **Boots bare-metal** on the reference RTX 3060 laptop hardware (Phase 1 hardware gate).
2. **Runs a zero-trust IntentGate** at the kernel level (BPF-LSM + seccomp_unotify + ADDFD) that blocks secret exfiltration and requires human approval for all mutating/privileged intents (Phase 2 Linux runtime gate).
3. **Yields 0 MB AI VRAM to games** in < 300 ms via `POST /models/unload` + `systemctl stop ai-gpu-router.service` fallback (Phase 3/llms.txt invariant).
4. **Provides local-first recall** via hybrid BM25+vector RRF memory with FSRS decay and sub-5 ms fanotify/sqlite-vec indexing (Phase 3).
5. **Exposes a cross-platform SDK** (Python `libaios`, C ABI `libaios.h`, Rust FFI `crates/libaios`) over a UNIX-socket JSON-RPC daemon (Phase 4).
6. **Ships a reproducible direct-boot USB/ISO installer** (Phase 4 `build-iso.yml`).
7. **Never self-approves** — all security/taint sign-off, optimization adoption, promotion/rollback, and Linux stable-image publication require a named human approver (AGENTS.md Tier 3, llms.txt SUPERVISION_HUMAN_GATE).

---

## 4. Directory Structure & Link Index

### Root
| Path | Purpose |
|------|---------|
| `AGENTS.md` | Local-first offloading & token-efficiency contract (4-tier ladder, task matrix, hardware ceiling) |
| `llms.txt` | Agent-readable index + hard invariants (kernel, VRAM caps, CPU affinity, taint security, circuit breaker, dev loop) |
| `Cargo.toml` / `Cargo.lock` | Rust workspace (6 crates: ai-osd-core, ai-hw-probe, ai-osd, ai-osd-pilot, ai-ctl, libaios) |
| `Justfile` | Cross-platform dev recipes (local-ci, check, clippy, test, pre-build, bootc-build, iso-build, sysext-stage, vm-sync) |
| `README.md` | Project README |
| `commit_msg.txt` | Commit message template |
| `renovate.json` | Renovate bot config |
| `test_out.txt`, `test_output.txt`, `test_results.txt`, `test_sum.txt` | Local CI test output artifacts |

### `.github/workflows/` — CI/CD
| Path | Purpose |
|------|---------|
| `ci-bootc.yml` | Zero-token CI & bootc build (test-engine + build-bootc + smoke-test-linux jobs) |
| `ci-candidate.yml` | Isolated candidate OCI build on `sprint/**` branches |
| `build-iso.yml` | Bootable ISO/USB image builder via bootc-image-builder |

### Root dotfiles
| Path | Purpose | Status |
|------|---------|--------|
| `.coderabbit.yaml` | CodeRabbit assertive config + auto-review + path-specific instructions | ✅ |
| `.deepsource.toml` | DeepSource analyzers: rust, python, shell, dockerfile | ✅ (fixed) |
| `.dockerignore` | Build context exclusions (artifacts, secrets, weights, OS images) | ✅ |
| `.containerignore` | Mirror of `.dockerignore` for buildx compatibility | ✅ |
| `.gitignore` | Git exclusions | — |

### `scripts/` — Local CI & Pre-build
| Path | Purpose | Status |
|------|---------|--------|
| `local-ci.sh` | Zero-token local CI runner (cargo check/test, taint audit, Python tests, shellcheck, pre-build) | ✅ calls pre-build |
| `local-ci.ps1` | Windows PowerShell local CI equivalent | — |
| `pre-build.sh` | Pre-build validation (Dockerfile exists, LF endings, COPY paths, cargo check/clippy/test, taint audit, Python tests, shellcheck, hadolint, docker buildx --check, optional --online base images) | ✅ (fixed `m`→`pm` bug + `--from` skip) |
| `make_icon.py` | Icon generation helper | — |
| `launch-ai-os-app.ps1` | Windows app launcher | — |

### `os/` — bootc OS image contents
| Path | Purpose |
|------|---------|
| `Containerfile` | 3-stage bootc build (rust-builder, llama-builder, final bazzite image) |
| `bootc/20-ai-os-kargs.toml` | Kernel args (intel_pstate=passive, psi=1, BPF_LSM stack) |
| `systemd/` | systemd units, slices, timers (ai-osd, routers, thermal-guard, ghostpill, first-boot, airgap, zram) |
| `udev/99-ai-os-hardware.rules` | Hardware udev rules |
| `sysctl/99-ai-os-vm.conf` | VM sysctl tuning |
| `nftables/ai-os-airgap.nft` | Per-cgroup egress air-gap ruleset |
| `greenboot/20-ai-os-health.sh` | Greenboot health check |
| `scripts/` | 16 shell scripts (ai-os-boot-verify, ai-os-ebpf-check, ai-os-checkpoint, ai-os-thermal-guard, ai-os-lora-swap, ai-os-kv-slot, ai-os-voice-ctl, ai-os-zram-check, ai-os-gpu-yield-test, ai-os-first-boot, ai-os-first-boot-check, ai-os-bake-shader, gaming-vram-yield, fetch_models, ai-os-gaming-yield, ai-os-status) |
| `prompts/boot-system-prompt.txt` | System prompt |
| `presets/goals.schema.json` | Goals schema (additionalProperties: false) |
| `presets/cpu-cocktails.json` | CPU affinity presets |
| `lora/adapters.manifest.json` | LoRA adapter manifest |
| `pipewire/ai-os-voice-duck.conf` | PipeWire AEC ducking config |

### `crates/` — Rust workspace
| Path | Purpose |
|------|---------|
| `ai-osd-core/src/` | Core: `lib.rs`, `hardware.rs`, `intent.rs` (security gate), `memory.rs` (RRF+FSRS), `protocol.rs`, `security.rs`, `sandbox.rs`, `a2ui_protocol.rs`, `logic_engine.rs`, `scene.rs`, `locomotion.rs`, `varlink_events.rs` |
| `ai-osd-core/src/hardware.rs` | VRAM caps (5300/4800), D3cold, thermal guard |
| `ai-osd-core/src/intent.rs` | IntentVerb, is_safe_target, taint privilege drop, 3-strike lock (Tier 3 security gate) |
| `ai-osd-core/src/memory.rs` | RRF ranking, FSRS decay, consolidate_entries |
| `ai-osd/` | `main.rs`, `compiler_reflex.rs`, `btrfs_snapshot.rs` |
| `ai-osd-pilot/` | `main.rs`, `lib.rs` |
| `ai-hw-probe/` | `main.rs` — RTX 3060 simulation probe |
| `ai-ctl/` | `main.rs` — CLI control (status, psi, thermal, plan-inference, yield_vram_for_game) |
| `libaios/` | `lib.rs` — Rust FFI bindings (aios_rpc_call, aios_evaluate_intent, 9 unit tests) |
| `ai-osd-core/bpf/camel_lsm.bpf.c` | BPF LSM bytecode (spec only, not yet loaded) |

### `tools/ai_forge/` — AI-OS Studio orchestration engine
| Path | Purpose |
|------|---------|
| `ai-forge.py` | Studio CLI entry point |
| `engine.py` | SupervisionEngine pipeline (plan → build → review → QA → judge) |
| `layers.py` | Deterministic Containerfile compiler (`render_containerfile()`, `ProfileManager`) |
| `cli.py`, `build_runner.py`, `discovery.py`, `escalation.py`, `policy.py`, `model_manager.py`, `router.py`, `queue.py`, `self_upgrade.py` | Studio subsystems |
| `research.py`, `research_radar.py` | Research automation |
| `bench_*.py` | Benchmarking (bench_db, bench_gatekeeper, bench_telemetry, bench_combinations) |
| `heal.py`, `judge.py`, `guide.py`, `ledger.py`, `r4_shadow.py` | Healing, judging, guiding, ledger |
| `tests/` | 12 unit test files (test_layers, test_build_runner, test_preboot_gates, test_ai_forge, test_discovery_and_upgrade, test_judge, test_model_manager, test_research, test_research_radar, test_r4_shadow, test_bench_*, etc.) |
| `escalations/L-*.md` | Escalation tickets (L-11 through L-130) |
| `queue.json` | Ticket queue |
| `state/gateway.log`, `state/heal.log` | Committed Windows-host runtime evidence logs |

### `sdk/` — Developer SDK
| Path | Purpose |
|------|---------|
| `python/libaios.py` | Zero-dependency Python client (AiosClient, JSON-RPC over UNIX socket) |
| `c/libaios.h` | C ABI header |

### `hud/` — Wayland HUD (Hyprland/QML)
| Path | Purpose |
|------|---------|
| `MorphogenicShell.qml` | Main QML shell |
| `shaders/morphogenic_membrane.frag` | Fragment shader |
| `hyprland-ai-os.conf` | Hyprland config |
| `ai-os-studio.qml` | Studio QML |
| `ai-os-status.sh` | Status JSON helper |
| `ai-os-taint-badge.sh` | Taint badge JSON helper |
| `ai-os-ghostpill.py`, `ai-os-ghostpill-action.sh` | Ghostpill HUD components |
| `ai-os-ghostpill-action.sh` | Ghostpill action |
| `README.md` | HUD docs |

### `benchmarks/` — Performance benchmarks
| Path | Purpose |
|------|---------|
| `models.manifest.json` | Model matrix manifest |
| `bench_matrix.py` | Benchmark matrix (--dry-run / --live) |
| `test_bench_matrix.py` | Benchmark unit tests |

### `docs/` — Documentation
| Path | Purpose |
|------|---------|
| `ARCHITECTURE.md` | Architecture baseline |
| `ROADMAP.md` | 4-phase execution roadmap |
| `OPTIMIZATION_CATALOG.md` | 108-item optimization catalog |
| `HANDOVER_AUTONOMY_ENGINE.md` | Autonomy engine handover |
| `operations/local-first-supervision.md` | Local-first supervision ops |
| `operations/local-engine-upgrades.md` | Local engine upgrades |
| `adr/` | Architecture Decision Records (5 ADRs) |
| `research/` | Research documents (7 files) |

### `docs/adr/` — Architecture Decision Records
| File | Topic |
|------|-------|
| `001-kernel-and-os-base.md` | Kernel and OS base |
| `002-hardware-and-model-matrix.md` | Hardware and model matrix |
| `003-taint-security-and-sandbox.md` | Taint security and sandbox (BPF_LSM + seccomp_unotify) |
| `004-morphogenic-a2ui-hud.md` | Morphogenic A2UI HUD |
| `004-v250-rc-human-approval.md` | v2.5.0-rc human approval gate |

### `docs/research/` — Research Documents
| File | Topic |
|------|-------|
| `2026-12-23-base-bazzite.md` | Base bazzite research |
| `2026-12-23-kernel-sched-ext.md` | Kernel sched_ext research |
| `2026-12-24-google-studio-handoff.md` | Google Studio handoff |
| `2026-12-24-lab-gpu-ext.md` | Lab GPU extension |
| `2026-12-24-mcp-studio.md` | MCP Studio research |
| `2026-12-24-v251-handoff.md` | v2.5.1 handoff |
| `source-packet-template.md` | Source packet template (for Tier 3 research verification) |
| `PROJECT_SUMMARY.md` | This document |

### `projects/default/` — Default project profile
| Path | Purpose |
|------|---------|
| `layers.manifest.json` | Enabled layers manifest for `default` profile |
| `backups/layers-*.json` | Layer manifest backups |
| `dist/` | Staged distribution output |

---

## 5. Hard Invariants (from llms.txt — never violate)

| Invariant | Value / Rule |
|-----------|-------------|
| Kernel | Stock `ublue-os/bazzite-nvidia-open` kernel ONLY in v2.4 production. NO `cache_ext` (v6.6.8 fork) or out-of-tree `gpu_ext` patches. |
| VRAM cap (internal display) | 5300 MB |
| VRAM cap (external display) | 4800 MB |
| RAM ceiling (16 GB host) | 13500 MB combined peak |
| Gaming VRAM yield | POST `http://127.0.0.1:8080/models/unload` (500 ms timeout → `systemctl stop ai-gpu-router.service`). Verify 0 MB AI VRAM. NEVER claim 312 μs VRAM eviction. |
| D3cold rule | `d3cold_eligible = (!on_ac_power) && (!external_dgpu_display_connected)` |
| CPU affinity | Always parse `/sys/devices/system/cpu/cpu*/topology/core_cpus_list` dynamically. Never hardcode `0,2,4,6` or `8,10`. |
| Taint security | Deterministic privilege drop in IntentGate. Any TAINTED_EXTERNAL input → RequireHumanApproval on all mutating/privileged intents. |
| Intent ABI | Strict allowlisted verbs + alphanumeric/safe target validation. NO raw shell command passthrough from LLMs. |
| Circuit breaker | 3 consecutive failures lock autonomous execution until human reset. |
| Mutable state root | `/var/lib/ai-os/{models,skills,memory}` — NEVER `/opt/ai-os/` on immutable bootc root. |
| Dev loop | systemd-sysext + virtiofs for ~20–30 s hot-reloads; full bootc builds for integration/CI releases only. |
| Human gate | Builders cannot write protected paths. Named human approver required; empty/model/auto/assistant/judge approvers rejected. Never self-approve. |
| Local gateway | `:1234` always forbidden. Probe order: GPU `:12349` → `:8080`, CPU `:8081`. JSONL to `tools/ai_forge/state/gateway.log`. |
| Evidence rule | Deterministic local runs/logs are NOT Linux/VM/bare-metal proof. Mark Linux items BLOCKED; never fabricate receipts. |

---

## 6. Blocked / Pending Items (require Linux/VM or human approval)

| # | Item | Blocker | Location |
|---|------|---------|----------|
| 1 | Bare-metal boot on i7-11800H / RTX 3060 + `bench_matrix.py --live` | Linux/VM hardware | ROADMAP line 24 |
| 2 | Load `BPF_PROG_TYPE_LSM` bytecode (`camel_lsm.bpf.c`) | Linux kernel | ROADMAP line 33 |
| 3 | `seccomp_unotify` + `ADDFD` network broker | Linux kernel | ROADMAP line 33 |
| 4 | Kernel-level red-team suite (`~/.ssh` read → `connect()` blocked) | Linux kernel | ROADMAP line 33 |
| 5 | `systemd-analyze verify` on units | Linux | ROADMAP line 14 |
| 6 | OCI `bootc` build + disposable VM boot + rollback | Linux/VM | ROADMAP line 14 |
| 7 | `ai-voice` binary absent from Containerfile | ADR + human approval | ROADMAP line 15 |
| 8 | Voice OPT items 059/065/066/067/072 | Planned | ROADMAP line 15 |
| 9 | `fanotify` + `sqlite-vec` + `FTS5` indexer | Implementation | ROADMAP line 37 |
| 10 | Headless EGLImage + DMA-BUF Wayland damage vision | Linux Wayland session | ROADMAP line 38 |
| 11 | Full QML Wayland overlay widget | Linux Wayland session | ROADMAP line 51 |
| 12 | Reproducible direct-boot USB image / ISO installer | `build-iso.yml` | ROADMAP line 52 |
| 13 | Named human approval for security/taint sign-off, optimization adoption, promotion/rollback, Linux stable-image publication | Human | AGENTS.md Tier 3 |

---

## 7. Recently Fixed (this session)

| File | Bug | Fix |
|------|-----|-----|
| `.deepsource.toml` | Missing `shell` and `dockerfile` analyzers (plan specified rust+python+shell+dockerfile) | Added `[[analyzers]] name = "shell"` and `name = "dockerfile"` blocks |
| `scripts/pre-build.sh` line 139 | Undefined variable `m` in `render_containerfile()` comparison (`print(m.render_containerfile(...))` — `m` never assigned; `pm` is the `ProfileManager` instance) | Changed `m` → `pm` |
| `scripts/pre-build.sh` COPY check | `COPY --from=` build-stage sources (e.g. `rust-builder`, `/src/target/release/...`) were verified as workspace paths, causing false failures | Skip sources starting with `/` (absolute build-stage paths) |

---

## 8. Verification Checklist (run on Linux/macOS)

```bash
./scripts/pre-build.sh          # should pass with zero errors
./scripts/local-ci.sh           # full CI including pre-build
just pre-build                  # verifies Justfile recipe
```

> **Note:** This workstation is Windows. The `pre-build.sh` script exists and is syntactically valid, but `cargo check/clippy/test`, `docker buildx --check`, and the full local CI must be validated on a Linux host per the AGENTS.md Tier 0 requirements (`./scripts/local-ci.sh` on Linux/dev VM).