# AI-OS v2.4 — Production-Hardened AI-Native OS Engine

> **Concept-to-Product Monorepo:** Immutable Linux (`bootc` + `ublue-os/bazzite-nvidia-open`), single-binary Rust control plane (`ai-osd`), `llama.cpp` Router Mode (`:8080` GPU / `:8081` CPU), streaming offline voice (`sherpa-onnx` + `Kokoro-82M`/`Piper`), and a decoupled Wayland HUD (`Hyprland` + `Quickshell`) over a typed Varlink-style Unix socket.

---

## Hard Engineering Laws (v2.4)

1. **Engine-First, UI-Decoupled:** `ai-osd` is a headless Rust daemon (~10–25 MB RSS). The HUD (`Quickshell` today, optional `Slint`/`Iced` later) holds zero business logic.
2. **VRAM Spill Cliff Guard (RTX 3060 6 GB):** Hard caps of **5,300 MB (internal display)** and **4,800 MB (external dGPU display)**. Total system RAM stays **≤ 13.5 GB** on 16 GB laptops.
3. **Zero Out-of-Tree Kernel Forks in Production:** Ships on stock `ublue-os`/Fedora kernel (`sched_ext` `scx_lavd` + `MGLRU` + `Landlock` + `SELinux` + `composefs`). `cache_ext` (v6.6.8 fork) is excluded; `gpu_ext` lives on an isolated v3.0 R&D branch.
4. **Honest Gaming VRAM Yield:** Replaces the invalid 312 µs TSG eviction claim with `gamemoded` / wrapper hooks invoking `llama-server` `POST /models/unload` (~150–400 ms, fallback `systemctl stop ai-gpu-router.service`), guaranteeing **0 MB** held by AI.
5. **Deterministic CaMeL-Style Taint Security:** Any `TAINTED_EXTERNAL` chunk in context deterministically downgrades mutating intents to `RequireHumanApproval` outside the LLM.
6. **Immutable Root Boundary:** Mutable models, skills, and memory live strictly under `/var/lib/ai-os/` — never `/opt/ai-os/`.

---

## Monorepo Layout

```text
ai-os/
├── Cargo.toml                 # Pure-Rust std-only workspace (zero C build deps on Day 1)
├── Justfile                   # Dev, test, benchmark, sysext, and bootc recipes
├── AGENTS.md                  # 4-tier local-first AI offloading & minimal-token contract
├── llms.txt                   # Compact agent-readable invariants & index
├── .github/workflows/
│   └── ci-bootc.yml           # Zero-token CI tests + cached GHCR bootc build + Cosign signing
├── scripts/
│   ├── local-ci.ps1           # 1-command zero-token local CI (Windows PowerShell)
│   └── local-ci.sh            # 1-command zero-token local CI (Linux / shellcheck)
├── tasks/
│   └── queue.json             # Pre-seeded local AI build tickets (L-01..L-06)
├── tools/
│   ├── ai-forge.py            # CLI entrypoint for local-first task orchestrator
│   └── ai_forge/              # Zero-dep policy, queue, rollback, escalation & SQLite ledger
├── crates/
│   ├── ai-osd-core/           # Hardware topology, Intent Gate, hybrid memory RRF, Varlink RPC
│   ├── ai-hw-probe/           # Dynamic sysfs/DRM probe → hardware.json & llama-server presets
│   ├── ai-osd/                # Core daemon entrypoint (--check-config, --demo-taint-audit)
│   └── ai-ctl/                # CLI client (status, probe, eval)
├── benchmarks/
│   ├── models.manifest.json   # Calibrated v2.4 5-scenario model matrix & budgets
│   ├── bench_matrix.py        # Stage 0 VRAM/RAM/tok/s/D3cold Go/No-Go harness
│   └── test_bench_matrix.py   # Unit tests for gate logic & manifest integrity
├── os/
│   ├── Containerfile          # Multi-stage bootc image derived from bazzite-nvidia-open
│   ├── systemd/               # ai-core.slice, ai-hw-probe, gpu/cpu routers, ai-osd
│   ├── udev/                  # 99-ai-os-hardware.rules (DRM symlinks, AC/display triggers)
│   └── scripts/               # gaming-vram-yield.sh, fetch_models.sh
├── hud/
│   ├── hyprland-ai-os.conf    # iGPU isolation & Super+Space / Super+V / Voice bindings
│   └── README.md              # Quickshell integration & Varlink contract
└── docs/
    ├── ROADMAP.md             # Stage 0 → Stage 5 roadmap with Go/No-Go gates
    ├── adr/                   # Distilled Architecture Decision Records (001–003)
    └── research/              # Adversarial primary-source packet template
```

---

## Verify before pushing

On Windows, install Git for Windows (includes Bash), Python 3.12 or newer and stable Rust with Clippy. Run these commands in PowerShell from the repository root. WSL is optional.

```powershell
# Once per clone, if you have no existing custom hooks:
git config --local core.hooksPath .githooks

# Fast check of the Containerfile, line endings and script syntax:
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\pre-push.ps1 --preflight

# Full validation, also run automatically on push:
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\pre-push.ps1
```

The hook requires a clean checkout of the outgoing commit and blocks direct pushes to `main` and `master`. Push a feature branch and open a pull request. If your clone already uses hooks, integrate `.githooks/pre-push` with your existing hook manager before changing `core.hooksPath`.

On Linux, use `./scripts/local-ci.sh`. Both platforms use `scripts/validate.py` for locked Rust checks, the taint audit, Python and shell fixtures, and the benchmark dry run. The runner reports optional ShellCheck, actionlint, Hadolint and Linux Buildx checks as skipped when unavailable. `python scripts/validate.py --render` prints the expected default Containerfile for comparison.

GitHub runs `test-engine` on every pull request, repeats validation on Windows and builds an unpublished Linux image for smoke testing. Check [Actions](https://github.com/BusinessBrokerage/ai-os/actions/workflows/ci-bootc.yml) and the PR checks for the exact commit. An empty status list provides no evidence of a queued run. Container checks cover the image and SDK; boot, device enforcement and release approval require separate verification.

## Launch AI-OS Studio

```bash
# Launch AI-OS Studio on dedicated port 8795
python tools/ai-forge.py serve --port 8795 --open

# Or use the Desktop shortcut `AI-OS Studio.lnk` (verifies /api/studio-id before opening frameless window)
# Or inspect/run queued local tickets from CLI (decoupled; defaults to clean llama-server :8080):
python tools/ai-forge.py list
python tools/ai-forge.py check-policy L-01
python tools/ai-forge.py run L-01 --backend local
python tools/ai-forge.py report

# On a freshly installed dual-boot Bazzite (nvidia-open) Linux partition:
bash os/scripts/bootstrap-bazzite-dualboot.sh
```

See [AGENTS.md](./AGENTS.md) for the **4-tier local-first offloading ladder** (keeping routine edits, tests, and summaries on local 0.8B–9B models and reserving cloud tokens strictly for architecture, security gates, and `<= 1,500`-token diff escalations).

On the target Linux test partition (Stage 0 → Stage 2):

```bash
# 3. Probe real hardware (sysfs core_cpus_list + DRM connector status)
cargo run -p ai-hw-probe -- --out-dir /run/ai-os

# 4. Run live Stage 0 benchmark matrix
python benchmarks/bench_matrix.py --manifest benchmarks/models.manifest.json
```

---

## Status

- **Current Phase:** Stage 0 Scaffold Complete (v2.4 Production-Hardened Baseline).
- **Next Gate:** Run `benchmarks/bench_matrix.py` on bare-metal reference hardware (i7-11800H / RTX 3060 6 GB / 16 GB RAM) and lock real SHA256 hashes in `benchmarks/models.manifest.json`.
