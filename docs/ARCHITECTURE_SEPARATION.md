# Repository Separation: Bootable AI-OS vs AI-OS Studio

This repository contains **two clearly separate products** that live side by side so changes stay easy to reason about. **AI-OS Studio is never packaged into the bootable OS image.**

---

## Product A — Bootable AI-OS (Ships on the ISO / OCI Image)

These directories are built, tested, and packaged by `os/Containerfile` and `.github/workflows/`:

| Path | Responsibility |
| :--- | :--- |
| `os/` | Immutable `bootc` `Containerfile`, `systemd` units, `udev` rules, `sysctl`, `nftables` airgap, `greenboot` health check, PipeWire voice ducking, boot scripts, kernel args. |
| `crates/` | Pure-Rust core daemon (`ai-osd`, `ai-osd-core`, `ai-osd-pilot`), hardware prober (`ai-hw-probe`), and CLI client (`ai-ctl`). |
| `hud/` | On-device desktop overlay (`MorphogenicShell.qml`), shader (`morphogenic_membrane.frag`), Ghost Pill, status badges, and optional Hyprland config. *(Note: `hud/ai-os-studio.qml` is excluded from the OS image.)* |
| `sdk/` | C and Python SDKs for external tools talking to `ai-osd`. |
| `benchmarks/` | Verified model manifest (`models.manifest.json`) with SHA256 hashes, VRAM/RAM budgets, and Stage 0 Go/No-Go harness. |
| `scripts/` | Local zero-token CI checks (`local-ci.sh`, `local-ci.ps1`). |
| `workstation/` | Optional workstation configuration and helper script. |
| `.github/workflows/` | Automated OCI builds (`ci-bootc.yml`, `ci-candidate.yml`), USB ISO builder (`build-iso.yml`), and code quality/CodeQL (`code-quality.yml`). |

---

## Product B — AI-OS Studio (Standalone Control Dashboard — Never in ISO)

These files run separately on your PC or in preview to inspect, configure, and monitor the project. They are intentionally excluded from `os/Containerfile`:

| Path | Responsibility |
| :--- | :--- |
| `server.js` | Express web server serving Studio APIs, live OS readiness checks, and static dashboard assets. |
| `os-readiness.js` | Read-only scanner that computes real OS readiness, separation proof, expected capabilities, and architecture graph nodes from actual repository files. |
| `github-oauth.js` | One-click GitHub OAuth 2.0 popup sign-in flow. |
| `github-control.js` | GitHub Actions, run logs, draft PRs, review bots, and CodeQL integration. |
| `public/` | Studio frontend (`index.html`, `styles.css`, `app.js`, `github-panel.js`). |
| `projects/`, `knowledge/`, `tasks/` | Studio workspace profiles, knowledge pack metadata, and local task queues. |
| `tools/` | Legacy Python `ai_forge` local orchestrator and CLI tools. |

---

## Verification Guarantee

The Studio dashboard exposes `GET /api/os-readiness`, which inspects `os/Containerfile` on every request to verify that **zero Studio files** (`server.js`, `public/`, `github-oauth.js`, `github-control.js`) are copied into the bootable OS image.

## Global Studio UI Separation: Before Boot vs After Boot

Inside AI-OS Studio, views are separated by lifecycle phase so build work and running-OS features never mix:

- **Overview** — Side-by-side summary and live map connecting **Before Boot** → **Bootable ISO Hand-off** → **After Boot**, plus live activity and repo separation proof.
- **Before Boot** — Everything before you boot the OS: GitHub Actions, ISO builds, CodeQL/PRs, local tests, USB flashing instructions, Containerfile preview, tasks, and upstream updates.
- **After Boot** — Everything running inside the OS after boot: expected capabilities, systemd background services inventory table, desktop HUD status, hardware presets, feature layers, and Varlink endpoints.
- **Models** — Local AI model matrix and GPU VRAM safety ceilings used by the running OS.
