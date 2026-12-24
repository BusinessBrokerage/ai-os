# AI-OS v2.5 — Autonomous Engine Handover Document

> **Purpose:** Single-source handover for transforming the AI-OS v2.4 engine into an autonomous,
> self-researching, self-upgrading, self-healing, multi-project-aware system governed by a
> Mixture-of-Experts (MoE) panel.
>
> **Status:** Architecture draft. Ready for implementation as new tickets in `tasks/queue.json`.
>
> **Constraint:** All work follows `AGENTS.md` — Tiers 0–2 are local-first (0 cloud tokens). Tier 3
> online distillation uses ≤1,500-token packs only. No cloud model may approve its own promotion.

---

## 1. Executive Summary

The existing AI-OS v2.4 codebase is a production-hardened, local-first AI-native OS engine built on
a pure-Rust workspace (`ai-osd-core`, `ai-hw-probe`, `ai-osd`, `ai-osd-pilot`, `ai-ctl`) with a
decoupled Quickshell HUD, systemd services, and a 65+ ticket local task queue (`tasks/queue.json`).

This document defines the evolution to **v2.5 Autonomy**: an MoE expert panel that autonomously
routes intents, researches external GitHub projects (online distillation + local cache), upgrades
itself via sysext/bootc hot-reload, heals VRAM/taint/service failures, and tracks multiple projects
in a persistent state store — all while honoring the RTX 3060 6 GB VRAM caps and the 4-tier local-first
ladder in `AGENTS.md`.

---

## 2. Project Context — What Already Works

| Component | Existing Files | Status |
|---|---|---|
| Pure-Rust workspace | `crates/ai-osd-core`, `crates/ai-hw-probe`, `crates/ai-osd`, `crates/ai-osd-pilot`, `crates/ai-ctl` | Working, `cargo check --workspace` clean |
| Local CI gate | `scripts/local-ci.ps1`, `scripts/local-ci.sh` | Zero-token pre-commit gate |
| Task orchestrator | `tools/ai-forge.py` + `tools/ai_forge/` | `list`, `check-policy`, `run`, `batch`, `report` |
| Task queue | `tasks/queue.json` | 65+ tickets (L-01…L-65), all marked `passed` |
| Systemd units | `os/systemd/` | ai-osd, ai-cpu-router, ai-gpu-router, ai-os-airgap, ai-os-thermal-guard, ai-os-ghostpill |
| Voice (ai-voice.service) | `os/systemd/ai-voice.service` | Planned — daemon binary not yet built; excluded from Containerfile until real daemon exists |
| Benchmarks | `benchmarks/bench_matrix.py`, `benchmarks/models.manifest.json` | Stage 0 VRAM/RAM/tok/s/D3cold Go/No-Go |
| HUD skeleton | `hud/MorphogenicShell.qml`, `hud/ai-os-ghostpill.py`, `hud/ai-os-status.sh` | Quickshell + Varlink RPC |
| Justfile recipes | `Justfile` | `check`, `test`, `test-bench`, `test-forge`, `sysext-stage`, `vm-sync`, `bootc-build`, `iso-build` |

### Gaps That Block Full Autonomy

| Gap | Blocker | MoE Fix |
|---|---|---|
| No online research | Cannot follow external GitHub projects or papers | Research Expert + Tier 3 distillation |
| No self-upgrade loop | Requires manual `just bootc-build` + reboot | Upgrade Expert + sysext hot-reload |
| No self-heal watchdog | Failures wait for manual intervention | Heal Expert + systemd timer |
| No project state registry | Cannot track multiple projects | Project State Store under `/var/lib/ai-os/projects/` |
| No HUD dashboard | User flies blind on health/research/source | Studio QML panel with badges |
| No ticket auto-selection | `ai-forge run L-XX` is manual | Router Expert auto-picks next pending ticket |

---

## 3. AGENTS.md Constraints — The 4-Tier Ladder

| Tier | Tool / Model | Cloud Tokens | Max Attempts | Role |
|---|---|---:|---:|---|
| **Tier 0 — Deterministic** | `local-ci.ps1`/`.sh`, `cargo check/test`, `python -m unittest`, `shellcheck` | 0 | Unlimited | Syntax, typing, unit tests, taint audit, VRAM budget gates |
| **Tier 1 — Local Scout** | `LFM3-1.7B` Q4_K_M or `Qwen3.5-0.8B` Q8_0 | 0 | 1 | Log filtering, error extraction (`path:line: symbol`), short digests |
| **Tier 2 — Local Builder** | `Qwen3.5-4B` Q4_K_M or `Qwen3.5-9B` IQ3_XS (≤4K–8K ctx) | 0 | 2 retries | Scoped single-file edits, unit tests, benchmark tweaks, QML widgets |
| **Tier 3 — Cloud Escalation** | Frontier cloud model (e.g., Antigravity / GitHub Copilot Free) | Minimal | As needed | Architecture, ADRs, multi-file refactors, security/taint/eBPF reviews, online data distillation |

### Hard Invariants (from `llms.txt`)

- **VRAM_CAP_INTERNAL_DISPLAY_MB:** 5300 (6 GB dGPU)
- **VRAM_CAP_EXTERNAL_DISPLAY_MB:** 4800 (6 GB dGPU + external monitor)
- **RAM_CEILING_16GB_HOST_MB:** 13500 (desktop + AI combined peak)
- **GAMING_VRAM_YIELD:** `POST http://127.0.0.1:8080/models/unload` (500ms timeout → `systemctl stop ai-gpu-router.service`). Verify 0 MB AI VRAM. Never claim 312 µs VRAM eviction.
- **D3COLD_RULE:** `d3cold_eligible = (!on_ac_power) && (!external_dgpu_display_connected)`
- **CPU_AFFINITY:** Parse `/sys/devices/system/cpu/cpu*/topology/core_cpus_list` dynamically. Never hardcode `0,2,4,6` or `8,10`.
- **TAINT_SECURITY:** Deterministic privilege drop in IntentGate. Any `TAINTED_EXTERNAL` input forces `RequireHumanApproval` on all mutating/privileged intents.
- **INTENT_ABI:** Strict allowlisted verbs + alphanumeric/safe target validation only. No raw shell command passthrough from LLMs.
- **CIRCUIT_BREAKER:** 3 consecutive failures lock autonomous execution until human reset.
- **MUTABLE_STATE_ROOT:** `/var/lib/ai-os/{models,skills,memory}` — NEVER `/opt/ai-os/` on immutable bootc root.
- **DEV_LOOP:** Use `systemd-sysext` + `virtiofs` for ~20–30s hot-reloads; full bootc builds are for integration/CI releases.

---

## 4. GitHub Copilot Free Role

GitHub Copilot Free is a **Tier 3 (Cloud Escalation)** tool only. It must never replace Tier 0–2 local verification.

### Allowed (Tier 3, ≤1,500-token pack)
- Architecture questions and ADR drafting
- One-off boilerplate scaffolding after 2 failed local attempts
- Explaining unfamiliar tech (landlock, aya, sched_ext scx_lavd, composefs)
- Drafting commit messages / PR summaries

### Not Allowed
- Replacing `cargo check/test`, `python -m unittest`, or `shellcheck`
- Generating security/taint logic in `crates/ai-osd-core/src/intent.rs` without independent human review
- Pasting whole files or raw build logs
- Self-approving its own output or representing an unverified peer gesture as approval

### Tier 3 Pack Format (≤1,500 tokens)
1. Relevant invariant lines from `llms.txt` (only the lines that matter)
2. Exact failing compiler/test output (filtered via Tier 1 local scout)
3. Minimal `git diff` or target function signature
4. One concrete question (`review_diff_not_regenerate`)

---

## 5. MoE Expert Panel Architecture

### 5.1 Expert Division of Labour

| Expert | Domain | Local Model (RTX 3060 6 GB) | Existing Files | New Files |
|---|---|---|---|---|
| **Router Expert** | Intent classification, priority arbitration, HUD mode selection | Qwen3.5-0.8B Q8_0 (tiny, resident) | `intent.rs`, `protocol.rs`, `logic_engine.rs` (L-63) | `ai_forge/router.py` |
| **Research Expert** | Online data distillation, project fingerprinting, applicability matching | Qwen3.5-0.8B Q8_0 (offline); Tier 3 cloud for fresh online | `tasks/queue.json`, `ai-forge.py` | `ai_forge/research.py`, `projects/registry.json` |
| **Upgrade Expert** | Self-upgrade orchestration, patch application, rollback, bootc/sysext | Qwen3.5-4B Q4_K_M (reasoning) | `Justfile`, `os/Containerfile`, `tasks/queue.json` | `ai_forge/upgrade.py` |
| **Heal Expert** | VRAM yield, taint audit auto-response, service restart, ticket retry | Qwen3.5-0.8B Q8_0 | `os/systemd/*`, `scripts/ai-os-thermal-guard.sh`, `ai-osd --demo-taint-audit` | `ai_forge/heal.py` |
| **Optimize Expert** | VRAM cap tuning, token budget, context cap, D3cold, CPU affinity | Qwen3.5-4B Q4_K_M | `crates/ai-osd-core/src/hardware.rs`, `benchmarks/*` | `ai_forge/optimize.py` |
| **Judge Expert** | Final approval gate: RequireHumanApproval vs auto-approve, 3-strike lock | Qwen3.5-4B Q4_K_M | `crates/ai-osd-core/src/intent.rs`, `security.rs` | `ai_forge/judge.py` |

### 5.2 Model Residency Rule

- **Router Expert** is always resident (Qwen3.5-0.8B Q8_0 ≈ <1 GB VRAM).
- Domain experts are loaded on demand via `llama-server POST /models/unload` + load (gaming VRAM yield hook).
- **Strictly 1 GPU model at a time** — never concurrent LM Studio / Ollama / ComfyUI / Forge GPU jobs.
- Research Expert never loads a model; it clones repos and runs static analysis only.

### 5.3 Routing Flow

```
User intent → Varlink RPC → ai-osd Intent Gate → Router Expert
                                            ↓
                                    Classify domain (hardware/memory/taint/hud/ops/research/upgrade/heal)
                                            ↓
                                    Load domain expert (if not resident)
                                            ↓
                                    Expert executes ticket / script / systemd action
                                            ↓
                                    Result → HUD pill + Varlink event + state.json update
                                            ↓
                                    Judge Expert gates mutating actions (RequireHumanApproval vs auto-approve)
```

---

## 6. Autonomous Self-Research with Online Data Distillation

### 6.1 Tier-Aware Research Pipeline

```
ai-forge research <github_url_or_topic>
│
├─ Tier 0–2 (local, 0 cloud tokens):
│   ├─ Clone repo to /var/lib/ai-os/projects/<id>/repo/ (git --depth 1)
│   ├─ Run cargo check / python unittest / shellcheck on clone
│   ├─ Run ai-hw-probe --simulate-rtx3060 for VRAM profile
│   ├─ Cross-reference with tasks/queue.json: which tickets' goals match this project?
│   └─ Store state.json (source: local)
│
├─ Tier Checker:
│   └─ If offline analysis incomplete OR >7 days since last research → escalate to Tier 3
│
└─ Tier 3 (cloud escalation, ≤1,500-token pack):
    ├─ Pack: 3–5 llms.txt invariants + offline summary + URL + one question
    ├─ Distilled result stored in state.json (source: fresh online)
    └─ registry.json updated: last_researched, health_score, source
```

### 6.2 Project State JSON (per project)

Stored at `/var/lib/ai-os/projects/<project_id>/state.json`:

```json
{
  "project_id": "qwen-moe-local",
  "github_url": "https://github.com/example/qwen-moe-local",
  "last_researched": "2026-12-24T10:00:00Z",
  "source": "local / fresh online / stale",
  "health_score": 82,
  "applicable_tickets": ["L-02", "L-17", "L-49", "L-67"],
  "vram_profile": { "internal_mb": 3200, "external_mb": 2400, "model": "Qwen3.5-4B Q4_K_M" },
  "key_files": ["Cargo.toml", "src/main.rs", "scripts/setup.sh", "README.md"],
  "summary": "Rust AI tooling. Routes via llama-server :8080. VRAM under 5,300 MB internal cap.",
  "research_notes": "Qwen3.5-4B Q4_K_M fits 6 GB VRAM at ~65 tok/s. CI passes on i7-11800H.",
  "auto_upgrade_eligible": true,
  "auto_heal_eligible": true
}
```

### 6.3 Research Source Badges (HUD)

| Badge | Meaning | Color | Behavior |
|---|---|---|---|
| `local` | Cached ≤7 days, offline analysis complete | Green | Click → "Research up to date" |
| `fresh online` | Just distilled via Tier 3 pack | Cyan | Click → "View fresh notes" |
| `stale` | Last research >7 days ago | Orange | Click → "Refresh research (Tier 3)" |
| `none` | Never researched | Gray | Click → "Start research" |

### 6.4 Project State Store Layout

```
/var/lib/ai-os/
├── models/          (GGUF quantizations, never /opt/)
├── skills/          (learned prompt patterns)
├── memory/          (hybrid RRF + FSRS decay)
├── projects/
│   ├── registry.json   (source of truth for all tracked projects)
│   └── <project_id>/
│       ├── repo/        (git clone, offline)
│       └── state.json   (distilled research result)
└── checkpoints/       (rollback snapshots for self-upgrade)
```

---

## 7. Self-Upgrade Design (Upgrade Expert)

### 7.1 Upgrade Pipeline (local, 0 cloud tokens)

```
ai-forge upgrade --project <id> [--dry-run]
│
├─ Step 1: Check project state.json (health_score, applicable_tickets)
├─ Step 2: git stash current workspace (preserve dirty state)
├─ Step 3: Apply selected tickets (from tasks/queue.json or upgrade_tickets.json)
├─ Step 4: Tier 0 verification
│    └─ powershell local-ci.ps1 OR ./local-ci.sh
├─ Step 5: Tier 2 verification
│    └─ cargo test --workspace + python unittest discover
├─ Step 6: If pass → just sysext-stage → just vm-sync → reboot
├─ Step 7: If fail → git stash pop → HUD alert "Rollback complete"
└─ Step 8: Update project state.json: last_upgrade, health_score
```

### 7.2 Rollback Guarantee

Every upgrade creates a checkpoint under `/var/lib/ai-os/checkpoints/` before applying patches.
If any verification step fails, `git stash pop` restores the previous state. HUD shows red pill:
`Rollback: <timestamp>`.

---

## 8. Self-Healing Design (Heal Expert)

### 8.1 Watchdog Triggers

| Trigger | Detection | Auto-Action | Human Approval? |
|---|---|---|---|
| VRAM > 5,300 MB (internal) | `ai-hw-probe` every 10s | `systemctl stop ai-gpu-router.service` + `POST /models/unload` | No (safety) |
| VRAM > 4,800 MB (external) | `ai-hw-probe` every 10s | Same as above | No |
| Taint violation (`TAINT_SECRET_READ`) | `ai-osd --demo-taint-audit` | 3-strike lock → require human reset | Yes |
| Ticket failure (3 consecutive) | `ai-forge report` | Lock autonomous execution | Yes |
| Service crash | systemd `Restart=on-failure` | Auto-restart ai-osd, ai-gpu-router, ai-voice | No |
| Thermal throttle ≥82 °C | `ai-ctl thermal` | Reduce model context / unload model | No |

### 8.2 Heal Expert Logic (stub)

```python
def heal_cycle():
    vram = ai_hw_probe.read_vram_mb()
    if vram > 5300:
        yield_vram()  # llama-server unload
        return "VRAM_YIELD_TRIGGERED"
    taint = ai_osd.demo_taint_audit()
    if taint == "TAINT_SECRET_READ":
        strike_lock.increment()
        if strike_lock.count >= 3:
            return "THREE_STRIKE_LOCK"
        return "REQUIRE_HUMAN_APPROVAL"
    failed_tickets = ai_forge.get_failed_tickets(attempts >= max_attempts)
    if failed_tickets:
        for t in failed_tickets:
            rollback_to_checkpoint(t)
        return "TICKET_ROLLBACK"
    return "HEALTHY"
```

Systemd timer `ai-os-thermal-guard.timer` runs every 10s (`OnUnitActiveSec=10s`).

---

## 9. Optimization Plan — VRAM, Tokens, Compute

### 9.1 VRAM Budget (RTX 3060 6 GB)

| Component | VRAM | Notes |
|---|---|---|
| Router Expert (Qwen3.5-0.8B Q8_0) | ~1 GB | Always resident |
| Domain Expert (swap-in) | ~2–3 GB | Qwen3.5-4B Q4_K_M or Qwen3.5-9B IQ3_XS |
| AI Model (llama-server) | ≤5,300 MB internal | Law 2 / llms.txt VRAM_CAP_INTERNAL_DISPLAY_MB |
| Gaming yield | 0 MB held by AI | Law 4: `POST /models/unload` before gaming |
| Headroom | ~1 GB | OS + HUD + Varlink socket |

### 9.2 Token Budget (Context Cap ≤4K–8K per AGENTS.md)

| Stage | Token Limit | Enforcement |
|---|---|---|
| Router classification | ≤1K tokens | Intent + candidate domains only |
| Domain expert reasoning | ≤4K tokens | One ticket goal + relevant code snippet |
| Research distillation | ≤8K local analysis | Offline grep + unittest output only |
| Tier 3 pack | ≤1,500 tokens | llms.txt lines + summary + URL + one question |

### 9.3 Compute Optimization

- **D3cold:** `d3cold_eligible = (!on_ac_power) && (!external_dgpu_display_connected)`
- **CPU Affinity:** Parse `/sys/devices/system/cpu/cpu*/topology/core_cpus_list` dynamically; never hardcode `0,2,4,6` or `8,10`.
- **Thermal:** `evaluate_thermal_policy` triggers throttle at ≥82 °C CPU / battery D3cold governor.

---

## 10. UI/UX — Studio Autonomy Dashboard

### 10.1 QML Panel: `hud/ai-os-studio.qml`

Three pills (left to right):
1. **Expert pill:** Current active expert (Router / Research / Upgrade / Heal / Optimize / Judge) + VRAM usage.
2. **Health pill:** Green / Yellow / Red based on `state.json` health_score + auto-heal status.
3. **Project pill:** Selected project name + research source badge (`local` / `fresh online` / `stale` / `none`).

Bottom prompt bar: natural-language intent input → routed by Router Expert.

### 10.2 Panels (drill-down from dashboard)

| Panel | Contents |
|---|---|
| **Research** | Project list, "Analyze this repo" button, research source badge, refresh control |
| **Upgrade** | Available upgrades, Apply button (Tier 0→2→sysext pipeline), Rollback button |
| **Heal** | Current issues list, Auto-fix buttons (conditional on safety), log viewer |
| **Projects** | Grid of tracked projects with health score and last-researched timestamps |

### 10.3 Varlink RPC Additions (ai-osd-core)

```
/studio/dashboard          → returns expert, health, project, vram
/studio/research_updated   → event: project_id, source, timestamp
/studio/upgrade_status     → pending / applying / rolled_back / complete
/studio/heal_alert         → event: issue, action_taken, human_approval_required
```

---

## 11. Verification Against AGENTS.md Invariants

| Invariant | How MoE Plan Honors It |
|---|---|
| VRAM_CAP_INTERNAL_DISPLAY_MB: 5300 | Heal Expert watchdog enforces; Optimize Expert tunes |
| VRAM_CAP_EXTERNAL_DISPLAY_MB: 4800 | Same, via external display detection |
| RAM_CEILING_16GB_HOST_MB: 13500 | Total system RAM stays ≤13.5 GB |
| GAMING_VRAM_YIELD: POST /models/unload | Heal Expert invokes before gaming; verify 0 MB AI VRAM |
| D3COLD_RULE: !on_ac && !external_dgpu | Optimize Expert reads sysfs dynamically |
| CPU_AFFINITY: dynamic core_cpus_list | No hardcoded `0,2,4,6` or `8,10` |
| TAINT_SECURITY: RequireHumanApproval on TAINTED_EXTERNAL | Judge Expert gates all mutating intents |
| INTENT_ABI: allowlisted verbs only | Router Expert only dispatches allowlisted verbs |
| CIRCUIT_BREAKER: 3-strike lock | Heal Expert implements 3-strike |
| MUTABLE_STATE_ROOT: /var/lib/ai-os/ | All project research, models, skills stored here |
| DEV_LOOP: sysext + virtiofs hot-reload | Upgrade Expert uses `just sysext-stage` + `just vm-sync` |
| Tier 0–2: 0 cloud tokens | Research a–d is pure Python stdlib; Tier 3 only for fresh online |
| Tier 3 pack: ≤1,500 tokens | llms.txt lines + summary + URL + one question |

---

## 12. Implementation Roadmap (New Queue Tickets)

Add these to `tasks/queue.json` after L-65:

| ID | Title | Tier | Target Files | Goal |
|---|---|---|---|---|
| **L-67** | Add `ai-forge research` command (offline-first + Tier 3 distillation) | tier2_builder | `tools/ai_forge/cli.py` | Clone repo, run offline analysis, optionally Tier 3 pack, store `state.json`. |
| **L-68** | Add VRAM watchdog systemd timer (10s) | tier2_builder | `os/systemd/ai-os-thermal-guard.timer` | OnUnitActiveSec=10s; auto-yield VRAM if over cap. |
| **L-69** | Add Studio dashboard QML panel | tier2_builder | `hud/ai-os-studio.qml` | 3 pills (expert/health/project) + prompt bar, Varlink-connected. |
| **L-70** | Add project registry JSON format | tier0_audit | `/var/lib/ai-os/projects/registry.json` | Source of truth for all tracked projects. |
| **L-71** | Add `ai-forge upgrade` command | tier2_builder | `tools/ai_forge/upgrade.py` | git stash → apply tickets → local-ci → sysext → vm-sync; rollback on fail. |
| **L-72** | Add `ai-forge heal` command + watchdog | tier2_builder | `tools/ai_forge/heal.py` | VRAM yield, taint strike lock, ticket retry, service restart. |
| **L-73** | Add Router Expert to ai-forge | tier2_builder | `tools/ai_forge/router.py` | Auto-classify intent, dispatch to domain expert, select next pending ticket. |
| **L-74** | Add Judge Expert approval gate | tier3_security | `ai_forge/judge.py` | RequireHumanApproval vs auto-approve, 3-strike enforcement. |

**Implementation order:** L-70 → L-67 → L-68 → L-69 → L-71 → L-72 → L-73 → L-74.

---

## 13. New Queue Ticket Templates (JSON)

### L-70: Project Registry JSON Format

```json
{
  "id": "L-70",
  "title": "Add project registry JSON format",
  "tier": "tier0_audit",
  "target_files": ["/var/lib/ai-os/projects/registry.json"],
  "goal": "Create registry.json with format: {projects: {<id>: {github_url, last_researched, health_score, applicable_tickets, vram_profile, source}}}. Populate with existing project(s) from tasks/queue.json cross-reference.",
  "constraints": [],
  "verify_cmd": "python -c \"import pathlib, json; r=pathlib.Path('/var/lib/ai-os/projects/registry.json').read_text(); d=json.loads(r); assert 'projects' in d\"",
  "status": "pending",
  "attempts": 0,
  "max_attempts": 2,
  "last_error": ""
}
```

### L-67: ai-forge Research Command

```json
{
  "id": "L-67",
  "title": "Add ai-forge research command with offline-first distillation",
  "tier": "tier2_builder",
  "target_files": ["tools/ai_forge/cli.py"],
  "goal": "Add `ai-forge research <github_url>` command that: (a) extracts project ID, (b) checks registry.json for cached state, (c) if cached ≤7 days old → load and return, (d) if older or new → run offline analysis (cargo check, python unittest, shellcheck, ai-hw-probe VRAM profile), (e) if incomplete → build ≤1,500-token Tier 3 pack with llms.txt invariants + summary + URL + one question, send to cloud model, store distilled result in state.json, update registry.json.",
  "constraints": [
    "Steps a–d: Pure Python 3.12 stdlib only, zero network calls.",
    "Step e: Tier 3 escalation with ≤1,500-token pack.",
    "Always store result in /var/lib/ai-os/projects/<id>/state.json.",
    "Update registry.json with source: local/fresh-online/stale.",
    "Must pass python -m unittest discover -s tools/ai_forge/tests -v."
  ],
  "verify_cmd": "python -m unittest discover -s tools/ai_forge/tests -p test_research.py",
  "status": "pending",
  "attempts": 0,
  "max_attempts": 2,
  "last_error": ""
}
```

---

## 14. File & Directory Structure Changes

### New Files

| Path | Purpose |
|---|---|
| `docs/HANDOVER_AUTONOMY_ENGINE.md` | This document |
| `docs/AUTONOMY_MOE_ARCHITECTURE.md` | Detailed MoE architecture (optional companion) |
| `tools/ai_forge/research.py` | Research Expert implementation |
| `tools/ai_forge/upgrade.py` | Upgrade Expert implementation |
| `tools/ai_forge/heal.py` | Heal Expert implementation |
| `tools/ai_forge/router.py` | Router Expert implementation |
| `tools/ai_forge/optimize.py` | Optimize Expert implementation |
| `tools/ai_forge/judge.py` | Judge Expert implementation |
| `hud/ai-os-studio.qml` | Studio dashboard QML panel |
| `/var/lib/ai-os/projects/registry.json` | Project state store (runtime, not in repo) |
| `/var/lib/ai-os/projects/<id>/state.json` | Per-project distilled research (runtime) |
| `/var/lib/ai-os/checkpoints/` | Rollback snapshots (runtime) |

### Modified Files

| Path | Change |
|---|---|
| `tasks/queue.json` | Add L-67 through L-74 |
| `tools/ai_forge/cli.py` | Add `research`, `upgrade`, `heal` subcommands |
| `os/systemd/ai-os-thermal-guard.timer` | OnUnitActiveSec=10s VRAM watchdog |
| `hud/MorphogenicShell.qml` | Add research/health/project pill bindings |
| `Justfile` | Add `forge-research`, `forge-upgrade`, `forge-heal` recipes |

---

## 15. Immediate Next Steps

### Step 1: Verify Baseline (Tier 0, 0 cloud tokens)

```powershell
# Windows
powershell -ExecutionPolicy Bypass -File .\scripts\local-ci.ps1
```

```bash
# Linux / dev VM
./scripts/local-ci.sh
```

### Step 2: Add Foundation Tickets to `tasks/queue.json`

Add **L-70** (project registry) and **L-67** (research command) first. These are Tier 2 local builder tasks — 0 cloud tokens, must pass local CI immediately after editing.

### Step 3: Implement in Order

1. **L-70** — Project registry JSON format
2. **L-67** — `ai-forge research` command (offline-first)
3. **L-68** — VRAM watchdog systemd timer
4. **L-69** — Studio dashboard QML panel
5. **L-71** — `ai-forge upgrade` command
6. **L-72** — `ai-forge heal` command + watchdog
7. **L-73** — Router Expert
8. **L-74** — Judge Expert (Tier 3 security gate — requires human review)

### Step 4: Validate

After each ticket:
- Run `local-ci.ps1` / `local-ci.sh`
- Run `cargo test --workspace`
- Run `python -m unittest discover -s tools/ai_forge/tests -v`
- Verify no invariant from `llms.txt` is violated

---

## 16. Handover Checklist

Before handing off to the next engineer or agent:

- [ ] `local-ci.ps1` / `local-ci.sh` passes on baseline
- [ ] L-70 through L-74 added to `tasks/queue.json` with correct tier, target_files, goal, constraints, verify_cmd
- [ ] `tools/ai_forge/cli.py` compiles and passes `cargo test` / `python -m unittest`
- [ ] Research agent works offline (clone → analyze → cache) without network
- [ ] Tier 3 pack template documented (≤1,500 tokens, llms.txt lines + summary + URL + one question)
- [ ] VRAM watchdog timer created and verified
- [ ] Studio QML panel stub created with 3 pills
- [ ] Upgrade pipeline tested with `git stash` rollback on failure
- [ ] Heal watchdog tested for VRAM yield and taint strike lock
- [ ] All changes respect immutable root (`/var/lib/ai-os/`, never `/opt/ai-os/`)
- [ ] No cloud model self-approved any code change
- [ ] HUD badges show `local` / `fresh online` / `stale` / `none` correctly

---

## 17. Contact & Escalation

- **Architecture / ADR questions:** Tier 3 cloud escalation only, with ≤1,500-token pack.
- **Security / taint changes:** Independent human review required. Never self-approve.
- **Daily execution:** Local models only (Qwen3.5-4B Q4_K_M / Qwen3.5-0.8B Q8_0). 0 cloud tokens.
- **Emergency rollback:** `git stash pop` + `just sysext-stage` + `just vm-sync` (~20–30s hot-reload, zero reboots).

---

*End of Handover Document. Version-controlled in the repo and treated as the ADR for autonomous engine evolution.*