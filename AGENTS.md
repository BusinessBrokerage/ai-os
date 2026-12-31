# AGENTS.md — AI-OS v3.0 Local-First Offloading & Token-Efficiency Contract

This repository is engineered to be built with **maximum local execution and minimum cloud token spend**. Every human and AI agent working in this repo must follow the 4-tier ladder below before calling a cloud model.

---

## Fast Agent Onboarding (Run First — 0 Tokens)
- **Read invariants & known bugs:** `llms.txt` and `docs/ERROR_LEDGER.md` (before editing any core/OS/workflow/Studio file).
- **Builders:** run `python tools/ai-forge.py cto brief "<your task>"` and `python tools/ai-forge.py cto resume` (`cto history` lists retained local checkpoints; `ci_status` and `approval_status` stay `UNKNOWN` until verified separately).
- **Reviewers:** run `python tools/ai-forge.py cto review-pack --base <ref> --head HEAD` to get a deterministic, line-verified, token-counted diff pack instead of reading whole files.
- **Forge inventory:** Before writing a Python helper, validate its intended path against the exact inventory in `TestAiForge.test_repo_structural_constraints`; ignored `tools/ai_forge/` state may contain review-only text/patches, not executable Python. Promote needed helpers to reviewed tracked `scripts/` or register the exact new Forge module. All executable review scratch MUST stay outside this repository in a unique %TEMP% directory (or platform temp); only non-executable review text/patches may remain in ignored Forge state. Validate the exact candidate patch bytes in outside scratch and run the structural test before expensive CI; never weaken its allowlist.

- **Performance evidence:** for each scoped change record relevant PIR operation IDs, evidence or explicit measurement gaps, and verification outcome. See `docs/operations/performance-registry.md`; unmeasured work is not a measured improvement, and metrics never authorize dispatch or promotion.
- **Lean + Kaizen (every meaningful Studio task):** use one compact existing task/receipt/checkpoint record: baseline/source, target, independent acceptance, task intake-to-terminal wall time, verified throughput over the whole measured batch, wait/rework/avoidable waste with evidence, and evidence maturity. Unknown stays null with a reason; retain failures and blocks, count verified outcomes once, and never label required safety checks as waste. Measure proportionately; do not make measurement overhead larger than the task or add another database. For optimization work record one-time implementation effort, recurring external maintenance/telemetry cost and measured net gain/payback; unknown if unobserved. No speed claim without matched verified evidence.
- **Verified learning (every meaningful Studio task):** a finding is not learned until a scoped, versioned rule/test/skill demonstrably changes a later decision or prevents a matched failure. Record detected-before-execution defects and recurrences once by causal identity; inherit complete verified dependency and environment contracts, not subsets. Reject missing/extra/changed inputs or stale evidence before side effects. Keep candidates unpromoted until independent verification and measured benefit; never infer authority or savings. Use existing ledger, knowledge, receipts and test inventory.

---

## Hardware Ceiling (Strict Local Guardrail)
- **Target Workstation:** RTX 3060 Laptop (6 GB GDDR6 VRAM) / i7-11800H / 16 GB DDR4-3200.
- **Resident Model Rule:** Run **strictly 1 GPU model at a time** (never run concurrent LM Studio / Ollama / ComfyUI / Forge GPU jobs).
- **Context Cap:** Keep local prompts `<= 4K–8K` tokens so KV cache never spills over PCIe.

---

## The 4-Tier Local-First Ladder (Always Climb in Order)

| Tier | Tool / Model | Cloud Tokens | Max Attempts | Role |
| :--- | :--- | :---: | :---: | :--- |
| **Tier 0 — Deterministic** | `scripts/local-ci.ps1` / `scripts/local-ci.sh`, `cargo check/test`, `python -m unittest`, `shellcheck`, `systemd-sysext refresh` | **0** | Unlimited | All syntax, typing, unit tests, taint audit smoke checks, VRAM budget gates, and formatting. Never pay an LLM to do what a compiler or test suite does. |
| **Tier 1 — Local Scout** | `LFM3-1.7B` Q4_K_M or `Qwen3.5-0.8B` Q8_0 (local) | **0** | 1 | Log filtering, compiler error extraction (`path:line: symbol`), PR/commit summaries, short digests (`<300` words). |
| **Tier 2 — Local Builder** | `Qwen3.5-4B` Q4_K_M or `Qwen3.5-9B` IQ3_XS (local, ≤4K–8K ctx) | **0** | **2 local attempts** | Scoped single-file Rust helpers, unit tests, Python benchmark tweaks, QML HUD widgets, `systemd`/`udev` units. **Must pass Tier 0 immediately after editing.** |
| **Tier 3 — Cloud Escalation** | Frontier cloud model (e.g., Antigravity) | **Minimal** | As needed | Only after **2 failed local attempts**, or for architecture/ADRs, multi-file refactors, security/taint/eBPF reviews, and ambiguous design choices. |

### Cloud Escalation Pack Rule (Save 80%+ Input Tokens)
When escalating to Tier 3, **never paste whole files or raw build logs**. Send a **`<= 1,500`-token pack** containing:
1. Relevant invariants from `llms.txt` (only the lines that matter).
2. Exact failing compiler/test output (filtered via Tier 1).
3. Minimal `git diff` or target function signature.
4. One concrete question (`review_diff_not_regenerate`).

---

## Local-Safe vs Cloud-Escalation Task Matrix

| Path / Area | Default Tier | Notes |
| :--- | :---: | :--- |
| `crates/ai-osd-core/src/hardware.rs` | Tier 2 (new tests / tweaks) | Any change to VRAM caps (`5300`/`4800`), `D3cold`, or Tier 0 floor requires Tier 3 diff review + ADR-002 check. |
| `crates/ai-osd-core/src/intent.rs` | **Tier 3 (Security Gate)** | Changes to `IntentVerb`, `is_safe_target`, taint privilege drop, or 3-strike lock must be reviewed at Tier 3. |
| `crates/ai-osd-core/src/memory.rs` | Tier 2 | RRF ranking, FSRS decay, and unit tests are ideal local builder tasks. |
| `crates/ai-hw-probe/`, `crates/ai-ctl/` | Tier 2 | CLI flags, output formatting, and sysfs readers fit single-file local edits. |
| `benchmarks/*.py`, `models.manifest.json` | Tier 2 | New gate checks, unit tests, and plotting helpers run cleanly locally. |
| `os/systemd/*.service`, `os/udev/*.rules` | Tier 2 | Validate with `systemd-analyze verify` (Tier 0) on Linux. |
| `os/Containerfile`, `.github/workflows/*.yml` | Tier 2 (edits) / Tier 3 (design) | Always keep slowest layers first and GHCR registry buildcache (`:buildcache`) and workflow caching intact. |
| `hud/` (QML / Hyprland bindings) | Tier 2 | Styling, layout, and hotkey tweaks are ideal local tasks; verify no business logic leaks into HUD. |
| `docs/adr/*.md`, `docs/research/*.md` | Tier 3 (decisions) / Tier 1 (digests) | Never accept unverified repo/kernel claims; use `docs/research/source-packet-template.md`. |

---

## Mandatory Local Verification Before Any Commit or Escalation

- **Windows (fast edit loop):** `powershell -ExecutionPolicy Bypass -File .\scripts\local-ci.ps1 --fast` (affected tests only; target `<5s`)
- **Windows (mandatory before commit/escalation):** `powershell -ExecutionPolicy Bypass -File .\scripts\local-ci.ps1`
- **Linux / dev VM:** `./scripts/local-ci.sh`
- **Fast OS iteration (Linux VM):** `just sysext-stage` then `just vm-sync` (~20–30 s hot-reload, zero reboots).

## v2.5.1 Release Evidence (L-97 onward)
- Local ticket string checks and dry runs are only preliminary evidence. Run the preboot fixture suite, complete local CI, and verify Linux-specific enforcement and actual OCI/VM boot before shipping.
- Build errors must be fixed from actual CI logs; do not hide missing Greenboot/QSB or manufacture a successful live receipt.
- A prompt or JSON schema is not an implemented goal scheduler. A model must neither approve its own promotion nor represent an unverified peer gesture as approval.
- Linux rollback, BPF/LSM, Landlock, and renderer attestation require independent release review and an isolated test environment; no automatic stable deployment.

---

## v3.0 Self-Healing & Monorepo Guardrails (Mandatory for All Agents & `/swarm`)
1. **Read `docs/ERROR_LEDGER.md` first** before editing `kernel-ai/`, `os/`, `tools/ai_forge/layers.py`, `hud/`, `benchmarks/`, or `.github/workflows/`.
2. **Never repeat a failed fix:** Max **2 local attempts** per ticket; on failure #1, query `knowledge/lessons.jsonl`; on failure #2, halt and write a `<= 1,500`-token escalation capsule (`scripts/local_worker.py`).
3. **Every bug fix requires a regression test** + a new row in `docs/ERROR_LEDGER.md` + `knowledge/lessons.jsonl`.
4. **Never push directly to `master`/`main`**, never edit `os/Containerfile` without updating `tools/ai_forge/layers.py` and rendering LF output via `python scripts/validate.py --render`, never put `studio/` or `tools/` inside `os/Containerfile`, never break pure-`std` Windows `cargo test --workspace --locked`, and never load >1 resident GPU model on the 6 GB RTX 3060.
