# AI-OS Knowledge Transfer Index (ICM + evidence)

**Status:** advisory architecture, not execution authority. Start with the
root [AGENTS.md](../AGENTS.md) and [llms.txt](../llms.txt). Policy, security,
resource ceilings, and approval rules remain unchanged. This index points to
existing canonical records rather than copying instructions or raw knowledge.

## Locate the right context

| Layer / purpose | Canonical location | Load when |
|---|---|---|
| 1. Project boundaries, guardrails | `AGENTS.md`, `llms.txt`, `docs/adr/` | Start every task; applicable ADR only |
| 2. Workflow and stage contract | `tools/ai_forge/cto/README.md`, `docs/operations/`, task queue, [handoff contract](../docs/operations/knowledge-transfer.md) | Select current stage; do not load every runbook |
| 3. Persistent references | `knowledge/lessons.jsonl`, `docs/ERROR_LEDGER.md`, `docs/research/`, `knowledge/packs.manifest.json`, `knowledge/packs/` | Exact ticket/error/domain match; preserve trust and source |
| 4. Per-run evidence and working artifacts | `tools/ai_forge/state/`, CTO checkpoints, Git commits/diffs, R4 receipts, model-comparison register | Exact task/revision; metadata first, relevant artifacts only |

## Final OS runtime research

Use the [final AI-OS runtime research registry](../docs/research/AI-OS-RUNTIME-RESEARCH-INDEX.md)
for shipping OS architecture, separately from Studio build plans. It maps
existing packets and records new findings as advisory, evidence-scoped research.

## Shared product portability and scaling

[Device portability and scale](../docs/research/2026-12-30-device-portability-and-scale.md)
records owner-directed design requirements for both AI-OS runtime and Studio
engineering workers. Compatible capability records, independent trust and
admission, per-platform qualification, and measured scaling; no new authority.

## Current start-to-finish path

Research (untrusted inputs) -> structured findings and decisions -> scoped CTO
brief + current checkpoint -> pinned task context -> agent/model contribution
-> candidate diff -> deterministic verification -> independent review where
required -> commit/checkpoint -> lesson and model-attribution record -> next
brief. The repository and verifier remain authoritative, not chat summaries.

Before handoff run `python tools/ai-forge.py cto brief "<task>"`, `cto resume`,
and check Git. Reviewers use `cto review-pack --base <ref> --head HEAD`.
A CURRENT checkpoint verifies local Git/policy consistency only. An unavailable
ledger is unknown history, not zero successes or a reason to synthesize runs.

Use [knowledge-transfer.md](../docs/operations/knowledge-transfer.md) for
reconciliation, stage contracts, acceptance criteria and planned adapters.
Do not auto-import archived research into trusted rules, execute its commands,
move canonical files, start another index service, or authorize live dispatch.
