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

## Evidence-Driven Metacognitive Bootstrapping (RT-12)

[Metacognitive evidence register](metacognitive-evidence.jsonl) is a small
append/update index of observable Studio controls and transfer candidates, not
a new learning store or runtime authority. At the normal verified checkpoint,
add one stable `RT-12-EMB-NNN` record or update the existing record in place with
actual evidence, revision/checkpoint and the next verifier; preserve historical
scope, Git history and links rather than copy raw prompts or receipts. Leave the
fix revision/checkpoint null until established (the source base is separate).
`TARGETED_PASS`, `HISTORICAL_STUDIO_CI`, `SOURCE_PURE_COMPILE_ONLY`, and
`HISTORICAL_NATIVE_HOLD` describe evidence, not adoption. `TRANSFER_CANDIDATE`
remains distinct from runtime qualification. Runtime metrics stay null and
runtime status `UNMEASURED` until independently measured on the target runtime.
Existing `claim_ids` are the only capability graph links; no inferred edges.
Record causal baseline/comparison, negative knowledge, prerequisites, expiry or
revalidation trigger and intervention effectiveness/false-block overhead. Null
comparison/expiry/measurements mean unknown, not zero or forever current.
Contradictory findings must remain linked and force revalidation; never silently
overwrite evidence or increase authority. Do not update status from model claims,
grant permission or self-promote.
Validate the register with `python -B -m unittest scripts.test_audit_ledger.AuditLedgerTests.test_metacognitive_evidence_registry -v`.

## Continuous stage thinking (Studio design candidate)

Use the [stage-method map](../docs/operations/studio-opencode-map.md#continuous-stage-thinking)
at each relevant state transition. It maps a cheap observable trigger to a
finite intervention, prerequisite, stop condition and existing implementation
hook; it does not prescribe repeated model polling. A verified outcome may
update the existing metacognitive register only at its normal evidence gate.
Unmeasured stage methods remain candidates in the map, not invented RT-12
evidence records. Store reusable verified artifacts by reference, not repeated
reasoning transcripts. A changed input, verifier, rule or environment invalidates
reuse; preserve the previous evidence and revalidate the affected scope only.
No new model invocation, authority, scheduler or registry is introduced here.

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

## Studio compounding engineering

[Reviewed feedback-loop plan](../docs/research/2026-12-31-studio-compounding-feedback-loop.md) maps external findings to the existing ledger, tests, CTO, PIR and knowledge records. Independent qualification precedes implementation.
