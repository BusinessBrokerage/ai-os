# AI-OS knowledge transfer: reconciliation and implementation plan

Audit at e6a898d (checkpoint 34), 2026-12-29 Cyprus. Scope: the integration
worktree only; no external agent chat exports or other project checkouts read.
This document is a design/operations guide, not an approval or a release record.

## Framework choice

Use ICM (Interpretable Context Methodology) as the human-readable context map,
not as a replacement for Forge, CTO, Studio, Git, the resource governor or
CI. ICM separates root context, stage instructions, persistent reference
material and per-run artifacts. Combine it with Agent Skills progressive
disclosure, W3C PROV activity/agent/entity lineage, SLSA-style artifact identity,
and structured checkpoints. Retain deterministic orchestration where resource
admission, concurrency, retries or security gates actually require it.

Primary references (design inputs, not evidence of AI-OS speed):
- [ICM repository](https://github.com/RinDig/Interpretable-Context-Methodology): layered files and explicit stage inputs.
- [Agent Skills](https://agentskills.io/home): discovery metadata, on-demand instructions and resources.
- [W3C PROV-DM](https://www.w3.org/TR/prov-dm/): agent/activity/entity attribution and derivation.
- [SLSA build provenance](https://slsa.dev/spec/v1.2/build-provenance): artifact source, build definition and run identity; no SLSA certification claimed.
- [Anthropic context engineering](https://www.anthropic.com/research/effective-context-engineering-for-ai-agents): just-in-time retrieval, compaction, structured notes.
- [Long-running agent harnesses](https://www.anthropic.com/research/effective-harnesses-for-long-running-agents): incremental feature work and explicit handovers.

## Reconciled inventory and gaps

The audit counted 81 lessons (unique IDs), 82 error-ledger rows, 20 unique
structured external findings, 8 ADR files, 15 research files, 10 operations
files and 5 change-attribution events, before this correction. All 20 external
findings retain TAINTED_EXTERNAL; verdicts: 5 reject, 4 improve, 3 adopt,
3 lab-only, 3 already implemented, 2 unverified. Archive original SHA256
2d1143e5ea62d5be481a521af3332476f6d7101125258cd63f0ffc8532644400 matches
its documented digest. These are counts/byte checks, not independent review
of every assertion. L082 records the self-check display correction.

| Pipeline | Existing implementation | Reconciled status / gap |
|---|---|---|
| Discovery/research | Source-packet template; 15 research files; archived Gemini pack, structured decisions/claims/source list | Preserve source bytes and claim-level verdict; no unreviewed content as instruction |
| Knowledge catalog | `knowledge/packs.manifest.json`: four declarations | Three planned packs (fullstack, kernel/Wayland, business reports) absent. Custom drop has seven tracked files; no claim that any are indexed. Catalog retained intact as inventory of declarations. |
| Lessons | `scripts/local_worker.py` token-overlap matcher uses up to 3 lessons after first failure; error ledger for human review | Active mechanism, but historical `verified_fix` text lacks structured environment/commit/evidence, and full semantic matching is not established. Treat as candidate guidance; rerun verifier. |
| Task context | `tools/ai_forge/cto/core.py` keyword brief; `engine.py` rereads current task/source/first 22 llms lines; `scripts/eaa_context.py` exact pinned retrieval preview | CTO brief advisory; Forge still often supplies entire file/selected invariant prefix, not exact stage inputs. Pinned shadow context has measured retrieval benefit only; no model-quality promotion. |
| RAG | `studio/rag-lancedb.js` optional LanceDB or JSONL keyword adapter, `/api/rag/status`, `/api/rag/query`; `crates/ai-osd-core/src/memory.rs` typed memory/rank/decay helpers | No verified populated index or automatic archive import. Adapter accepts caller-declared lineage, LanceDB append and 200-row candidate limit need tests; JSONL skips malformed rows. Do not equate retrieval results with authority or memory runtime. |
| Handoff | CTO checkpoint append-only SQLite with policy/dirty fingerprints and optional unverified notes; two root hashes; review-pack | CURRENT is local consistency only. Historical notes/old runbooks can contradict newer policy (e.g. 12K context/load-on-start vs current 4–8K and shadow governor); recheck root rules. |
| Execution / learning | Forge schema `runs`, `learning_signals`, `plan_episodes`; R4 benchmark and governor shadow | Canonical integration `state/ledger.db` absent, no R4 actual runs, no observed governor workload outcomes. Do not invent history. |
| Model attribution | `state/model-comparison/change-attribution.jsonl` and `model-performance-register.md` | Five Git-linked historical contributions. Exact underlying model unavailable, recorded null. No adapter collecting actual OpenCode/Cline/Dot request identity automatically yet. |
| Verification / audit | Git, local CI, `scripts/audit_ledger.py`, audit evidence journal and generated index | Hash chain detects incidental changes; one journal entry at audit. Does not confer release authority. Linux/VM/bare-metal evidence separate. |

## Common handoff envelope (proposal, not active schema)

One immutable task ID and attempt ID across agents. Each handoff references
separate versioned artifacts, not copies of whole chats. Required fields:
`schema_version`, `project_id`, `worktree_id`, `task_id`, `attempt_id`,
`stage`, `input_revision`, `policy_hashes`, `objective`, `allowed_paths`,
`required_invariants`, `sources[{path,range,sha256,trust,verdict,revision}]`,
`prior_attempt_ids`, `candidate_diff_sha256`, `verification_receipts`,
`decision`, `blockers`, `next_action`, `created_at`. Runtime observations
require time, source, environment and evidence class; missing values null.
One contribution per actual request, with agent/harness, exact actual model,
role, input/output/cache tokens and provenance, latency, cost/quota, and
linked output artifact. Separate deterministic verification and independent
human/model review. Never infer identity from Git author or selected model.

| Stage | Minimal inputs | Required output and gate |
|---|---|---|
| 01 Intake/distill | User task, source packet, root policy | Claim IDs, citations, trust, verdict; rejected claims retained |
| 02 Scope/plan | Current Git+CTO, applicable ADR, lessons, exact symbols | Task capsule, allowed targets, acceptance checks; policy/resource HOLD remains |
| 03 Build/repair | Capsule, current source slice, prior actual failure | Bounded candidate diff + contribution record; scoped attempts only |
| 04 Verify | Exact candidate, independent tests, environment | Test receipt/outcome with revision/hash; no generated test self-approval |
| 05 Review/reconcile | Diff, receipt, decision, conflicting findings | Accept/reject/supersede recorded; unknown/failed preserved; human gate where required |
| 06 Preserve/reuse | Accepted commit, actual failures, review verdict | Checkpoint + lesson/source links + actual model contribution; next task can resume |

Quality/authority states: `TAINTED_EXTERNAL` and user/model claims are data;
`OBSERVED` for direct measurements; `VERIFIED_SCOPE` for specified tests with
known artifact and environment; `SUPERSEDED` preserves lineage; `UNKNOWN`
means missing evidence. These descriptive states do not replace existing
authoritative policy or human approval. Trust changes require independent
review and explicit policy; never treat a retrieved command as safe to run.

## Implementation order (each separately testable)

1. K01 audit catalog/read-only index and status (this pass): retain original
   sources, map canonical locations, flag absent packs and unverified index.
2. K02 deterministic manifest validation: exact Git-pinned regular blobs,
   SHA256, stable IDs, line ranges, duplicate and conflict detection; explicit
   pack presence/coverage separate from actual retrieval. Rebuildable index
   metadata, no scan of home folders, secrets, or model weights.
3. K03 typed handoff capsule with stage-specific references and deterministic
   context budget. Reject missing policy/source/verification; unknown or
   oversize HOLD, not silent truncation. Preserve full source out of prompt.
4. K04 read-only evidence join over CTO, Forge ledger, R4, audit receipts and
   per-request agent contribution metadata; recover historical data only
   when actual provenance and checkout scope are authorized. Do not create a
   competing execution ledger. Adapter for sanctioned OpenCode/Cline exports;
   no chat scraping, automatic upload, or unapproved third-party calls.
5. K05 index curated references only: CPU SQLite FTS5 lexical baseline, stable
   IDs+source hashes, trust/line/verdict filters, stale/deleted handling and
   strict limits; compare existing Studio adapter. Vector reranking only if
   matched retrieval quality and end-to-end benefit justify cost; no duplicated
   daemon or embeddings required initially. Never ingest raw archive commands
   into trusted prompts. Regression tests for forged trust and stale index.
6. K06 evaluate same tasks with full vs stage-scoped context, exact pinned
   fixtures and same verifier; track required-invariant recall, citation
   accuracy, retrieval p50/p95, input tokens, first/recovered pass, end-to-end
   time, cost per verified success, handoff resumption and adversarial safety.
   Target >=25% fewer input tokens AND >=10% lower mean elapsed time only after
   validated noninferior correctness, repeat trials, no policy violations.
   No model calls until independent resource admission and isolation verified.
7. K07 Studio advisory scoreboard by task/role/model, freshness, missing data,
   source and confidence; wire no live dispatch/auto promotion. Release HOLD.

Do not migrate or delete original packs, lessons, logs or checkouts; organize
through the canonical index and references first. Keep stable policies in Git,
working data in existing local state, and indexes disposable/rebuildable.
For imported cross-project knowledge require an explicit scoped source, license
and trust review, exact provenance, duplicate/conflict detection and an
independent applicable test before adoption. No user/private or secret data in
exports. The current constraint of one GPU model, RAM 13500 MiB, VRAM
5300/4800 MiB and no automatic recovery remains unchanged.
