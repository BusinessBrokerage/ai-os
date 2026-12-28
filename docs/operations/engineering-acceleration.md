# Engineering acceleration: shadow sprint EAA01-EAA05

Scope: offline tooling and local regression repairs on the integration branch.
No change to live routing, protected policy, resource authorization, or release approval.

## Evidence at the comparison revision

Pinned revision: `ee1298181a93cb7df582dcf62d0422a55102364c`.
The canonical historical ledger was unavailable, so no complete replay benchmark
or verified model-quality comparison exists. No inference was dispatched.

- EAA01: `python -B -m scripts.eaa_profile` records Git tree/policy fingerprints,
  host observations, replay eligibility and tool versions. A missing ledger is HOLD.
- EAA02: the existing HTTP isolation test failed with Windows socket error 10053
  in 6 of 30 repeated runs before the fix, and passed 30 of 30 after. The denied
  POST regression covers 24 malformed but well-framed bodies and an incomplete
  body; no JSON parsing or dispatch is allowed. Only a bounded raw-body drain
  was added. The stale per-ticket prompt cache was also removed; a regression
  checks source, policy, task goal, constraints and verifier changes.
- EAA03: `python -B -m scripts.eaa_profile --run-forge --receipt <new-name>.json`
  measures the full Forge test suite, records failures and skips, and lists its
  slowest tests and observed subprocess launches. It checks host headroom before
  testing and invalidates changes to its source/policy snapshot. It measures
  before/after observations, not peak memory or authoritative reservations.
- EAA04/EAA05: `python -B -m scripts.eaa_context --revision <full-commit>
  --ticket-id L-15 --symbol render_containerfile` extracts exact, explicitly
  named source spans and preserves complete task and policy text. Missing or
  ambiguous source, protected targets and over-budget or non-smaller capsules
  fail closed. Dependencies are not inferred; this is a local shadow experiment.

## Offline context comparison

These are character-heuristic estimates, not measured tokenizer counts or
inference latency. Selection was manual from historical tickets, not a
reconstruction of an original execution. All cases retain the exact policy and
verifier text, with metadata recorded once for the pinned source blob.

| Ticket | Full estimate | Compact estimate | Reduction | Budget decision |
|---|---:|---:|---:|---|
| L-15 | 8994 | 6914 | 23.13% | HOLD |
| L-109 | 4819 | 4797 | 0.46% | SHADOW_CANDIDATE |
| L-112 | 5792 | 5783 | 0.16% | HOLD |
| L-114 | 6762 | 6763 | -0.01% | HOLD |
| L-124 | 10314 | 9522 | 7.68% | HOLD |
| L-129 | 5848 | 5799 | 0.84% | HOLD |

Estimated input budget: 5632 tokens (8192 context less 2048 completion and
512 harness reserves). Five of six cases exceed it. The candidate does not
meet the 25% input-reduction target, and its verified quality is unknown.
Do not enable it in live Studio routing. Next, look for narrower task-sized
symbols, deterministic dependencies and a compact *validated* policy view;
never drop invariants just to obtain a smaller prompt. Compare against paired
verified replays only after the actual fixtures and resource evidence exist.

Full release readiness remains 38/100, HOLD, AWAITING_HUMAN. Local CI and CTO
verification establish local evidence only.

## Sprint 2: deterministic bounded edit and immutable retrieval cache

- EAA06/EAA07: `scripts/eaa_edit.py` accepts a single explicitly scoped
  candidate replacement or deterministic exact complete-line rule. The
  independent scope is a named function body in one of three allowlisted
  non-verifier Python files. Request identities must match the pinned commit,
  exact target and SHA256; old text must match verbatim, max 40 lines and
  4096 bytes per replacement. It checks AST scope/signature preservation and
  compiles without executing. Only an unapplied candidate diff and provenance
  are emitted. It never writes the worktree, changes tests, runs a verifier,
  calls a model or authorizes execution. The caller must independently verify
  the candidate against the immutable task. A structural check is not a
  correctness or security attestation.
- EAA08 (retrieval microbenchmark only): one bounded ephemeral snapshot per
  comparison batch (32 files, 8 MiB total). Bind to exact repo and commit;
  validate regular Git blobs and Git object identity, and retain SHA256.
  New revision requires a new snapshot; returned records are copies. No
  cached PASS, live working-tree input or cross-run cache.
- EAA09: independent tests reject forged identity, protected/verifier files,
  incorrect or ambiguous old text, oversized, malformed and dedented edits,
  invalid Python scope and duplicate fields. No live candidate application.

### Measured retrieval efficiency

Run `python -B -m scripts.eaa_retrieval_bench --revision ee1298181a93cb7df582dcf62d0422a55102364c --trials 5`.
Five paired, alternating-order trials used identical six historical ticket
representations; exact output equality was verified across every pair.
The median uncached time was 1.87057 s vs 0.70590 s cached (62.26% lower,
2.65x speedup). Git launches were 76 vs 28 in each pair (63.16% fewer).
This is the offline retrieval operation only, not the full Forge CI suite,
local model throughput or end-to-end engineering latency. The previous
full Forge timing was 33.37 s with 554 subprocess launches; reducing that
full-suite timing remains open and no existing tests have been removed.
The context-size and live inference promotion gates remain HOLD.
