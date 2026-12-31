# Studio-to-AI-OS capability transfer (RT-12)

**Status: LAB / DESIGN CANDIDATE.** Owner direction 2026-12-31: use Studio as a learning laboratory for the final AI-OS. Source baseline: integration checkpoint 186, commit `e4fe0ecb370e6e21d2c9be1998afb5d372763df8`. Studio CI passed; native/cloud dispatch remains HOLD. No AGI, installed runtime, benchmark superiority, or release claim. Product separation remains authoritative: `docs/ARCHITECTURE_SEPARATION.md`.

## Transfer the principles, not the build apparatus

| Claim ID | Studio mechanism / lesson | Future AI-OS runtime capability candidate | Evidence required before runtime adoption |
| --- | --- | --- | --- |
| RT-12-C01 | CTO task scopes, checkpoints, review packs | Persistent goals, small verifiable tasks, interruption and resumption | Recovery across reboot and model change, no goal/scope drift |
| RT-12-C02 | Forge verification and false-progress prevention | Evidence-bound action/result semantics; separate intent, proposal, execution and verification | Reject unchanged-file, replayed, forged and stale evidence; prove correct action against actual target |
| RT-12-C03 | Resource governor and bounded execution | Hardware-aware workload allocation across enrolled devices and local CPU/GPU/NPU, using least privilege | Mixed workload performance, fairness, power, safe exhaustion, isolated fault and rollback |
| RT-12-C04 | Provider/model capability registry and latency/token evidence | Specialist model/tool selection with deterministic fast paths, fallback and sparse context | Matched tasks, actual identities, cost/energy, correctness, offline fallback, no unauthorized transfer |
| RT-12-C05 | Exact retrieval, lessons, error ledger | Provenance-aware semantic memory; reuse knowledge and validated skills without contaminating current evidence | Held-out retrieval, stale/conflicting knowledge, cross-language tests, negative abstention and poisoning resistance |
| RT-12-C06 | Parallel bounded proposals, one integrator, independent review | Modular planning/execution with bounded delegation and typed messages | Parallel vs serial verified outcome, conflicting actions, task ownership, crash recovery |
| RT-12-C07 | Behavioral-quality controls (AI Psychiatry reference) | Metacognitive controller observing failures, no progress, excessive context and uncertainty | Trigger precision/recall, false blocks, latency/energy and safety on held-out workloads; no authority bypass |
| RT-12-C08 | CI, error prevention, immutable receipts | Test-gated self-improvement of skills/policies, versioned candidates, staged update/rollback | Adversarial independent tests, no self-approval, explicit authorized promotion, recovery from bad candidate |

## Knowledge transfer contract (proposed, not active schema)

Each Studio discovery is inspected once for runtime applicability at its normal review/checkpoint; do not generate a second report for every routine change. Record `claim_id`, `studio_revision`, `task_or_failure_id`, `mechanism`, `evidence_ref`, `evidence_class`, `runtime_capability`, `applicability`, `affected_runtime_boundary`, `alternatives`, `hypothesis`, `expected_resource_impact`, `negative_evidence`, `target_verifier`, `rollback`, `status`. A missing value stays unknown. Preserve hashes or references, not private prompts/credentials. Classify `STUDIO_ONLY`, `TRANSFER_CANDIDATE`, `RUNTIME_LAB_VERIFIED`, `RUNTIME_ADOPTED` or `REJECTED`; a Studio pass never implies runtime adoption. Source-specific code and Windows assumptions are not portable by default. Update existing RT shelves and ADRs rather than create a separate memory database.

## Capability ladder (not an AGI score)

1. Observe and answer accurately from verified sources; deterministic tasks need no LLM.
2. Select a suitable tool/model and execute one bounded goal with explicit permission and independent evidence.
3. Coordinate several dependent tasks, recover after interruption and reuse validated memory across contexts.
4. Generalize to unseen task families and hardware profiles; select or adapt workflows without silently widening scope.
5. Propose improvements to its own routing, knowledge or skills; independently compare to prior version with held-out tests and rollback before any authorized promotion.

Measure success per task family and environment: correctness, completion rate, calibrated uncertainty, verified tasks/hour, wall time, token/energy cost, memory, reliability, human interventions, recurrent errors and transfer to held-out domains. Measure safe failure and abstention separately. Keep deterministic validation, isolated execution, user ownership and approval boundaries outside the model. The intended result is a more capable general-purpose adaptive system, not a demonstration of AGI. No autonomous propagation to devices; explicit enrollment, scoped capability leases, revocation and rollback required.

## Immediate application

Studio remains the priority. Use its actual engineering findings as experiment seeds: false completion detection, representation/token efficiency, bounded delegation, resource prediction, structured learning. Keep final runtime code and its product gates separate; evaluate on the authorized disposable VM first, then hardware profiles. No new runtime dependency, image build, installation or deployment authorized here.
