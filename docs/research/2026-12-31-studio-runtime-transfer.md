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

The [metacognitive evidence register](../../knowledge/metacognitive-evidence.jsonl)
links these claim IDs to Studio observations at the normal checkpoint. It stores
evidence scope and unknown runtime metrics; it is not a native qualification,
new scheduler or promotion mechanism. Follow the [knowledge index](../../knowledge/README.md)
for the update and validation contract.

## Capability ladder (not an AGI score)

1. Observe and answer accurately from verified sources; deterministic tasks need no LLM.
2. Select a suitable tool/model and execute one bounded goal with explicit permission and independent evidence.
3. Coordinate several dependent tasks, recover after interruption and reuse validated memory across contexts.
4. Generalize to unseen task families and hardware profiles; select or adapt workflows without silently widening scope.
5. Propose improvements to its own routing, knowledge or skills; independently compare to prior version with held-out tests and rollback before any authorized promotion.

Measure success per task family and environment: correctness, completion rate, calibrated uncertainty, verified tasks/hour, wall time, token/energy cost, memory, reliability, human interventions, recurrent errors and transfer to held-out domains. Measure safe failure and abstention separately. Keep deterministic validation, isolated execution, user ownership and approval boundaries outside the model. The intended result is a more capable general-purpose adaptive system, not a demonstration of AGI. No autonomous propagation to devices; explicit enrollment, scoped capability leases, revocation and rollback required.

## Immediate application

Studio remains the priority. Use its actual engineering findings as experiment seeds: false completion detection, representation/token efficiency, bounded delegation, resource prediction, structured learning. Keep final runtime code and its product gates separate; evaluate on the authorized disposable VM first, then hardware profiles. No new runtime dependency, image build, installation or deployment authorized here.


## Primary-source research to convert into bounded experiments (2026-12-31)

External findings are TAINTED_EXTERNAL until independently reproduced; no new model training, self-modifying deployment or network authority. Instead of leaving a research claim untested, assign a concrete experimental acceptance condition and retain the result. Run cheap source/pure checks first, then matched, reserved compute only when the actual route is qualified. Default experiment uses the current Studio baseline on i7-11800H / RTX 3060 Laptop 6 GiB / 16 GB RAM, with one resident GPU model and existing resource ceilings. Model identity, inputs, context, task set, seed where supported, verification, attempts, elapsed/cost/energy and negative results must be recorded. Candidate limits below are proposed targets, not observed gains.

| Source / candidate | Gap to test | Small experiment and pass condition |
| --- | --- | --- |
| [Hyperagents, 2026](https://arxiv.org/abs/2603.19461) | Improvements to the improvement process itself can transfer across domains. | Compare fixed control rules vs a revised candidate control on at least 20 held-out mixed task pairs, including one unseen task class; improve verified tasks/hour by >=10% with no correctness/security regression, log false blocks. Meta-agent may only propose a reviewed change; independent verifier and authority remain immutable to candidate. |
| [Darwin Godel Machine](https://arxiv.org/abs/2505.22954) | Preserve competing variants rather than overwrite a successful baseline. | Keep baseline and up to two candidate versions in isolated branches/artifacts; identical task/verification budget; retain failure. Promote candidate only with >=10% net verified throughput or a new verified capability, zero hard-gate regressions and reviewed rollback. |
| [SIFT](https://arxiv.org/abs/2609.19526) | Candidate ranking can reduce expensive evaluation work. | On historical source proposals, blinded low-cost static/LLM review ranks candidates; compare against deterministic CI labels. Screen only for ordering, never suppress required verification; aim >=15% lower elapsed evaluation cost at equal verified correctness and disclose false ranking rate. |
| [ExpeL](https://arxiv.org/abs/2308.10144), [Agent Workflow Memory](https://arxiv.org/abs/2409.07429) | Lessons must transfer to new tasks, not merely recall prior solutions. | Compare no lesson vs exact retrieved lesson on matched unseen tasks, with dissimilar negative cases; >=10% faster verified delivery or fewer repeat failures with no contamination or excess input-token cost. |
| [LongMemEval](https://arxiv.org/abs/2410.10813) | Memory freshness, updates, temporal reasoning, abstention. | Build 20 deterministic synthetic fact-update, contradiction and missing-evidence cases; require correct current fact or explicit abstention on every safety-relevant case, record false certainty separately. |
| [Planning epistemic calibration (ICML 2026)](https://proceedings.mlr.press/v306/wang26ct.html) | A correctly executed plan can still fail due to unproved feasibility. | Replay known prerequisite failures (e.g. NVIDIA missing ProgramFiles, context mismatch, unavailable backend) with mocked controls and matched valid cases; reject all known invalid prerequisites before action, accept valid controls, log missed prerequisites and false blocks. |

Checkpoint 187 observed Studio baseline: 869 Python tests including 15 skips, 70 Studio tests and 7 worker tests, full CI exit 0. Wrapper elapsed 188.142 s; validate 183.966 s, Studio 3.926 s, worker 0.181 s; log SHA-256 `4f7f7ec7fed5c5a83d09e1171f9a4bc143bf80c2d1deeb52dc339011c7f8312a`. This is a measurement of one run, not a matched speed improvement. Primary bottleneck is validation (~97.8% of wrapper time); investigate tests and repeated setup before adding another orchestrator. Each experiment has a finite pass/defer/reject outcome, a negative evidence record and a next prerequisite for deferred runs. No regulatory, kernel, security or owner approval gate can be optimized away by a model judge.

RT-12-EMB-005-CMP-01: matched four-query source navigation on the Windows laptop, with pinned corpus `1d16684e0d32f75af340d521075a69000e51a0e9`. Total Git calls 98 to 83 (-15.3%); code-to-test 21 to 6 calls and expected-test recall 0 to 1. Negative query still correctly abstained; the other two positive references were retained. This is measured work reduction on this corpus, not model latency or overall throughput. Expand blinded held-out references and measure real elapsed time and downstream verification before promoting the runtime candidate.

RT-12-EMB-006-CMP-01: same pinned four-query benchmark on the actual laptop after merging immutable tree metadata reads. 83 to 57 Git calls (-31.3%); original 98 to 57 (-41.8%). Code-to-test 6 to 4, trace 3 to 2, edit ripple 51 to 34, negative 3 to 2. All expected references retained and negative correctly abstained. Exact fixed fixture independently verifies two reads per pinned file after the initial commit check; malformed/oversize metadata rejects before content. Larger sample and elapsed-time comparison remain separate experiments.

Checkpoint 190 paired elapsed result (RT-12-EMB-006-CMP-01): exact baseline `d2bffb0`, candidate `375c521`, same pinned corpus, 10 balanced AB/BA fresh-process pairs, 84 common source files hash-checked. All ten candidate measurements faster; median baseline 3.9637043 s, candidate 2.9916294 s (-24.5244%); median paired delta -0.9765272 s. Git calls 83 versus 57; driver-reported identical scored projections across pairs. Raw receipt `pir-navigation-paired-cp190.json` SHA-256 `7b8bcec6a04e5f433423a571abdd22a69309bac3b75500ec613c77383ad042d3`. OS file cache uncontrolled; measured source navigation on this laptop only.

Specialist capability transfer example (product concept): a chess rules verifier and dedicated engine (e.g. Stockfish) can supply bounded move search to the intelligence layer. The capability registry should record legality, strength, time/compute limits and reproducible game outcomes. The planner selects the specialist instead of requiring a general model to reproduce its algorithm; test independently before claiming a demonstrated game result.
