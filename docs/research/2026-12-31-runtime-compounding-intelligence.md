# RT-15: Compounding engineering intelligence and system-level optimization

Scope: Product A (final AI-OS). Studio is an experimental substrate, not shipping
runtime code. Link RT-12 transfer, RT-13 capabilities, RT-14 product compilation.
Research only; all gains on target hardware UNMEASURED. No permission, kernel,
model weights, admission policy, production promotion or release changes.
Primary sources retrieved 2026-12-31; published claims TAINTED_EXTERNAL.
No external package adoption or installation; repository release pins UNKNOWN.

## Research evidence and design mapping

| Claim | Primary source | Design implication |
|---|---|---|
| RT-15-C01 | [Compound AI systems optimization survey, 2025](https://arxiv.org/abs/2506.08234) | Optimize interacting components against final outcomes, not independent agent scores. Survey, not a local benchmark. |
| RT-15-C02 | [TextGrad, 2024](https://arxiv.org/abs/2406.07496) | Propagate structured critique from downstream failures toward causes in a computation graph. Authors report 51% to 55% on GPQA and 20% relative gain in LeetCode-Hard optimization; neither is OS throughput. |
| RT-15-C03 | [MASPO, ICML 2026](https://proceedings.mlr.press/v306/wang26ew.html) | Joint prompt search using successor success, rather than only local validity; reported mean accuracy gain 2.9 across six tasks (authors' metric). |
| RT-15-C04 | [AFlow, 2024](https://arxiv.org/abs/2410.10762), [ADAS, 2024](https://arxiv.org/abs/2408.08435) | Represent workflow topology as a versioned candidate DAG; search small bounded changes and retain experimental evidence. Candidate code must remain isolated and never directly deploy itself. |
| RT-15-C05 | [Agent Workflow Memory, 2024](https://arxiv.org/abs/2409.07429) | Extract recurring verified workflows; paper reports relative success-rate improvements of 24.6% and 51.1% on two web-navigation benchmarks. Selective retrieval/qualification, not universal reuse. |
| RT-15-C06 | [Procedural memory AFTER benchmark, 2026](https://arxiv.org/abs/2606.23127) | 382 enterprise tasks, six roles, 22 skills; one refinement round improved aggregate score 3.7-6.7 points; test cross-task/role/model transfer separately. Preprint. |
| RT-15-C07 | [PATH-Bench, 2026](https://arxiv.org/abs/2608.01149) | Evaluate helpful and interfering histories, forward/backward transfer and forgetting. Gate memory injection by applicability, invalidate stale inputs, retain negative-transfer evidence. Preprint. |
| RT-15-C08 | [Cost-aware prompt optimization, 2025](https://proceedings.mlr.press/v293/zehle25a.html) | Race experimental candidates with small budgets; optimize cost and quality together. Do not spend more optimization time than downstream reuse justifies. |
| RT-15-C09 | [NIST design of experiments](https://itl.nist.gov/div898/handbook/pri/section1/pri11.htm), [fractional factorial designs](https://itl.nist.gov/div898/handbook/pri/section3/pri3345.htm) | Measure interaction effects using randomized paired factorial experiments, not additive guesses or totals of unrelated published gains. |
| RT-15-C10 | [Google hidden ML technical debt, 2015](https://research.google/pubs/hidden-technical-debt-in-machine-learning-systems/), [canary analysis](https://research.google/pubs/canary-analysis-service/) | Prevent uncontrolled feedback, entanglement and cascading regressions; separate evaluation and promotion; versioned rollback. |
| RT-15-C11 | [Optimizing Agentic Workflows using Meta-tools, 2026](https://arxiv.org/abs/2601.22037) | Convert frequent safe deterministic sequences into composable tools to reduce model round trips and variance; exact inputs/outputs and side effects preserved. Preprint. |
| RT-15-C12 | [Mining the Design Space of Multi-Agent Workflows, 2026](https://arxiv.org/abs/2610.31709) | Retain failed search trajectories and measure design features for transfer; 300 feature-mining trials, effects across held-out searches. No automatic import of generated workflows. Preprint. |

## Architecture hypothesis: the Compounding Intelligence Loop

User goal -> typed product specification + independent acceptance contract ->
capability/dependency graph -> bounded planning and resource admission ->
deterministic tools or qualified workers -> independent verification ->
structured trace, measured bottleneck, minimal counterexample -> candidate
reusable skill/component/test/workflow -> isolated evaluation and promotion ->
versioned registry -> next task.

Four nested feedback timescales:
1. Per operation: validate exact contracts, typed error, bounded retry or alternative.
2. Per task: trace causal dependencies; turn verified outcomes into reproducible
   artifacts and failures into minimized counterexamples; no self-marking success.
3. Per cohort: compare baseline and candidate policy/component combinations using
   matched unseen tasks, cost, latency, success, and regression evidence.
4. Per release: independent review, required native/security gates, versioned
   compatible promotion/rollback under owner policy; no self-modification of locks.

The shared evidence graph links requirements, contracts, implementation, tests,
conditions, telemetry, source/license, versions, consumer/producer edges and
admission context. It records why a result is valid, not just text. A failure at
one edge can produce a preflight check, an earlier clarification, a regression
test and a reusable skill for the next task. A stable repeated workflow becomes
a deterministic script; a script can be composed into a product primitive.
No redundant graph service or copy of Studio task scheduler is proposed.

## Measure genuine synergy, not apparent improvement

Start with two factors: reusable components (A) and verified learned workflow (B).
Use baseline, A, B and A+B, with matched held-out requirements, fixed resources,
identical independent acceptance/security checks and randomized order. For each
successful task record end-to-end time; include failed tasks at timeout and
report success separately. On log elapsed time the interaction is
log(T_AB) - log(T_A) - log(T_B) + log(T_0). Negative implies better than
multiplicative independent gains under this model; estimate paired uncertainty.
Example (hypothetical minutes): baseline 100, A 80, B 70, combined 45.
Independent multiplicative prediction is 56; observed 45 would be 19.6% below
that expectation. This is a calculation, not measured evidence.
Do not declare compounding when only one factor helps or errors increase.

Record cost of generating, validating and maintaining a skill. Prioritize net
benefit = discounted future successful uses * avoided elapsed time/cost
minus creation, verification, storage/retrieval, rework and maintenance costs.
Track cold/warm runs separately, energy (joules/verified product), token counts,
resource peaks, end-to-end wait/review, throughput and tail latency. No unsafe
task is admitted to make metrics look better. Do not extrapolate exponentially.

## Proposed bounded experiments

| ID | Experiment | Independent acceptance |
|---|---|---|
| RT-15-E01 | 2x2 reuse/workflow factorial on 12 fixed small unseen tasks, two repeats per condition; deterministic replay first, sequential heavy inference only after admission. | Same acceptance checks, all failures retained, paired interaction interval and cost. |
| RT-15-E02 | Sequence of three disjoint task cohorts; compare frozen baseline vs selectively learned skills, then re-run first cohort. | Forward transfer, backward transfer, no forgetting or hidden test leakage. |
| RT-15-E03 | Inject a stale skill and conflicting tool schema into an offline fixture. | Reject or quarantine mismatched versions; no authority expansion; unaffected work continues. |
| RT-15-E04 | Compare agent-generated workflow against equivalent deterministic meta-tool. | Identical effects, errors, permission checks and cleanup; measure wall time and tokens. |
| RT-15-E05 | Downstream failure feedback to upstream spec, planner or component. | Independent minimized reproduction and regression, fewer repeated failures; no evaluator edits by actor. |
| RT-15-E06 | Multi-objective candidate search with fixed small budget, stop rule and rollback. | No safety/quality regression, net verified savings after optimization overhead; negative experiments retained. |
| RT-15-E07 | End-to-end new tiny app/game/system fixture with locked acceptance suite and unseen feature combinations. | Compare fixed frontier baseline against current authorized system, count complete deliverables, separate hardware profiles and cost. |

## Five-point gate

Upstream status: papers and public research, no runtime dependency selected.
Maintenance: source implementations and licenses need exact review before adoption.
Physics: all proposed measurements UNMEASURED on i7-11800H/RTX 3060/16 GB;
fixed current governor ceilings and one GPU model remain.
Failures: interference, stale cache, reward gaming, spurious correlation,
search cost, excessive coupling, wrong credit attribution; default to pinned
last verified revision; retain evidence. Separate trusted evaluator and policy
from evolving candidate, immutable acceptance tests during comparison.
Rollback: versioned workflow/skill/registry artifact with explicit dependency
invalidation; no persistent OS alteration or deployment authorized here.
Verdict: LAB ONLY. Evidence will enter existing research/knowledge registry and
reviewed ADRs; promote only via existing gates. Existing release HOLD unchanged.
