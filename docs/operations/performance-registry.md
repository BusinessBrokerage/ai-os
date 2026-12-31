# Studio performance intelligence registry (PIR)

Phase 0: a read-only catalog and historical evidence projection, not a new
execution engine, profiler daemon, or release gate. The canonical Studio is
`studio/` (:3000). Existing Forge, CTO, R4, Governor and EAA data remain the
sources of truth. No ledger is created to hide missing evidence.

## Measurement catalog and initial coverage

`studio/performance-registry.js` is the versioned operation catalog. Its API
projection is included in `GET /api/engineering-acceleration` under
`performance_registry`, with no new polling; a single bounded receipt read per fixed historical source. The
existing EAA display exposes coverage. Registered does not mean instrumented.
Historical measurement families are available from validated EAA projections:
exact six-task retrieval (paired trial medians), a single Forge suite profile,
and the pinned corrected Governor lifecycle receipt described below. None is
live, proves end-to-end speed, or is independently authenticated by the adapter. A missing/invalid receipt is
`UNMEASURED`; no zero latency, invented percentile, or fictional frequency.
R4 replay readiness is a status, not a measured model benchmark.

| Domain | Source to reconcile | Next measurement |
|---|---|---|
| UI / API | `studio/public/app.js`, `studio/server.js` | Navigation, render, HTTP endpoint latency |
| Task / agent | `tools/ai_forge/engine.py`, `ledger.py`, change-attribution register | Queue, planning, route, attempts, handoff, rework |
| Knowledge | `scripts/eaa_context.py`, `scripts/eaa_retrieval_bench.py`, RAG adapter | Index, retrieval/cache, context and token counts |
| Models | `bench_combinations.py`, `bench_db.py`, gateway logs | Load, queue, TTFT, generation, tokens/sec, actual cost |
| Verification | `scripts/eaa_profile.py`, local CI, R4 | Sandbox, verifier, compile, test wall time |
| Build | GitHub Actions run and job receipts | Queue, stages, cache, artifact transfers |
| Host | Governor read-only telemetry, R4 resource samples | RAM/VRAM peak, CPU/GPU utilization, I/O, pressure |
| Human | Explicit task review and approval events | Active effort and wait, never keystroke surveillance |

## Contract for future instrumentation (not implemented storage)

Use a single trace ID (32 lowercase hex, nonzero), unique span ID (16 hex,
nonzero), nullable parent span ID, task/attempt IDs, operation ID from catalog,
local monotonic duration in integer ns, UTC start/end for correlation, and
outcome (`ok`, `failed`, `cancelled`, `blocked`, `unknown`). Keep process-local
clock domains explicit; do not subtract monotonic timestamps across processes
or devices. Context carries project/worktree, exact input revision and dirty
fingerprint, hardware/display profile, model/provider/runtime/quantization and
context cap, cache/residency state, and evidence source and trust. Capture
numeric quantities with unit, provenance, sample window/count and missing
reason. If unavailable, store null, not zero. Separate measured token usage
from estimates; price/currency/quota provenance is mandatory for cost claims.
Record actual model identity, not merely requested ID or selected preset.

No raw prompts, code, secret values, URLs with query strings, process command
lines, private chat text or arbitrary dynamic operation names. Keep external
receipts untrusted; IDs and hashes link artifacts without copying their content.
No external exporter by default. Storage proposal: additive versioned tables
in the existing Forge ledger once its canonical state location is confirmed;
use bounded batches/retention, unique trace/span IDs, and a single writer
contract. No data migration or database initialization in this phase. Rollback
must not alter existing ledger records. Keep per-run metadata from evidence
rather than inferring unobserved values. Resource telemetry is observational,
not an authoritative inventory or dispatch permission.

## Optimization and promotion policy

Use matched revision/workload inputs and repeat trials with cold/warm state,
order rotation, hardware/context identity and failure accounting. Report
sample sizes, median and P95 only on measured distributions (P95 is provisional
with under 20 samples), matched verified success and peak resource headroom.
Rank candidate bottlenecks by observed frequency times measured avoidable wall
time, only when both inputs are available; report critical-path and queue time
separately, never sum overlapping spans as elapsed time. Track wall time,
actual active human time, wait, rework, quality and cost independently.
Compare alternatives on a fixed task set and verifier, include failed attempts,
and do not promote if quality, safety or fixed resource limits worsen.
The existing R4 gatekeeper remains unchanged; performance statistics cannot
authorize execution, waive policy, or prove Linux/runtime/release readiness.
RAM 13,500 MiB; VRAM 5,300 internal / 4,800 external, unknown conservative.
One resident GPU model. No application closure, unload, automatic recovery,
new model inference or deployment is introduced by this registry.

## Future heterogeneous worker qualification

See [device portability and scale](../research/2026-12-30-device-portability-and-scale.md)
for Studio worker capability, independent admission and matched scale-out
benchmark requirements (ST-P01 through ST-P04). Design only; no new PIR
operation, worker, dispatch permission or runtime measurement established.

## Architecture adoption: measure work, not the agent

Every meaningful engineering task should carry a task ID, attempt ID, exact
input revision and a trace ID as instrumentation becomes available. Register
new measurable operations before adding instrumentation; reuse existing IDs
when semantics match. An operation is only live after its actual call path
has a tested measurement hook. Until then retain coverage gaps explicitly.
Include failed, blocked, cancelled and abandoned attempts, and distinguish
unknown from zero. Do not double-count a task, a child tool call, and a CI
receipt as three completed tasks. For manual and third-party work use a
source-linked handoff receipt, not invented timings or private session scraping.

The measurement hook belongs at the existing boundary, not in agent prompts:
Studio HTTP/request and UI render; Forge planning, routing, execution and
verification; existing gateway/agent metadata; local CI/build stages; and
Governor samples. Propagate trace/attempt identity when one component calls
another. Each producer records stable operation IDs and structured outcomes;
only the canonical ledger writer persists normalized samples. Existing stores
remain owners of operational state and raw evidence. The registry indexes
or references these stores; it does not duplicate their content.

The architecture consumes the same record through three separate paths:

- **Navigation:** compact read-only operation and capability discovery;
  precise evidence and relevant file/symbol links on request.
- **Planning:** advisory aggregates for comparable verified workload classes;
  missing, stale or mismatched evidence cannot recommend a faster route.
- **Kaizen:** measured bottlenecks create proposed tasks with baseline, target,
  scope, verifier and paired-trial acceptance criteria. The next measurement
  records whether the change actually improved speed, quality or cost.
  No recommendation is an approval, reservation, dispatch or automatic fix.

### Low-friction agent experience (progressive disclosure)

Use the existing `cto brief` and `cto resume` as the offline entry point. The
PIR-specific brief returns only relevant anchors, guardrails and a targeted
check. `tools/studio_mcp.py` is the established read-only agent interface;
future compact discovery and detail calls should extend it, not start another
agent server. The human-facing Studio and agent API consume the same
projections. Prefer one bounded snapshot (project/ref, active task, blockers,
coverage, most relevant evidence IDs, next action) over multiple polls or a
full UI/whole-repo scan. Return machine-readable typed objects, stable IDs,
pagination and explicit unavailable/truncated fields. First page is summary
only; retrieve details only by exact operation/task/artifact IDs. No raw
receipt body or unrestricted path parameter. Cache by revision, policy hash
and source freshness; invalidate when inputs change. Separate read-only
navigation from all mutating actions. Existing policy and taint gates remain
non-negotiable.

Proposed fast-path targets, **not measured claims**: summary response <=2 KiB
UTF-8; scoped evidence pack <=1,500 estimated tokens; one overview call per
handoff; no inference calls to retrieve a deterministic record. Record response
bytes, estimated/actual context tokens separately, lookup latency, source age,
cache hit/miss and extra tool calls. For small local models, use exact pinned
file/symbol retrieval and deterministic filtering before opening a full file.
Tool errors return a minimal reason and next permitted action, not whole logs.

### Instrumentation overhead and completion criteria

Start with opt-in shadow instrumentation. Aim for <=1% median wall overhead
on matched representative operations; report absolute overhead too, since
percentages on sub-millisecond functions are unstable. Measure p95 with
adequate samples, CPU/memory, queue drops and persistence latency; compare
instrumentation off/on with identical workload and outputs. No extra service,
GPU model, per-token SQLite writes or network exporter. Use a bounded queue,
batch writes, fixed cardinality, capped samples and acknowledged loss counts.
A full or unavailable buffer must never block ordinary work indefinitely;
mark coverage incomplete and never turn incomplete evidence into a PASS.
Always record whole task/attempt outcomes once available; sample high-volume
child spans only with explicit sampling policy and denominator. Critical
security/approval/audit evidence stays in its own unsampled existing store.

For each new feature or optimization, its local review/checkpoint must state:
operation IDs affected, measured evidence references (or explicit gap),
verification result, before/after comparison when claimed, and next missing
measurement. A feature may be developed while instrumentation is incomplete;
it may not be described as measured/optimized without a valid receipt.
This adoption contract is advisory documentation until hooks and storage
are implemented and verified. Do not use any metrics to relax hardware caps,
security gates or release HOLD.

### Mandatory Lean / Kaizen task card (Studio-wide)

The existing CTO briefing exposes a compact, explicitly unmeasured card for
every objective. A meaningful task's existing task/handoff/receipt/checkpoint
record must complete it with actual evidence or an explicit missing reason:
operation IDs and pinned task/input/verifier; baseline and source, target,
independent acceptance, intake-to-terminal task elapsed time, verified
outcomes per whole measured batch wall hour, wait/rework, and measured
avoidable waste. Use the existing trace/receipt IDs; no duplicate record store.
For planning-only, research, review, blocked, failed, cancelled or manual work,
record the real terminal status and missing measurements, not fake successful
execution. A source/test PASS is not a native/model/runtime PASS. Use maturity
UNMEASURED, CALLER_ASSERTED_CONTRACT_ONLY, HISTORICAL_LOCAL_OBSERVATION,
or independently verified source/fixture/native evidence at its actual scope.
Do not collapse these into one readiness number.

Lean principles: eliminate evidenced avoidable work, reduce unevenness through
bounded pull/WIP and shorter feedback loops, prevent overburden by leaving
resource headroom and required verification intact. Track flow time, task age,
work in progress, first-pass acceptance, throughput and failure/rework
separately. Never count a model token, attempted patch, child command, or
required safety gate as a delivered task or avoidable waste. Compare the same
workload, hardware/profile, input and verifier under a predeclared target;
failed/cancelled/blocked tasks consume elapsed time but do not count as
verified successes. Batch throughput uses the controller's actual elapsed
window rather than the sum of overlapping task or span durations; summed
task-local waste is task-time, not necessarily avoidable critical-path time.
Do not claim improvement if paired correctness worsens or required security,
admission or resource limits are unmet. A single measured sample is labeled
as such, not statistically generalized. Record a small PDCA change, check the
result, retain the lesson and next opportunity; don't repeat unchanged failures.

Use one terminal record and existing instrumentation boundaries, not repetitive
model prompts or polling; child spans only when useful. Add no new database,
daemon, exporter, per-token writes or heavyweight inspection. Existing R4,
ledger, CI, CTO and PIR sources retain their respective authority and
measurement scope. The pure throughput comparison in
`studio/performance-statistics.js` is advisory arithmetic over supplied receipt
contracts, not actual instrumentation, evidence authentication or dispatch.

**The accelerator itself must earn its maintenance cost.** For an optimization,
record measured one-time implementation effort, recurring maintenance and
instrumentation overhead, with separate evidence and units. For identical
verified outcomes on the same matched batch and measured controller critical
path: net time saved per batch = baseline wall - candidate wall - measured
incremental maintenance/telemetry outside that wall window. Never subtract
overhead already counted in candidate wall. Positive net gain permits
break-even batches = ceil(one-time implementation time / net time saved);
a single-batch time return is (net gain - implementation time) / implementation
time when the denominator is positive. Report actual observed values separately
from projected payback; if any cost, comparability or verified baseline is
missing, payback stays null. Keep monetary cost separately sourced; don't
convert time to money without evidence. Use the existing PIR off/on matched
overhead experiment, no extra polling or exporter. Pause/revert an accelerator
if independent correctness or resource gates regress or measured benefit is
erased by its overhead. Prioritize observed frequency times measured avoidable
critical-path savings, net of maintenance and measurement costs; don't count
the sum of parallel work as critical-path gain. The repeated L140 scratch
file inventory violation was caught by the cheap structural check before full
CI; no duration or saved-time estimate has been measured. Keep executable
scratch in unique external temp directories, review-only text in Forge state.
Never trade a required security/verification gate for speed.

References: [DORA throughput and instability](https://dora.dev/guides/dora-metrics/),
[DORA value-stream visibility](https://dora.dev/capabilities/work-visibility-in-value-stream/),
[Lean PDCA improvement](https://www.lean.org/lexicon-terms/value-stream-improvement/),
[Kanban flow](https://kanbanguides.org/the-kanban-guide/),
[SPACE productivity](https://www.microsoft.com/en-us/research/publication/the-space-of-developer-productivity-theres-more-to-it-than-you-think/),
[OpenTelemetry CI/CD vocabulary](https://opentelemetry.io/docs/specs/semconv/cicd/),
[METR matched-task measurement](https://metr.org/blog/2026-02-24-uplift-update/),
[Google SRE toil measurement](https://cloud.google.com/blog/products/management-tools/identifying-and-tracking-toil-using-sre-principles),
and [IBM serial bottleneck/Amdahl analysis](https://publib.boulder.ibm.com/httpserv/cookbook/Cookbook_General-Statistics.html).
These guide the proposed practice, not claimed local gains.

## Atomic next steps

1. PIR-01 (this patch): catalog, existing-receipt projection, coverage display,
   regression checks on missing/invalid receipts and actuation boundaries.
2. PIR-02: opt-in monotonic API/UI timing, bounded in-memory samples, overhead
   test with telemetry disabled/enabled, no raw request logging.
3. PIR-03: additive ledger trace/span schema with migration and write limits;
   test idempotence, rollback, missing values and concurrent readers.
4. PIR-04: Forge plan/route/verify/retry spans and actual agent attribution;
   do not change routing, admission, or dispatch.
5. PIR-05: offline adapters for existing model, host, CI and build receipts;
   distinguish observed/synthetic/reported, missing and stale data.
6. PIR-06: paired benchmarks, coverage/quality/latency dashboard, and a
   reviewed Kaizen backlog; only rank measured avoidable time.
7. PIR-07: compact MCP/CLI agent discovery, bounded scoped evidence and
   revision-keyed caching; measure bytes, tokens, latency and query count.
   Start the read-only discovery slice alongside PIR-02, before routing advice.

### Execution order: continuous thinking and measurable acceleration

Keep qualification of OpenCode/cloud/local workers on the critical path. The
following source-only lanes run concurrently when independent; heavy host tests
remain serialized under the existing admission policy. Each lane has one owner,
exact inputs, a verifier, a budget and a terminal status. The integrator merges
only reviewed changes; the CLI distinguishes reported work from proven results.

| Order | Work and existing home | Exit evidence |
| --- | --- | --- |
| 0 | Finish L145 prevention linkage, independently re-pin the offline stage, qualify OpenCode/local execution under existing gates. | Exact source/test receipts, fresh scoped native evidence; no dispatch from advisory records. |
| 1 | Apply the task card and [eight-stage thinking map](studio-opencode-map.md) to scoped CTO briefs; keep the existing error ledger and lessons authoritative. | All task types carry baseline/target/verifier or explicit unknown; regression/knowledge links invalidate when inputs change. |
| 2 | PIR-02 to PIR-05: project existing terminal receipts and measure actual critical path, wait, review, retries, model/effort, tokens and resources; instrument only missing boundaries. | Matched telemetry off/on, bounded storage, no secrets, independent evidence of measurement overhead. |
| 3 | PIR-06/PIR-07: freeze 20-30 sanitized matched historical tasks plus unseen counterexamples; use identical independent acceptance, cold/warm runs and complete failure accounting. | Verified tasks per whole wall hour, correctness, tokens, cost, RAM/VRAM, retrieval precision, false blocks and false passes; missing data remains unknown. |
| 4 | Nominate one triggered method or script at the highest measured bottleneck; compare against the original on held-out work. | Positive net critical-path savings including coordination, verification, maintenance and instrumentation; measured payback and no required gate regressions. |
| 5 | Review and promote only scoped proven improvements to existing rules, skills, tests and knowledge; otherwise reject/revert and retain the counterexample. | Versioned artifact and exact evidence, next brief receives applicable prevention; repeat measurement when model, input, environment or verifier changes. |

Do not wait for live agents to capture local deterministic evidence; do not
hold the qualification critical path for speculative optimizations. No fixed
speed-up or learning effectiveness is presumed. Constant thinking means
continuous availability of proven methods, triggered by relevant events rather
than an always-running model. This plan extends PIR, not a second scheduler or
knowledge system.

**Global verified learning, alongside Lean and Kaizen.** Record each distinct
causal defect and where it was first detected (intake, preflight, independent
review, test, or runtime); repeated signatures count as recurrence, not a new
learning success. Track prevention coverage, subsequent matched recurrence,
false blocks, false passes, actual avoided critical-path work where measured,
and the cost of capture/retrieval/checking. A documented lesson is a candidate;
a tested rule is scoped evidence; a subsequent independent replay or relevant
observed decision verifies transfer. Report these separately. A verified rule
must be reachable from the next relevant task brief, not merely searchable.
Do not count presumed avoided incidents or time saved. Retire stale rules,
prune duplicated retrieval, and revalidate on scope, input, verifier or policy
change. No automatic changes to protected policy.

For event-driven methods, consume an observation once using existing task,
stage, attempt, method, input/candidate and evidence/policy/verifier identities
plus monotonic state revision. Duplicate, stale or out-of-order signals abstain
or HOLD; self-output, elapsed time or repeated status alone cannot trigger
another reasoning cycle. Bound cumulative per-task interventions as well as
per-state effort. Promotion is conjunctive: independent matched outcomes,
no required quality/safety/resource regression, the predeclared throughput
target, corroborated positive net benefit and break-even within a declared
useful workload horizon. Unknown deployment volume or costs keep promotion
unproven; negative net gain pauses/reverts. Reuse existing PIR receipts.

References for the contract: [W3C Trace Context](https://www.w3.org/TR/trace-context/),
[OpenTelemetry traces](https://opentelemetry.io/docs/concepts/signals/traces/),
[Python monotonic performance counter](https://docs.python.org/3/library/time.html#time.perf_counter_ns),
[SQLite WAL](https://sqlite.org/wal.html). No compatibility certification or
measured speed gain is claimed from adopting these design references.


### Agent discovery and staged local assignments

`GET /api/performance-registry` (canonical Studio) and MCP
`studio_performance()` provide compact operation IDs grouped by domain and
coverage. Use `studio_performance("model.ttft")` for one exact record; invalid
selectors fail closed. No full-state retrieval, arbitrary file paths, or
fallback to legacy APIs. Historical evidence remains explicitly unverified.

The local-builder assignment manifest `tasks/pir-local-assignments.json`
contains three atomic, independently verifiable tasks, PIR-02A, PIR-05A and
PIR-06A. It is intentionally **not** an executable queue: each assignment is
HOLD, with zero live assignment attempts. Offline experiments are recorded separately. The
preferred local model is Qwen3.5-4B MTP, not a claim that it ran. Rebase the
scoped task context to the current revision, verify admission, and schedule
one worker at a time only after the existing resource and approval policies
permit real dispatch. Adopt candidate changes only after deterministic tests
and independent review. The supervisor integrates the pure helpers separately.


### PIR-05: corrected lifecycle historical adapter

The existing EAA read path accepts only the fixed local file
`pir-governor-corrected-linux-c9a6b15.json` with its exact reviewed SHA-256
`bf2c84db095e97173ea2f6f9ab489fcb4ac45908a13f8716912a3c5bb0ece6fd`
and source revision `f0e7dfe59346c8607d4c9a229315f04455c81aa1`.
Missing, changed, oversized, malformed or contradictory receipts remain
unavailable. The local pin verifies byte continuity, not external
attestation. No arbitrary receipt paths, raw process identities, launch
arguments, or secrets are exported.

The projection contains three historical observations: `verify.command`
(one 12-test guest suite, 288 ms), `host.ram` and `host.vram` (sampled
maxima, one run, 157 host samples over 162.859 s). The full VM elapsed
time includes guest boot/workload/shutdown and is deliberately NOT mapped
to `verify.sandbox` startup/teardown duration. No P95, baseline, speedup,
model usage measurement or optimization rank is invented. Linux synthetic
CPU evidence is distinct from native Windows/GPU execution and complete
host inventory; the reservation remains UNCERTAIN. Existing API/registry
outputs stay read-only, with dispatch and release authority false.
New receipt families require their own reviewed scope/validator; do not
silently replace this pin with a newer revision or a directory scan.


### PIR-05: matched offline CPU-model pilot projection

The EAA adapter reads only the two exact local receipt files (both required):

- `pir-governor-offline-cpu-34f2de1.json`, SHA-256
  `8667b738f97d6f80629b63fa190f20c19ff5f7363a22f339050a53eea35fbce4`.
- `pir-governor-offline-qwen-fc94e80.json`, SHA-256
  `715801b2fbf5f8a1458e965be5e5f38b657553e81eaae4f92a954e255fa5a74e`.

Shape validation requires the exact source revisions, model file hashes,
CPU-only configuration, fixed quality outcomes, no dispatch/release authority,
resource limits and clean owned exits. Missing, modified, oversized or
contradictory inputs suppress the pair, not an individual failed attempt.
The local pins establish continuity, not an independent attestation.
`cpu_pilots` on the existing EAA read path and its panel reports both attempts
with exact model identification, runtime/configuration and separate verified
outcomes. LFM3 failed and Qwen passed the same constrained AST-only test.
One sample per model does not establish a general quality or performance rank.

The existing exact-ID PIR operations now include discrete
`cpu_pilot_measurements` for `model.load`, `model.generation` (runtime-reported
decode duration, wrapper duration separately), `model.throughput`,
`model.tokens` (prompt evaluation only, exact generated count null),
`host.ram` and `host.vram`. Existing lifecycle host observations remain intact;
no aggregate, baseline, percentile or speedup is manufactured. Sensor samples
are not multiple independent trials. No hosted inference was used; total
cost/currency and separately timed TTFT, verification and sandbox duration
remain unmeasured. Local receipt trust is unchanged, and the 2 KiB exact-ID
MCP navigation budget is retained. The currently running Studio is not
restarted by this change; loading updated code is a later operational step.

Validation: exact pins, missing/tampered receipts, invalid model/quality/
resource values, unknown generated tokens, and bounded read-only navigation.
No routing, admission, promotion, release, or runtime authority is changed.

### PIR-06A: supervisor reference and next bounded local task

Two offline Qwen generations for PIR-06A did not establish a reliable builder:
the first was not verified and the second failed 9 of 21 fixed cases. Do not
retry the same ticket or attribute the supervisor implementation to Qwen.
The separately authored pure `studio/performance-statistics.js` validates
rows and exact unique workload IDs before computing medians on copies and a
signed candidate-minus-baseline delta. Null means insufficient evidence;
the caller must independently verify matching revision, workload, runtime
configuration and verifier provenance. This helper is not wired into routing
or ranking. Its 27 deterministic tests (the original 21 cooperative cases plus
six edge cases) run in the ordinary Studio suite.

For the next distinct local pilot, PIR-02A is decomposed into a one-function
bounded FIFO append slice with fixed, supervisor-owned boundary cases. The
manifest remains advisory and HOLD. The separately authorized slice ran
once: runtime PASS, fixed control 10/10, candidate 1/10 FAIL due to input
mutation. No adoption, same-pilot repeat or live dispatch. Details and
receipt pin are in governor-shadow.md. No permission follows from a
successful unit test.
PIR operations: verify.command, retrieval.query, api.request, ui.render;
no speedup or live measurements claimed from implementing the reference.


### Small-model optimization research (proposed, not measured gains)

The FIFO wrapper took 6.324 s of 179.906 s VM wall time (~3.5%).
The remainder includes isolation, boot, I/O and verification; it is not
all removable overhead. Prioritize verified work per wall-clock minute,
not only decoding throughput.

- Use [llama.cpp grammar constraints](https://github.com/ggml-org/llama.cpp/blob/master/grammars/README.md)
  to test an allowlisted structured edit plan, with deterministic application
  and independent fixed tests. Grammar constrains syntax, not semantics.
  If deterministic code already solves a task, skip the model.
- [Self-Debugging](https://arxiv.org/abs/2304.05128) supports experimenting
  with execution feedback and a bounded repair on future distinct tasks,
  not retrying rejected pilots. Separate examples from held-out tests.
- Profile prompt processing and decoding separately with
  [llama-bench](https://github.com/ggml-org/llama.cpp/blob/master/tools/llama-bench/README.md);
  pin model/runtime/quantization and context, compare 1 vs 2 CPU threads
  within the authorized VM, track cold/warm states and actual verified
  success, latency and resource peaks. No extrapolation to GPU performance.
- [Qwen Coder family](https://qwenlm.github.io/blog/qwen2.5-coder-family/)
  distinguishes base completion and instruction models. Keep 1.5B as a
  structured/scout candidate; use existing Qwen3.5-4B as a later builder
  candidate, only with new authorization and trusted admission. No new
  model download or unmeasured quantization promotion.
- A reusable isolated worker could amortize setup across distinct approved
  tasks, but needs independent task reset, trusted reservations, stale
  telemetry HOLD, and crash reconciliation before live dispatch. Do not
  enable persistence or loosen resource ceilings based on this research.

All recommendations are research hypotheses. No runtime, policy or
admission change; no inferred speedup; readiness/release remain unchanged.

### Bounded edit-choice prototype (offline EAA)

`scripts/eaa_choice.py` reuses `scripts/eaa_edit.py` instead of adding
a second editor. A trusted controller selects the pinned revision, ticket,
symbol, and two to four exact old/new alternatives. Each alternative must
pass the existing target, exact-line, Python syntax, and function-body
scope checks. Duplicate candidates or ambiguous rules fail closed.
One known deterministic rule does not need a model.

`prepare_catalog(...)` returns a controller-local immutable catalog;
`catalog.grammar` emits GBNF literal choices (zero = abstain). The model
can return only a canonical choice number plus catalog SHA-256, with a
112-byte input ceiling. No model-selected paths, code, arguments,
commands or verifier changes. `resolve_choice(catalog, reply_bytes)`
returns a historical pinned diff preview or HOLD for invalid or stale
responses. It never writes, runs tests, executes candidates, or authorizes
dispatch. The catalog is trusted controller memory, not a deserializable
model-supplied object. A matching choice ID from a different catalog is
rejected; same-catalog replay still cannot apply a patch. Live worktree
freshness and real execution admission remain separate gates.

The fixed tests exercise grammar literal parity, malformed/oversized
responses, abstention, wrong catalog, protected targets, ambiguity,
duplicate candidates, and both selected alternatives without writing.
The GBNF runtime itself and model choice accuracy remain unmeasured.
Successful syntax/scope validation does not establish semantic correctness;
independently authored held-out tests must verify any future candidate.
For future separately authorized evaluation, use distinct held-out tasks
with matched baseline and choice plans; count incorrect selections,
abstention, setup, model invocation and verifier time. Do not retry the
rejected FIFO or paired-statistics tickets. This prototype is not wired
to Studio dispatch, and does not change model ranking or resource policy.

PIR operations: retrieval.context, verify.command, model.generation,
model.tokens. No model calls, no live measurements or inferred speedup;
report test wall time solely as verification evidence.

### Held-out edit-choice evaluation preparation (offline EAA)

`scripts/eaa_choice_eval.py` prepares a fixed, newly authored held-out
selection corpus (`H01`-`H08`) distinct from the rejected FIFO and
paired-statistics tickets. It reuses the existing
`scripts/eaa_choice.py` / `scripts/eaa_edit.py` controller path rather than
adding another editor, model adapter or ledger. Eight deterministic synthetic
Python functions each provide a goal, exact old line, and two to four
controller-prevalidated replacement alternatives; all expected indexes
1 through 4 occur. A disposable temporary Git fixture reuses
`prepare_catalog`; the module never writes the working tree, state or tests,
never applies a candidate, never executes generated code and never invokes a
model or network service.

The benchmark hash is
`36a985e6576078b18ac630e4131ae040b5abe5f4739acc2c4e7f73617c0f1d66`,
with fixture revision `163d12ee46dbfdae8ff15bb55aed9b3f37997860`
and fixture source SHA-256
`d0d117fcf36a5a88d2bbb30275e035d52b8c645d3cda6ab591fb1cc699be11f2`.
`build_plan()` exports public prompts, numbered alternatives, catalog hashes,
GBNF grammars, model/runtime pins and host caps, but no expected answers.
Character-heuristic prompt estimates are 124-186 tokens (choice arm) and
122-185 tokens (baseline arm), below the pinned 896-token prompt budget;
these are estimates, not tokenizer measurements.

Both arms use the same fixed cases, function, goal, old line and numbered
alternatives. The matched unconstrained baseline replies with one exact ASCII
digit (`0`-`n`) and no grammar. The choice arm uses the existing canonical
JSON `{"choice":N,"scope":catalog_sha256}` reply under GBNF, with a 112-byte
input ceiling. Pins reuse the previously observed artifacts and permit no
download or GPU access: Qwen2.5-Coder-1.5B-Instruct GGUF Q4_K_M, SHA-256
`cc324af070c2ecbfd324a30884d2f951a7ff756aba85cb811a6ec436933bb046`,
as a structured/scout candidate only; llama.cpp b11960, SHA-256
`31cc3a6bc638ac6c48dc4b1b74888f1eaadf3d14227c1e5f67daf9a49541d97a`,
1,024 context, 128 maximum generated tokens, two CPU threads, zero GPU
layers, temperature 0, seed 0 and plain prompts without embedded chat
template evaluation. No existing Qwen3.5-4B GPU candidate is selected or
authorized by this preparation.

Scoring is selection-only and model-free. `verified_correct` means the exact
reply names the fixed expected controller-authored alternative; no candidate
is applied, executed or semantically tested. Accounting distinguishes
`verified_correct`, `incorrect_choice`, `abstained`, `invalid_format` and
`missing_reply`, with `not_verified` as the complement. The derived
selection rate is never end-to-end throughput:
`verified_tasks_per_minute = verified_correct * 60 / total_wall_seconds`.
The deterministic controls are 8/8 verified for each known-good arm
(baseline and choice); each negative fixture yields 4 verified plus one each
wrong, abstained, invalid and missing. Expected answers are absent from the
plan, and wrong-catalog/oversized/non-bytes/duplicate-key replies fail
closed.

`build_run_record(...)` produces an advisory record retaining actual
model/runtime pins, invocation count, nullable input/output tokens, setup,
TTFT, decode, verification and total wall seconds, host peak RAM/VRAM,
display placement, bounded failure reason, unique receipt SHA-256 pins and
explicit telemetry gaps. Missing tokens, timings, resources or display are
`INCOMPLETE_TELEMETRY`, never zero; missing `total_wall_seconds` leaves the
selection rate null. Records above RAM 13,500 MiB or VRAM 5,300 internal /
4,800 external MiB fail closed, as do stage timings exceeding total wall
time. Every record remains `CALLER_SUPPLIED_UNVERIFIED_RECORD`, `HOLD` and
non-dispatch release state; caller-supplied measurements are not independent
telemetry.

Focused deterministic verification passed 9/9 new evaluation tests and
21/21 across the new module plus existing choice/edit regressions
(`scripts.test_eaa_choice_eval`, `scripts.test_eaa_choice`,
`scripts.test_eaa_edit`), and `--self-check` passed both arms. This is
verification evidence only. Measurement gaps remain explicit: actual model
invocations are 0, no isolated VM or GBNF runtime executed, no tokenizer,
model accuracy, TTFT, decode, verifier, RAM/VRAM or receipt measurements
exist, and no candidate application or dispatch admission is implemented.
Any real run requires separate explicit authorization, trusted reservations,
protected IPC and fresh telemetry. Never retry the rejected FIFO or
paired-statistics tickets.

PIR operations: retrieval.context and verify.command (deterministic
preparation); planned-but-unmeasured record fields map to model.load,
model.ttft, model.generation, model.tokens, verify.command, host.ram and
host.vram. No live measurements, speedup, ranking or policy change is
claimed.


### Manual cloud proposal handoff (read-only, one record)

The existing EAA adapter may display one optional normalized historical manual
handoff from the fixed ignored state file `pir-cloud-proposal-v1.json`. The
integrator may supply only schema 1 with linked task/attempt IDs, exact base
and candidate revisions, proposal hash, declared allowed/changed paths,
nullable actual model identity and usage with source hashes, proposal duration,
nullable deterministic verification kind/revision/log hash/exit/duration,
and reported accepted/rejected/blocked outcome. See `projectCloudProposal` in
`studio/eaa-evidence.js` for exact fields. The source links are not opened or
authenticated, paths are not returned, the record is explicitly reported and
unverified, and a passing verifier receipt cannot approve or dispatch work.
No code consumes these fields for learning, cost calculation, ranking, or
verified throughput; unknown usage/cost and matched baseline remain null.
This is a convenience projection of one manually supplied attribution record,
not a second ledger, writer, or scheduler. Preserve attempts in the existing
change-attribution register rather than replacing that history. No receipt is
created by this implementation. Existing registry coverage counts are unchanged.

## Model effort intelligence (Studio; candidate policy, 2026-12-31)

Owner requirement: qualify the exact provider / model / revision / protocol /
harness / effort variant / processing tier before use. A model's name alone
does not determine its budget or suitability. Attach these dimensions to
existing model and task records, PIR traces, provider-wire and provider-advice
evidence. Do not introduce a competing routing service or activate a worker.

| Work type | Initial candidate effort | Escalation trigger |
|---|---|---|
| Inventory, formatting, hashes, tests | Deterministic script, no model | None; report concrete failure |
| Classification, retrieval, task decomposition | Cheapest qualified low/no-thinking profile | Ambiguous structured result or failed validator |
| Small bounded code/test task | Qualified low/medium profile, measured on matched tasks | Evidence of failed test that warrants deeper analysis |
| Multi-file design, complex bugs, integration | Medium/high in capable model | Unresolved causal hypothesis or cross-component constraints |
| Independent security/architecture review | High/xhigh on supported strong model | Material unresolved findings only; time/token budget remains bounded |
| Extensive migration or research with clear completion tests | Separate persistent mode candidate, only if supported and scoped | Explicit progress, resource and stop conditions; no unattended indefinite work |

Actual choices are proposals, not measured rankings. Start with the least
costly qualified profile that meets task acceptance and risk constraints;
escalate only with an evidence-backed reason. Do not retry endlessly, request
raw reasoning transcripts, carry hidden reasoning across incompatible
providers, or assume extra effort establishes truth. Use deterministic
verification, report actual end-to-end correct tasks/hour, not token rate.

Public API research (external, not account evidence):
- [OpenAI GPT-6.3 Astra](https://developers.openai.com/api/docs/models/gpt-6.3-astra)
  fixed Responses effort low/medium/high/xhigh/max; protocol-specific
  restrictions apply. [Persistent reasoning](https://developers.openai.com/api/docs/guides/persistent-reasoning)
  is a distinct beta Responses mode with a supported deadline and clock tool;
  omit fixed effort. Standard/Fast processing tier is a separate dimension;
  actual OpenCode ChatGPT OAuth exposure, allowance and cost are unknown.
  Never equate public API pricing with subscription allowance.
- [OpenCode variants](https://opencode.ai/docs/models/) expose named
  per-model capabilities/defaults and variant settings. Unknown variant
  fails model resolution; root default model does not preserve a variant.
  [Catalog API](https://opencode.ai/docs/console/api/models/) offers declared
  capabilities, limits and pricing. Reconcile catalog with installed adapter
  version and account access; do not assume advertised capability is wired.
- [Groq reasoning](https://console.groq.com/docs/reasoning): GPT-OSS 20B/120B
  low/medium/high; Qwen 3.8 27B exposes none/default/low/medium/high. Treat
  exact route availability and account limits separately.
- [DeepSeek thinking mode](https://api-docs.deepseek.com/guides/thinking_mode/)
  distinguishes toggling thinking and levels low/high/max for supported
  models; [model inventory](https://api-docs.deepseek.com/api/list-models/)
  carries per-protocol capability declarations. Some syntactically accepted
  fields may be ignored; verify actual adapter semantics.
- [Gemini thinking](https://ai.google.dev/gemini-api/docs/thinking): levels
  or legacy token budgets depending on model and protocol; total generated
  token limits may also constrain the visible answer.
- [OpenRouter translation](https://openrouter.ai/docs/guides/best-practices/reasoning-tokens)
  and [provider-specific mapping](https://openrouter.ai/docs/guides/best-practices/reasoning-tokens-providers):
  unified effort/budget can map to a different supported provider setting;
  require effective value, reject incompatible parameters and unapproved
  fallbacks. Excluding reasoning content is not necessarily disabling
  reasoning or its billing. Other provider routes remain unknown until their
  exact model-specific contracts are reconciled.

Per-variant model profile: provider/model/revision, actual harness/API
protocol/version, exact variant ID, allowed native values and field, default,
reasoning disabled vs unsupported, fixed level vs token budget vs persistent,
processing tier, maximum input/output/reasoning and actual usage semantics,
capability constraints (tools, streaming, structured output, caching,
state/signatures), explicit timeout, total token/cost caps, error and
saturation behavior, account/pool/privacy/egress evidence, source URL/date,
admission and measured benchmark reference. Reject unknown or contradictory
fields; unknown effective effort is not an implicit default. Never send
unrecognized options, silently map an unsupported level, or launch a paid
fallback. Do not send secrets/private source to unapproved routes.

Benchmarks: compare at least low/medium/high where actually supported on the
same held-out task families and verifier. Record requested/effective setting,
input/cache/output/reasoning tokens (unknown if unreported), actual quota
change/cost, time to first useful output, wall time including verification,
first-pass correctness, rework, failures and sample size. Keep time caps and
acceptance fixed, balance run order, distinguish cached/uncached runs; choose
the quality-constrained Pareto frontier, not a single universal best model.
Persistent is tested separately as a bounded long-running objective, never
treated as another interchangeable level. No model calls were performed to
establish these recommendations; current local catalog metadata endpoint
required authentication, no bypass attempted. Existing trusted admission,
release and owner approval policy remain unchanged.

### Adaptive Intelligence Allocation (research candidate)

The routing unit is a verified task stage, not a chat session or a model.
Make a resource-aware assignment before generation: task purpose, dependency
critical path, risk and mandatory expertise, allowed artifacts/tools, measured
complexity features, context length, cache locality, verifier strength, latency
deadline and error/rework history. A large model can be cheaper overall if a
small model would repeatedly fail. A cheap model can be fastest if its result
is mechanically checkable. Model preference must never override AGENTS.md's
local-first ladder, explicit cloud exceptions, admission or approval.

1. Reuse an exact verified artifact, deterministic skill or cached result when
   its input/revision/policy/verification pins match. Otherwise prepare a
   minimal source-linked task capsule; do not resend the whole repository.
2. Filter profiles by capability, actual native wire schema, account/privacy,
   resource/admission and mandatory review. Unknown or stale is not eligible.
3. Score eligible profiles by matched task-family evidence: probability of
   independently verified success on first attempt, p50/p95 total time,
   queue/critical-path delay, input/cache/output/reasoning usage, cost/quota,
   expected verification/rework and uncertainty. Optimize correct delivered
   outcomes per minute under fixed quality and safety requirements, not raw
   generation speed. Retain the Pareto frontier, not an overall model winner.
4. Jointly choose direct strong assignment (where existing policy permits),
   low-effort solve then bounded escalation, parallel independent proposals, or
   one strong reviewer. Account for coordination/merge cost and parallel
   dependencies. Reserve quota for high-value critical-path tasks; do not
   maximize active workers merely to consume available quota.
5. Run deterministic acceptance; escalation must cite a concrete failure or
   unmet capability. Distinguish invalid output, task difficulty, transport
   errors, policy denial and quota exhaustion; more thinking does not repair
   a missing tool, permission or API mismatch. Stop after the allowed attempt
   budget. Persistent mode is for bounded independent work with a deadline,
   checkpoints, specified cancel behavior and evidence of actual capability.
6. Record the entire trajectory in the existing evidence/performance/learning
   registers. Update recommendations only after independently verified held-out
   results; quarantine drift, repeat failures and changed model/adapter versions.
   Never learn permissions, resource ceilings or acceptance rules upward.

Decision metric example (not a measured claim): low effort at 10 s with a 40%
chance of a verified result, then a 25 s strong route on failure, has expected
25 s before extra verification/rework. Direct strong at 20 s can be better even
with slower individual generation. Compare measured conditional escalation
outcomes and actual total elapsed time, not independent probability assumptions.

Research: [RouteLLM, ICLR 2025](https://proceedings.iclr.cc/paper_files/paper/2025/hash/5503a7c69d48a2f86fc00b3dc09de686-Abstract-Conference.html)
learns strong/weak routing from preference comparisons; [FrugalGPT](https://arxiv.org/abs/2305.05176)
shows adaptive cascades can reduce cost; [compute-optimal test-time scaling,
ICLR 2025](https://proceedings.iclr.cc/paper_files/paper/2025/hash/1b623663fd9b874366f3ce019fdfdd44-Abstract-Conference.html)
shows that prompt difficulty affects productive allocation of inference compute.
These are research baselines, not Studio measurements or authorization.

Offline proof plan: replay existing verified attempts by task family using
chronological train/validation/held-out splits, comparing current policy,
cheapest eligible, fixed strong (only permitted examples), and adaptive
recommendations. No fabricated counterfactual outcomes; report missing paired
results and collect controlled matched tasks only after trusted admission.
Use a finite deterministic cost/latency fixture first to test ordering, veto,
unknown/stale data, insufficient samples, direct-vs-cascade, exhausted budget,
cache/revision invalidation, and no retry on permanent errors. Keep shadow-only
until matched independent acceptance demonstrates a gain. PIR: task.route,
retrieval.context, verify.command; model runtime, cost and speedup UNMEASURED.

### Provider effort mismatches to preflight

The historical 2026-12-29 local OpenCode inventory contained 448 metadata
entries across 14 providers; it is not the current authenticated catalog.
Examples of exact mapping pitfalls (public provider docs, not account evidence):

- [NVIDIA Kimi K3.1 Pro](https://docs.api.nvidia.com/nim/reference/moonshotai-kimi-k3_1-pro-infer)
  exposes low/medium/high/max, default low; [direct Kimi](https://platform.kimi.ai/docs/get-your-api-key)
  documents low/high/max, default max. Same family, different requests/defaults.
- [NVIDIA Nemotron Super VL](https://docs.api.nvidia.com/nim/reference/nvidia-nemotron-3_5-super-vl-120b-a12b-infer)
  exposes none/low/high, default high. [Lightning](https://docs.api.nvidia.com/nim/reference/nvidia-nemotron-3_5-lightning-30b-a3b-infer)
  has an integer reasoning budget (-1 disables enforcement, not thinking);
  nested template options can override top-level settings.
- [Azure-independent Anthropic API effort](https://platform.claude.com/docs/en/build-with-claude/effort)
  and adaptive thinking use different fields from OpenAI and older fixed budgets.
- [Z.ai thinking](https://docs.z.ai/guides/capabilities/thinking-mode) has explicit
  enable/disable controls; a generic three-level variant is not native proof.
- [AIHubMix](https://docs.aihubmix.com/en/api/unified-inference) and [Requesty](https://docs.requesty.ai/features/reasoning)
  translate reasoning options; verify the exact downstream model and effective value.
- [Cloudflare](https://developers.cloudflare.com/agents/models/ai-sdk/) generic
  effort options only apply to supporting models; exact model schemas may omit
  them. [Kilo](https://kilo.ai/docs/gateway/models-and-providers) catalog metadata
  likewise does not prove a specific effort setting.
- [Cerebras](https://inference-docs.cerebras.ai/capabilities/reasoning),
  [Vercel](https://vercel.com/docs/ai-gateway/models-and-providers/reasoning),
  [Alibaba](https://www.alibabacloud.com/help/en/model-studio/qwen-api-via-openai-chat-completions)
  have provider/model-specific options. [Ollama](https://docs.ollama.com/capabilities/thinking)
  and [LM Studio](https://lmstudio.ai/docs/developer/rest/chat) require local
  runtime capability discovery. Pollinations, Vaaya and Token Harbor need
  model-route-specific evidence. Do not equate any generic low/medium/high label
  with effective native effort. No provider requests made for these annotations.

### Implementation gap map (independent source review, 1463916)

- `policy.py`: `score_task_complexity` uses goal length and CWD-relative file
  length; missing context can look simple. `classify_task_type` is keyword-based;
  `select_optimal_model` cost-sorts and can fall back despite capability band.
  `recommend_route_for_ticket` later applies tier route overrides. These are
  existing behaviors, not verified optimal effort assignments. Preserve current
  route compatibility while evaluating alternatives in shadow.
- `router.py::route_ticket` has route/model metadata, but `execute_routed_ticket`,
  `engine.py::run_ticket_optimized` and webapp backend construction currently
  hardcode `reasoning_effort='none'`. `backends.py::_do_generate` can retry
  without unsupported effort. No effective-effort evidence is propagated.
  First fix proposal: validate exact profile against endpoint/harness, reject
  unknown/unsupported effort before generation and record prespecified bounded
  fallback as a distinct attempt; do not silently call a different contract.
- `queue.py::TaskTicket` holds coarse complexity/type/model hints; no verified
  task difficulty or effort contract. `ledger.py` stores route/model/tier,
  outcome/reward/tokens/duration/error, but not effective effort, actual
  execution proof, queue/verify/rework phases or exact route identity. Canonical
  ledger file was absent on read-only inspection; no history is invented.
- Reuse the pure offline `r4_shadow.py` scorer (already excludes infrastructure,
  policy and no-inference outcomes from competence attribution),
  `bench_combinations.plan_replay` (Git-pinned >=20 fixtures, >=2 trials),
  `scripts/eaa_task_manifest._order` (DAG), `eaa_lanes.simulate_lanes` (scope),
  and existing `studio/performance-registry.js` operation IDs. Extend duration
  accounting beyond successful-only `performance-statistics.js::pairedLatency`.
- Register exact observed provider model variants and native wire fields,
  allowed values/defaults, processing tier, capability, explicit mapping, output
  budget, source URL/date, catalog revision and evidence level: catalog-only,
  documented, offline-wire-verified or live-verified. Keep dispatch denied
  unless independent admission permits it. The saved 448-entry metadata snapshot
  includes 442 cloud entries (324 advertise variants, 118 do not) and 6 local.
  No variant is equivalent to validated native support or current account quota.
  GitHub Copilot's [Auto knobs](https://docs.github.com/en/copilot/concepts/models/auto-model-selection)
  are router objectives, not effort levels; Zen/Go exact protocol comes from
  the per-model catalog, never from a generic variant label.

Order: (A) pure adapter contract/negative checks and exact effort attribution;
(B) shadow-only task-stage ranking and bounded escalation using synthetic and
held-out replay; (C) matched qualification under the existing admission gate;
(D) apply an evidence-backed recommendation through existing router, not a
new scheduler. No current source wiring, native dispatch or speed improvement
is claimed by this document. This research does not displace OpenCode mount
qualification, which remains the critical path to additional coding workers.

Concrete first engineering ticket: add a pure `shadow_effort_decision` to the
existing `tools/ai_forge/r4_shadow.py`, with tests in `test_r4_shadow.py`. Input
arms must be exact qualified route/model/runtime/quantization/context/effort
identities, matched outcome evidence, task/protected scope and verifier class,
remaining time/token/allowance and known DAG slack. Result is recommendation
only, HOLD, never executable. Missing or unsupported evidence preserves the
existing policy advice, not a promotion; keep local attempt and escalation
caps. Prove direct strong vs cheap-then-escalate decisions from measured
conditional outcomes (not independence assumptions), rejected mismatch and
non-retryable causes, critical path reduction, incomplete evidence, and
inclusion of failed/timeout/review/queue durations. Replay at least 20 held-out
Git-pinned tasks with two matched trials, rotate cold/warm order, hold policy
and verifier constant; compare baseline and alternatives, first-pass and final
success, all-in cost/time, calibration/reliability, false eligibility (must be
zero). Do not train or rank on nonexistent counterfactuals; only after matched
receipts extend existing ledger and optional governor-style plan annotation.

### Adaptive effort source-only implementation batch (2026-12-31)

- `task.route`: `r4_shadow.py` compares direct versus bounded escalation using caller-asserted matched fixture/attempt records, exact revision/verifier/model-weight identities and local context caps. It cannot qualify or authorize a live route. No actual model calibration or measured productivity improvement exists.
- `task.route`: `provider_advice.py` preserves catalog effort variants and builds bounded synthetic OpenAI Responses/Groq request fixtures. Reported fixture metadata is not verified effective reasoning; live provider, quota and OAuth evidence remain absent. No live requests or ledger migration.
- `verify.command`: combined targeted regression plus structural inventory passed 80 tests. Independent adaptive review 16/16; corrected provider fixture review 63/63. Full CI required before commit. No native admission or release promotion implied.

## L145: native signature-tool ABI preflight (source contract)

The fixed Windows GPGv signature path is an MSYS2 PE executable, not a native
Windows filename consumer. Before native signature-only or mount staging,
inspect the exact retained executable's PE import table, verify the approved
image/fstab digests, the exact cygdrive mapping and the independently observed
absence of alternate mount configuration. Use the pure
scripts/eaa_signature_preflight.py request contract to produce one exact
MSYS keybox/manifest/signature command and closed environment; reject a caller
that substitutes a drive-letter resource, unknown ABI or changed mount table.
The caller must retain the actual files and verify original process exit,
strict Canonical signer/hash, and before/after public key-home inventory.
Bounded diagnostics are evidence, not proof of signature validity or dispatch.

Full local CI's existing scripts unittest discovery runs
scripts.test_eaa_signature_preflight.SignaturePreflightTests. These are pure
PE/path/mapping/diagnostic/receipt tests; no GPGv, network or VM is launched.
Track the exact preflight_sha256 in the native receipt; absent/mismatched
contract/image/argv/fstab evidence is STALE for a future execution. L145's
native V9 signature-only pass remains a valid historical observation, not an
approval or automatic pass for this new tracked contract. The current native
stage source still needs to call this tracked helper from pinned bytes and
record its digest in fresh evidence. New HEAD/version requires re-verifying
all archived source equivalence and exact stage pins; old activation cannot
be reused. No claim of comparative speedup or release readiness.


### L145 failure prevention linkage (Studio, source-only)

- Existing pipeline: Discover retrieves the exact lesson and ledger citation through `cto brief`; Check suggests the fixed shared pure signature-preflight regression; Verify retains current exact source/tool/runtime/environment evidence; Learn records each failure, bounded diagnostics and the changed prerequisite before recovery. The correlation digest binds the fixed argv and exact lesson, ledger, test, implementation and CTO rule source hashes; any source change invalidates a prior digest match, missing fixed source or duplicate history/test class link yields no digest (fixed test target checked with Python AST, never imported), and a newly matching historical row remains NOT_RUN. Shared CPU/OpenCode staging controllers must independently enforce current receipt identity and stop before creating media or launching a VM on missing evidence. Actual controller wiring remains pending.
- Reuse `verify.command` and `agent.rework` to capture measured preflight and repeated failure duration, and `verify.sandbox` / `task.end_to_end` for independently observed stage and end-to-end effects. The native signature-only receipt verifies its exact scope, not replayed safety, bypass or measured speedup. No new registry, lease, native execution or release authority.

This L145 linkage is not prospective coverage for every lesson or automatic execution. Historical unmapped or manually verified lessons remain distinct; extend reviewed links and integrity checks prospectively without inferring generic commands from prose.
