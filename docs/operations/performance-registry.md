# Studio performance intelligence registry (PIR)

Phase 0: a read-only catalog and historical evidence projection, not a new
execution engine, profiler daemon, or release gate. The canonical Studio is
`studio/` (:3000). Existing Forge, CTO, R4, Governor and EAA data remain the
sources of truth. No ledger is created to hide missing evidence.

## Measurement catalog and initial coverage

`studio/performance-registry.js` is the versioned operation catalog. Its API
projection is included in `GET /api/engineering-acceleration` under
`performance_registry`, with no new polling or additional receipt reads. The
existing EAA display exposes coverage. Registered does not mean instrumented.
Two historical measurement families are available from the existing validated
EAA projection: exact six-task retrieval (paired trial medians) and a single
Forge suite profile. Neither is live, neither proves end-to-end speed, and
neither is independently authenticated. A missing/invalid receipt is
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

References for the contract: [W3C Trace Context](https://www.w3.org/TR/trace-context/),
[OpenTelemetry traces](https://opentelemetry.io/docs/concepts/signals/traces/),
[Python monotonic performance counter](https://docs.python.org/3/library/time.html#time.perf_counter_ns),
[SQLite WAL](https://sqlite.org/wal.html). No compatibility certification or
measured speed gain is claimed from adopting these design references.
