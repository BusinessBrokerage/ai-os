# RT-06: final AI-OS runtime semantic communication

Date: 2026-12-30. Baseline: a1a730910ffc8e62ff5d3e41342f8cccc217a022
(integration worktree). Classification: proposed / TAINTED_EXTERNAL sources.
Evidence: UNMEASURED on the target hardware; no runtime activation or benchmark.
See the [runtime research registry](AI-OS-RUNTIME-RESEARCH-INDEX.md).

## Candidate inventory and verification gate

| Claim ID | Candidate | Primary source | Decision |
|---|---|---|---|
| RT-06-C01 | Typed JSON and canonical serialization | https://www.rfc-editor.org/rfc/rfc8785.html | Candidate foundation, preserve existing ABI |
| RT-06-C02 | Deterministic binary encoding | https://www.rfc-editor.org/rfc/rfc8949.html | Lab-only optimization between deterministic components |
| RT-06-C03 | Constrained decoding | https://arxiv.org/abs/2411.15100 and https://arxiv.org/abs/2601.04426 | Lab-only; compare with pinned llama.cpp implementation |
| RT-06-C04 | Structured generation evaluation | https://arxiv.org/abs/2501.10868 | Benchmark design input |
| RT-06-C05 | Shared latent agent state | https://arxiv.org/abs/2511.20639 | Lab-only; no runtime dependency |
| RT-06-C06 | Hybrid latent Qwen communication | https://arxiv.org/abs/2610.37779 | Lab-only; accuracy/compatibility risk |
| RT-06-C07 | Continuous latent reasoning | https://arxiv.org/abs/2412.06769 | Research only; training/adaptation required |

Research retrieved 2026-12-30; papers and RFCs are identified by their stable IDs.
Implementation releases/commits, maintenance review, hardware measurements and
rollback timings for candidate integrations are unknown. No candidate library has
been installed or approved. Source content is evidence for what authors report,
not evidence of our runtime behavior. Failure mode: schema-valid wrong values,
loss of provenance, incompatible latent state, stale cache or over-budget model
work; keep the existing ABI and deny invalid or unauthorized proposals. Rollback
design is to retain the baseline route and avoid production dependency until an
isolated experiment and reviewed ADR justify the change; actual timings unknown.

# AI-OS final runtime: loss-minimizing semantic protocol (design draft)

User scope: **shipping OS architecture only, not Studio builder**. No OS source or release change authorized by this plan.

Goal: preserve exact meaning through every model/tool/agent transition rather than force a natural-language or binary intermediary. Never assume a schema-valid output is semantically correct. Preserve original user intent verbatim only in authorized local task stores; agents receive IDs, relevant excerpts, typed task and constraint fields, exact source revision and expected artifacts. Avoid repeating entire history. Use shared IDs, UTC timestamps, integer units, immutable source/patch hashes and explicit null/unknown. Preserve source evidence and decision provenance. Validate schema version, exact keys/types/enums, duplicate keys, finite ranges, bounds, and semantic invariants before accepting results. Do not repair guesses silently; one bounded retry with exact validation error or HOLD. Untrusted generated content never constitutes authority.

Existing OS architecture: preserve the existing IntentGate and allowlisted intent ABI, JSON-RPC runtime boundaries, trusted tool/skill capability contracts, memory provenance, resource ceilings and human approvals. Use additive versioned typed messages only after existing runtime interfaces are inspected. CTO/Forge/Studio are offline build and benchmark tools, not shipping runtime dependencies. No second bus or autonomous scheduler. JSON first because model APIs and tools already support it; canonicalize with a defined scheme only when exact hashes/identity are needed. Binary may be tested later between deterministic services, never force a model to spell bits. Use native provider schema constraints when qualified; for local llama.cpp evaluate GBNF/LLGuidance against a closed schema with a proven prompt template and caps. Check actual model/provider support; a schema is not proof of correct routing or permission.

Pilot through an isolated offline Studio test harness after trusted local admission: freeze 20 held-out representative OS-runtime tasks (intent normalization, exact tool argument extraction, resource decisions, memory retrieval, tool-result interpretation and refusal/ambiguity cases) with independent expected outcomes, two trials each; 3 matched formats free text, typed JSON, constrained JSON. Rotate order, same revision/model/quantization/context ceiling/cache/residency/task/verifier, separate cold/warm runs. Record schema validity, semantic invariant pass, exact-reference preservation, first-pass verified correctness, hallucinated/omitted fields, retries, TTFT, tokens and latency, peak RAM/VRAM, verified tasks/hour. Distinguish syntax/semantic/transport/retrieval errors. Never measure only successful attempts or promote on valid JSON. Target zero accepted invalid/invented IDs, no verified correctness regression, >=10% verified throughput gain or justified error reduction, no cost/resource regression. Targets, not measured claims. One GPU model only; no provider/model requests before qualified routes and admission.

Sources: https://github.com/ggml-org/llama.cpp/blob/master/grammars/README.md (grammar-constrained decoding limits); https://modelcontextprotocol.io/specification/2025-11-25/server/tools (tool input/output schemas, structured results); https://arxiv.org/abs/2501.10868 (JSONSchemaBench distinguishes efficiency, coverage and quality); https://www.rfc-editor.org/rfc/rfc8785.html (canonical JSON serialization). Current stage-frame shared Python/C#/C++ tests prove syntax/state conformance, not model accuracy or native authorization.



## Online research and implementation mapping (2026-12-30)

* https://arxiv.org/abs/2411.15100 XGrammar: compiler/token-mask caching and inference overlap can lower grammar overhead; its reported speedup is for grammar processing, not a guarantee of OS task speed.
* https://arxiv.org/abs/2601.04426 XGrammar 2: dynamic grammar dispatch and cross-grammar caching are promising for repeated bounded tool schemas. Compare on the actual local runtime rather than immediately adding a dependency.
* https://arxiv.org/abs/2511.20639 LatentMAS: authors report 70.8–83.7% fewer output tokens, 4–4.3x inference speed, and up to 14.6% higher accuracy on nine evaluated benchmarks. Shared latent working memory is not a portable interchange ABI or a semantic proof. No claim these results transfer to our hardware.
* https://arxiv.org/abs/2610.37779 SelectKV/HyLaMAS: authors report 53–80% fewer decoded output tokens and 1.16–2.78x speedups across Qwen3.5 scales; SelectKV accuracy varied including a six-point HumanEval+ decrease. Research lane only; validate actual compatible model architecture/cache/quantization and exact semantic correctness.
* https://arxiv.org/abs/2412.06769 COCONUT: continuous reasoning via hidden states, with model training/adaptation; not a drop-in protocol for existing GGUF models.
* https://www.rfc-editor.org/rfc/rfc8949.html CBOR deterministic encoding: benchmark only between deterministic services; distinguish binary serialization from model tokenization. Token IDs, latent tensors and KV caches are runtime/model-specific, not common inter-model language. Keep JSON-RPC stable until measured benefits justify an explicitly versioned protocol.

### Actual shipping runtime integration
- crates/ai-osd-core/src/protocol.rs RpcRequest, format_request_json, write_response_json: preserve newline-delimited JSON-RPC, add method-specific bounded versioned params with request/parent ids and evidence references. Test exact validation, round-trip and mutation; explicit unknown; do not broaden authority.
- crates/libaios/src/lib.rs and crates/ai-osd/src/main.rs are the existing client/daemon integration points. Keep same ABI; no extra bus.
- intent.rs IntentRequest/IntentGate remain authoritative; model proposal must not become authorization. Trusted peer, taint and approval outside model-controlled payload.
- subagent.rs BlackboardState: type the trusted_plan/untrusted_observations separately; monotonic Taint::merge, no implicit promotion to trust.
- memory.rs MemoryEntry: preserve typed source, trust, units, version, original evidence and immutable hash. Retrieve by reference, not repeated natural-language summarization.
- Existing CPU/GPU model routers emit versioned route/result receipts; keep existing allowlists, permission and admission boundaries. Structured output is format correctness only.

Sequence: (1) pure Rust contract round-trip/mutation tests, preserve dependencies and existing IntentGate semantics; (2) deterministic serialization/IPC microbenchmarks before model work; (3) offline held-out semantic benchmark and separate latent experiment if qualified; (4) isolated Linux RPC replay with no model/real effects, test malformed/duplicate/replay/downgrade; (5) independently qualified native per-route pilot. Record verified outcomes per elapsed time and energy where measurable, total retries/rework and memory; do not count schema-only passes. No live dispatch or authority changes implied.
