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


### Sprint 3: Studio evidence and R4 replay readiness

The canonical Studio dashboard has a read-only `GET /api/engineering-acceleration`
endpoint and a panel under Worker Route Health. The endpoint reads only three
explicit, size-bounded local receipt filenames, returns numeric summaries and
revision identifiers, and does not expose raw receipts, source or verifier
commands. It recomputes median retrieval time and reduction from the trial
rows; local receipt claims are unverified historical observations, never
current CI, model-quality, authorization or release evidence. No live routing,
ledger writes, or governor admission path are changed.

Prepare the offline R4 readiness snapshot from this checkout:

```powershell
python -B -m scripts.eaa_replay_receipt
python -B -m scripts.eaa_replay_receipt --receipt
```

The second command creates a new ignored
`tools/ai_forge/state/eaa10-replay-readiness.json` only if it does not exist.
Archive an older receipt before creating a new one; do not silently overwrite
it. This uses the existing R4 read-only replay planner and the canonical
`tools/ai_forge/state/ledger.db`; an optional manifest must be a genuine
`tools/ai_forge/state/r4-fixtures.json` keyed by **recorded episode ID**.
Each entry requires the original ticket ID, exact 40-character Git revision,
target file, matching original verifier command, and source/fixture file maps
of SHA-256 digests. Source and fixture hashes must match the pinned commit.
Never infer historical revision from current HEAD or invent ledger rows.
A valid 20-episode grid with two trials and three modes is **PLAN_ONLY**, not
120 completed runs. The current checkout has no canonical ledger; the observed
result is HOLD, eligible episode count unknown, zero planned/actual runs.
Future benchmark execution still requires real historical provenance,
verified isolation, actual endpoint/model readiness, and trusted resource
admission. Synthetic test rows are not historical episodes.

The panel explicitly labels the source revision (and dirty worktree for the
R4 snapshot) even when it differs from current HEAD. Missing or malformed
receipts display unavailable; live routing and dispatch remain HOLD regardless
of any receipt content.

### Sprint 4: synthetic FIM verification (no model execution)

The small CPU autocomplete experiment uses `scripts/eaa_fim.py`, separate
from R4 historical replay and the production manifest. Its 20 synthetic
Python fixtures have at least four independent typed input/output vectors
each, including boundary values. The designated CPU FIM candidate remains
staged and unloaded; future Rust/JavaScript/shell cases require separately
verified isolation. This first set is intentionally limited to integer and
Boolean expressions inserted between a fixed prefix and suffix.

```powershell
python -B -m scripts.eaa_fim
python -B -m unittest scripts.test_eaa_fim -v
```

The first command exports only prompts and their hashes; expected expressions
and vectors are not in the prompt. Scoring accepts a single externally
captured expression on stdin with `--score F01`. It uses a bounded,
allowlisted AST interpreter, never eval, exec, subprocess, a shell, or
generated imports. It distinguishes exact reference match from typed vector
success, rejects unsupported code even in inactive branches, and does not
write a file or call a model. A fixture passing is not full semantic,
security, sandbox, model performance, or historical R4 evidence. The
reference tests exercise the evaluator, not inference. Do not send the
verifier or corpus answers into model context.

The candidate must still be admitted by a trusted shared reservation and
fresh telemetry before any actual inference; the proposed 20-case two-trial
comparison is not yet a run. Keep one GPU model, existing RAM/VRAM ceilings,
endpoint policy, no automatic promotion, and the release HOLD.

### Sprint 5: held-out EAA choice evaluation preparation (no model execution)

`scripts/eaa_choice_eval.py` prepares a distinct held-out selection
evaluation for the bounded edit-choice adapter instead of retrying the
rejected FIFO or paired-statistics pilots. Eight newly authored synthetic
Python functions (`H01`-`H08`) use controller-prevalidated two-to-four
alternative catalogs and cover expected indexes 1 through 4. The fixed
benchmark SHA-256 is
`36a985e6576078b18ac630e4131ae040b5abe5f4739acc2c4e7f73617c0f1d66`;
the disposable fixture revision is
`163d12ee46dbfdae8ff15bb55aed9b3f37997860`. Fixture preparation happens
only in a temporary directory; the working tree, state, ledger and tests are
never written, and no generated code or candidate is executed.

```powershell
python -B -m scripts.eaa_choice_eval --plan
python -B -m scripts.eaa_choice_eval --self-check
python -B -m unittest scripts.test_eaa_choice_eval -v
```

The plan exports no expected answers. Both arms present the same numbered
alternatives: the unconstrained baseline must reply with one exact ASCII
digit (`0`-`n`); the choice arm uses canonical GBNF-constrained JSON with
catalog digest and abstention `0`. Pins are explicit: Qwen2.5-Coder-1.5B
Instruct GGUF Q4_K_M (`cc324af0...bb046`) only as a structured/scout
candidate, llama.cpp b11960 (`31cc3a6b...1d97a`), 1,024 context, 128 maximum
generated tokens, two CPU threads, zero GPU layers, temperature 0, seed 0,
plain prompts and no downloads. Prompt token counts are character-heuristic
estimates (122-186 by arm/case), not tokenizer output.

Scoring is exact-reply classification only: `verified_correct` means the
reply names the fixed expected replacement; no candidate is applied,
executed or semantically tested. Separate counts cover incorrect choice,
abstention, invalid format and missing reply. Deterministic known-good
controls pass 8/8 per arm; negative fixtures produce 4 verified plus one
each wrong, abstained, invalid and missing. `build_run_record(...)` records
actual model/runtime, invocations, nullable tokens and stage timings, peak
RAM/VRAM/display, bounded failure reason, receipt SHA-256 pins and explicit
telemetry gaps; missing values stay null and produce
`INCOMPLETE_TELEMETRY`. Caps remain 13,500 MiB RAM and 5,300 internal /
4,800 external MiB VRAM. Records remain caller-supplied, unverified, `HOLD`
and non-dispatch, with selection-only `verified_tasks_per_minute`, never
end-to-end throughput or predicted speedup.

Focused deterministic tests pass 9/9 for the new module and 21/21 including
existing choice/edit suites; full Windows local CI is the required
verification gate before commit, with its outcome and log digest recorded in
the existing ignored change-attribution register. GBNF runtime behavior,
actual model selection accuracy, token usage, latency and resource peaks
remain unmeasured; no model or VM was launched. Any isolated run needs separate
explicit authorization plus trusted admission and telemetry. Readiness
38/100, release HOLD, approval AWAITING_HUMAN.

## Provider and tool contract audit (2026-12-29)

Architecture decision: deterministic tools first, scoped local scout/builder
when independently admitted, and eligible zero-cost hosted architecture review
when permitted. Paid fallback requires a separate spend policy. MCP tool servers
are not model providers. Discovery/authentication, readiness, quota, protocol
compatibility, transport success, candidate validation and verified task success
are distinct states. A model list or HTTP 200 is not evidence of a usable route.

| Surface | Audit finding | Next safe increment |
|---|---|---|
| Provider catalog | User-side registry contains 20 contracts; the saved inventory (14 providers, 448 models) predates the later catalog observation (19 authenticated providers, 626 models). Neither proves live inference availability or free entitlement. | Read-only refresh with source/account scope and timestamp; join exact provider, model, protocol and shared quota pool, not display name. |
| Provider advice | Existing five-minute freshness and cost/privacy policy are advisory and fail closed; historical quota receipts do not grant dispatch. | Preserve explicit stale/unknown status, reset times, units and shared pools. Identify free eligibility separately from authentication. |
| Local worker | First-chunk-only success and unchecked completion metadata were possible. | Fixed: multi-chunk tasks return non-success before POST; exact response model, normal finish and nonempty content required; one scout attempt, two builder attempts. Character estimates are not exact token counts. |
| Forge backend | Transport success, requested model identity and token estimation are not sufficient verified outcome evidence. | Normalize observed versus requested identity, finish, usage (null when absent), schema and deterministic verification independently. |
| Hosted Studio worker | Current Groq/Azure/BYOK adapter supports a narrow request shape; tools, structured output and streaming are not general pass-through. | Maintain an explicit capability matrix; reject unsupported options instead of silently dropping them. Respect provider retry/cooldown and never retry authorization or payment failures as another paid route. |
| MCP and agent harnesses | Tool connection status and model capability are separate. | Discover tool schema/version and permissions; expose only task-relevant tools, lint arguments, verify results. Do not send secrets or context from unrelated tools. |

The existing user-side 20-provider contract inventory groups as follows
(metadata inventory, not a live certification):

| Adapter family | Providers | Request/usage requirements |
|---|---|---|
| OpenAI-compatible chat | Requesty, Kilo, NVIDIA, Z.ai, Cloudflare, OpenRouter, AIHubMix, Groq, Kimi direct, Cerebras | Exact model and endpoint; per-model accepted sampling, reasoning, token limits, tool and JSON formats; record observed usage and finish reason. Cloudflare native and AIHubMix non-chat APIs require separate adapters. |
| Gateway/native agent | OpenCode/Go, Vercel, Kimi Code plan, GitHub Copilot | Resolve protocol and auth from the selected model/account; distinguish plan/API entitlements and shared quotas. Do not equate browser login with API authorization. |
| Distinct native APIs | Google, OpenAI Responses, Anthropic Messages | Map native role/content, output-token and finish semantics independently; observe usage fields (including cached/reasoning where available), not fabricated equivalents. |
| Local runtime | LM Studio, Ollama | Exact loaded instance/identity and context limit, resident state and endpoint policy; native stats when available; trusted shared resource admission still required. |

The provider registry already carries source URLs and per-provider limit fields;
do not duplicate live balances or hard-code them into requests. Other connected
tool services use their own documented API/MCP schemas, independent of chat
completion parameters. Unrecognized provider/model/tool contracts HOLD.

Provider-specific reference anchors (official documentation; verify account/model
limits at use time): [LM Studio model listing](https://lmstudio.ai/docs/developer/openai-compat/models),
[LM Studio tool calling](https://lmstudio.ai/docs/developer/openai-compat/tools),
[LM Studio REST chat](https://lmstudio.ai/docs/developer/rest/chat),
[OpenRouter routing](https://openrouter.ai/docs/guides/routing/provider-selection),
[OpenRouter limits](https://openrouter.ai/docs/api_reference/limits),
[NVIDIA NIM LLM APIs](https://docs.api.nvidia.com/nim/reference/llm-apis).
Model-specific structured output, tool calling, reasoning and token-limit
semantics must be pinned rather than inferred from "OpenAI compatible".
For free-only OpenRouter probes, use explicit free ID, zero max price including
request, no paid fallback/add-ons; don't assume an automatic alias is free.
The local external OpenCode/Cline setup is distinct from governed Studio:
the direct 1234 endpoint remains forbidden by Studio policy; neither an Ollama
listing nor an LM Studio model listing grants resource admission.

Implementation sequence: (1) exact request/response validation and bounded
context, (2) offline capability/quota projection with a fresh inventory and
independent per-tool contract, (3) bounded public/synthetic probes using only
verified zero-cost options, (4) matched local held-out trials when trusted
admission is available. Register task.route, model.generation, model.tokens and verify.command
evidence in the existing PIR/attribution flow, separating queue, TTFT, wall
time, token counts, cost, attempts and verified success; no performance gain
claimed from mock tests. Current live free capacity and end-to-end speed are
unverified. No provider request, model launch, reservation, egress enablement,
routing promotion, release or change to hardware limits in this change.

### Native model capability registry (PIR-04/05, advisory)

`tools/ai_forge/provider_advice.py:project_catalog` projects the native
`opencode api model.list` JSON into an allowlisted, bounded catalog without
retaining provider headers, settings, URLs or description text. Exact
provider/model pairs are required; duplicate identities invalidate the receipt.
The model-specific adapter, chat/text availability, context and output limits,
optional input cap, tools and temperature flags are metadata hints, not a
verified API request contract. Missing compatibility fields remain null;
structured output remains unknown. Mutable `~` aliases cannot become candidates.
`advise_catalog_request` rejects stale receipts, unsupported capabilities,
unknown token bounds and over-budget requests. Its candidate result never
allows dispatch; independent account quota, zero-price, privacy, wire-level
contract and local admission checks are still required.

Read-only observation on 2026-12-29 (UTC): 626 exact model entries across 19
providers, 613 active entries, 26 mutable aliases, 522 missing independent input
caps. Metadata scan took 0.203 s on this workstation (one observation, not an
inference or throughput benchmark). The sanitized local receipt is ignored at
`tools/ai_forge/state/model-comparison/provider-catalog-current.json`.
Treat its timestamp as historical after five minutes, even if its stored
`catalog_fresh` flag was true when created. Refresh using the native metadata
command captured in memory and `project_catalog` with the observation timestamp;
only persist the projected result, never the raw native response.
No API requests to models, reservations, or route activation were performed.

Sources: [OpenCode models](https://opencode.ai/docs/models/),
[Models.dev](https://models.dev/). Next: model-specific request adapters and
multi-axis quota evidence (RPM, TPM, daily and shared account limits) before
considering any bounded synthetic wire probes.

### Shared quota accounting and free-first advisory ordering

`advise_multi_quota` evaluates **all** required quota windows, keyed by exact
(provider, opaque account/project/model pool, axis). RPM, TPM, daily, monthly,
and explicitly observed rolling request/token windows are independent limits;
none may be added together. The model-to-pool binding and completeness must be
supplied explicitly, and all observed windows for each bound scope must be
included. Unknown units (such as compute credits/neurons) need their own
validated consumption contract and remain HOLD. Requests consume one request
unit and the conservative input plus output (including overhead) token bound.
Minute windows require observations at most 15 seconds old and a reset within
the observed minute; other windows retain the five-minute freshness bound.
Expired windows are not replenished without a new observation.

`plan_free_first` projects the exact native catalog once per bounded serial
simulation (up to 64 proposed requests), tries eligible zero-cost hosted models
in caller order, then explicitly healthy/resident local candidates with a
resource preview. Existing Forge tier, privacy, and egress policy remain
independent prerequisites; this is not a change to the tier ladder. All windows
must fit before simulated debits are applied; shared account limits remain
shared when successive requests choose different model IDs. Local choices do
not reserve RAM/VRAM, and paid routes are never selected automatically. No
eligible free/local candidate means HOLD for separate paid-budget review.

This is pure in-memory advisory logic, not production admission, a live quota
poller or a durable transactional ledger. False or stale provider receipts
cannot grant authority. The historical account snapshot still lacks the
per-window timestamps, reset evidence and verified complete scope mappings
needed for real free capacity. No model or API request was executed. Fixture
coverage: simultaneous request/token/day limits, malformed/missing/duplicate
windows, shared account depletion, stale/reset rejection, policy and cost
checks, local-only fallback and paid review HOLD. PIR task.route/verify.command;
no live latency, token, throughput or savings claim. Next: read-only per-provider
quota collectors and contract mappings, then independently authorized synthetic
wire probes; no dispatch until trusted admission and request controls exist.

`plan_local_first` (2026-12-31) adds the matching v3.0 local-first route order
for bounded work: eligible, fresh, resident local candidates with a resource
preview are proposed before zero-cost hosted routes. Local selections do not
debit simulated hosted quota; stale, oversized, privacy-ineligible or
unadmitted local candidates fall through to eligible hosted routes, and
missing/unknown candidates HOLD for paid review. Both policies share catalog,
capability, quota, and no-dispatch checks. They remain advisory previews only:
no live local model call, hosted request, GPU/RAM reservation, or routing
promotion is performed or authorized. PIR task.route/verify.command;
local-versus-cloud quality, latency and token-savings comparisons remain
UNMEASURED until separately approved trusted-admission experiments.

### Read-only account quota evidence

The manual collector `tools.ai_forge.provider_quota` permits exactly one
allowlisted account GET per invocation, with an existing environment secret.
No redirects, inference, retries, model loading, quota debits or dispatch.
Invoke only with explicit read-only consent:

```powershell
python -B -m tools.ai_forge.provider_quota openrouter --allow-read-only
python -B -m tools.ai_forge.provider_quota pollinations-free --allow-read-only
```

OpenRouter's current-key API exposes daily free requests and key spending
metrics, not complete live RPM, reset times or authoritative shared pool
bindings. Its deprecated rate limit is not an RPM observation; key spending
headroom is not available free inference capacity. Pollinations' balance may
be key-scoped or account-scoped and is expressed in Pollen; it is not a token
quota. Its optional tier/paid breakdown must remain separate. Groq header
projection consumes previously observed response headers (requests/day and
tokens/minute), never sends a generation request, and cannot infer omitted
axes or scope. All projections are observational, coverage incomplete, HOLD,
and dispatch disabled. Credentials, raw payloads and private account identifiers
must never be persisted. No scheduled polling or permission escalation.

One read-only OpenRouter GET returned HTTP 200 on 2026-12-29 UTC (0.407 s);
the daily counter is recorded in the ignored normalized receipt
`tools/ai_forge/state/model-comparison/provider-account-observations.json`.
Pollinations lacked an environment credential in the observing process; Groq
was fixture-only. This is metadata timing, not inference performance. All
observations expire; no provider dispatch or free-capacity promotion occurred.

Official contracts: [OpenRouter current key](https://openrouter.ai/docs/api/api-reference/api-keys/get-current-api-key),
[OpenRouter limits](https://openrouter.ai/docs/api_reference/limits),
[Pollinations account](https://gen.pollinations.ai/docs/tag/account),
[Groq limits](https://console.groq.com/docs/rate-limits).

### Next bounded milestone: offline request-wire contract

Build and exercise an offline adapter for a single exact catalog model ID,
not auto or a mutable alias. Validate the provider's documented price cap and
fallback controls against the current request schema (all applicable cost
dimensions including add-ons must be known zero); reject unsupported controls,
unknown quota, tools/plugins/web, non-synthetic or private prompt data, and
any paid or unlisted fallback. Pin the HTTPS origin and request path; mock
redirects, malformed response objects, model mismatch, missing usage, and
402/403/429 separately, with no silent retry or credential logging. Record
request/response identity, finish reason, usage (unknown stays NULL), timing,
and explicit outcome without retaining raw prompts or responses. A passing
fixture is not evidence of provider enforcement.

Only after independent verification of request controls, complete fresh account
quota, privacy/egress, and applicable resource/dispatch admission, request
separate authorization for one bounded synthetic probe. Do not send live
inference while any prerequisite is unknown; do not activate Studio routing.

For OpenRouter specifically, the documented text request controls include
`provider.allow_fallbacks=false`, an explicit endpoint/provider order,
`provider.require_parameters=true`, and `provider.max_price` per price
dimension. No `models` fallback array or account-driven auto selection.
A missing per-request fee is treated by the provider as zero, not evidence
of zero token, cache, or other charges. Verify endpoint-level pricing and
conditional prices, not merely the catalog model price. See
[provider routing](https://openrouter.ai/docs/guides/routing/provider-selection)
and [model pricing metadata](https://openrouter.ai/docs/guides/overview/models).
These controls are candidate fixture requirements, not a proof of zero cost.

### Implemented offline OpenRouter request/response contract

`provider_wire.py` is a closed, deliberately transport-free fixture. The
historical native catalog included `google/gemma-4-31b-it:free`; the Google
slug/response name is a synthetic endpoint binding, not verified account or
live endpoint metadata. Fixture-only endpoint prices must explicitly be zero
for applicable token, request, reasoning, cache, image and search dimensions;
conditional prices, add-ons or unknown output-limit support fail closed.
Use the previous catalog and multi-window advisory checks, requiring at least
RPM and RPD for this free model. Both remain caller-supplied fixture inputs.
The real account receipt remains incomplete and cannot compile an eligible
live request.

Only one fixed, short synthetic challenge, eight output tokens, non-streaming,
no arbitrary prompt, model list, tools, plugins or fallback. Request validation
requires exact canonical bytes and POST to the fixed HTTPS origin/path.
Documented provider caps are prompt/completion/request/image, all zero;
additional price evidence is verified separately, not sent as invented caps.
Restrict to the fixture endpoint, require supported parameters, deny data
collection and require ZDR. The latter is a requested control, not a verified
endpoint capability. See [request contract](https://openrouter.ai/docs/api/api-reference/chat/create-a-chat-completion),
[routing](https://openrouter.ai/docs/guides/routing/provider-selection),
and [usage accounting](https://openrouter.ai/docs/cookbook/administration/usage-accounting).

The response projection rejects redirects, identity mismatches, errors, tool
calls, incomplete or incorrect answers, malformed/oversize JSON, duplicate
keys, inconsistent or excessive tokens, and missing/nonzero cost.
It retains only allowlisted identity, finish, usage, cost and timing fields;
no raw prompt, model content, generation ID or credential. Fixtures validate
the structure, not the actual provider's willingness to honor the caps,
latency, billability, availability, token bounds or privacy. No network client,
secret handling, retry, dispatch integration or route promotion was added.

Tests: `python -B -m unittest tools.ai_forge.tests.test_provider_advice`.
Next: independently verify endpoint metadata and all price dimensions
(including conditional pricing/active add-ons), account-side settings that
could change routing, and the actual quota scope/reset evidence. Unknown
controls remain HOLD; no live probe until all prerequisites and separate
authorization are satisfied. PIR task.route/verify.command; no inference
performance or savings claim.

### Public endpoint evidence and registry integration

On 2026-12-29 UTC, one unauthenticated, fixed-path metadata GET returned
HTTP 200 in 0.219 s. The exact free model from the native catalog has one
listed endpoint tagged `google-ai-studio`, named Google AI Studio. This
supersedes the previous synthetic provider binding. The fixture uses the
public endpoint tag, but its actual generation response identity is still
unverified. Listed prompt/completion prices are both zero; the API does not
list every other price axis. Reported context is 262144; completion limit
32768; independent input limit is null. It advertises `max_tokens`. These
are reported metadata, not measured speed, account eligibility, privacy,
or zero-total-cost enforcement.

The normalized observation is ignored under
`tools/ai_forge/state/model-comparison/provider-endpoint-observation.json`.
`project_endpoint_metadata` rejects malformed or ambiguous identity, stale
observations, nonzero or unmapped prices; omitted dimensions remain null.
It cannot prove conditional price coverage, account add-ons, BYOK, strict
ZDR, or quota. No raw metadata response, credentials, inference, or dispatch.
See [endpoint API](https://openrouter.ai/docs/api/api-reference/endpoints/list-all-endpoints-for-a-model)
and [actual endpoint metadata](https://openrouter.ai/api/v1/models/google/gemma-4-31b-it:free/endpoints).

### Technology adoption decisions (one control plane)

| Technology | Adopt now | Boundary |
|---|---|---|
| [Models.dev](https://models.dev/) | Catalog discovery and capability metadata, cached with source/version/timestamp | Static price and features do not prove an account entitlement or provider wire support |
| [OpenCode Console models](https://opencode.ai/docs/console/api/models/) | Optional workspace catalog source; distinguish from existing native local OpenCode model scan | Console needs workspace authentication; neither guarantees ready inference; no credential duplication |
| [Vercel AI SDK](https://ai-sdk.dev/docs/ai-sdk-core/overview) | Later optional TypeScript adapter for compatible provider/model contracts | Do not rewrite the Python Forge core or hide request, retry, usage, or cost evidence; pin/fixture-test adapter versions |
| [LiteLLM routing](https://docs.litellm.ai/docs/router/learn/reliability) | Reference patterns for cooldowns, deadlines, differentiated failures and shared quotas | No second active router, automatic paid fallback, or deployment; evaluate separately if it demonstrably reduces duplication |
| [MCP tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools) | Tool identity and input/output schema discovery, versioned registry | Schema validates shape, not authorization or trust; allowlist and approval policies remain external to discovery |

Architecture: source adapters -> normalized evidence registry -> Forge
policy/advisory selection -> exact request/tool adapter -> independent
verification -> measured learning. Only the authoritative dispatch boundary
may consume shared reservations or quotas, and it is not enabled by these
fixtures. Reuse evidence across OpenCode, Studio, local workers and CTO;
refresh only changed/stale relevant records. No new dependency/service needed
for the current milestone. Cache no secrets and distinguish measured runtime
from catalog/fixture evidence. PIR task.route/verify.command, metadata GET
timing only; no claimed generation acceleration.

Next: validate account-side guards without modifying them. In particular,
OpenRouter [plugins](https://openrouter.ai/docs/guides/features/plugins) can be
enabled by account defaults and [ZDR](https://openrouter.ai/docs/guides/features/zdr)
can include Safety Retention depending on settings; a request's ZDR flag
does not by itself establish strict no-storage or plugin privacy. Confirm the
actual endpoint/model identity, price coverage, no paid BYOK/fallback/default
plugins and exact quota scope/reset evidence. Do not equate an omitted fee
or model suffix with total cost. No live probe until all gates and separately
authorized isolated execution.

### LiteLLM SDK candidate: static preflight, not a promotion

Candidate `litellm==1.115.1`, Python 3.12 Linux amd64. The
[publisher release](https://github.com/BerriAI/litellm/releases/tag/v1.115.1)
is tagged at `e52bd40`; [PyPI distribution](https://pypi.org/project/litellm/1.115.1/)
is the staged candidate. The earlier [PyPI compromise](https://github.com/BerriAI/litellm/issues/24518)
affected 1.82.7/1.82.8; neither is used. Do not equate release tag or
publisher checksum with artifact attestation or security clearance.

Downloaded binary wheels only, no source builds or host installation.
The candidate Linux wheel is 57,991,471 bytes (180,477,471 uncompressed),
SHA-256 `60e029d15a939c1452995e5687f6ef4fbf0bc526e47724ccc4623ff1d83dda8e`.
The staged cross-platform dependency resolution has 62 wheels,
100,666,655 compressed bytes / 284,991,597 uncompressed bytes; all matched
their PyPI release digests and none was reported yanked. A ZIP entry scan
found no .pth/sitecustomize/usercustomize candidates. This is not a
malware scan or full dependency/security audit; verify guest-specific
dependency closure, attestation and advisories before execution. Exact
filename/version/hash manifest and requirements are ignored local receipts
in `state/model-comparison/litellm-probe/`. No wheel was imported.

Static inspection of the pinned wheel's
`litellm/llms/openrouter/chat/transformation.py` lines 172-198 and
222-269: OpenRouter transformation adds usage.include if absent and
normalizes upstream provider and cost into hidden response metadata.
This may help accounting, but is not equivalent to the existing closed
wire format: extra request fields and normalized floats are not independently
verified raw provider evidence. No drop-in replacement of the strict
validator, policy owner, quota ledger, gateway, or approval boundary.

Windows control measured 100 warm, successful pure fixture
compile-and-inspect operations after 10 warmups: median 0.0806 ms,
P95 0.0877 ms, separate Python allocation trace peak 12,118 bytes.
This is **not** HTTP, actual inference, host peak RAM or a matched SDK
benchmark. SDK latency and memory remain null. 49 targeted regression
tests passed. PIR task.route/verify.command; no actual speed claim.

Next separately authorized disposable offline guest: verify wheel lock
and security/provenance checks, install **only** into a guest-local
environment from a read-only wheel bundle with hash checking and no index.
No credentials, host home/shared folders, external network, model server,
proxy extras, external telemetry or live request. Fixed local synthetic
HTTP server, same response and body contract for direct and SDK variants.
Rotate order, 30 or more paired warm trials plus separate cold startup;
capture actual wire fields and attempt count, status/error classification,
raw identity/usage/cost (including missing/nonzero), redirect refusal,
size caps and timing. Test 401/402/403/429/503, malformed/oversize JSON,
identity and paid fallback mismatch. No unexpected egress/retries or
variance in verification is acceptable. Measure wall median/P95, guest
process peak RSS and host RAM/VRAM with existing resource policy; stop at
hard ceilings, unknown telemetry or non-clean shutdown. No promotion or
new runtime dependency until evidence shows genuine benefit. Do not run
third-party code in the credential-bearing host merely to measure it.


## Offline LiteLLM comparison completed (2026-12-29)

Source `467e00193ffe3d6b574e6eb541f88bb36e9ddd6d`, version 1.115.1;
user-authorized disposable Ubuntu guest with 2304 MiB RAM, 2 vCPUs, no
NIC, GPU, host shares, real credentials or hosted inference. Wheel hashes
and read-only seed/payload/base digests matched; guest exited normally after
185.41 s, host sampled peak RAM 10861.07 MiB, VRAM 319 MiB; existing listener
ports and PIDs matched before/after. Receipts under ignored
`tools/ai_forge/state/model-comparison/litellm-probe/offline-run-467e001/`.
Serial SHA256 `58eb3b7765ddee641d7464d12e854c378287293eaaff5b59998fe802417d5152`.

| Synthetic loopback comparison | Direct | SDK |
|---|---:|---:|
| Warm successes / trials | 30/30 | 30/30 |
| Median request latency (ms) | 1.27335 | 3.8364 |
| P95 request latency (ms) | 1.783 | 5.8198 |
| Unexpected request fields | none | usage |
| Redirect attempts | 1 | 2 |
| Wrong identity/provider, missing/nonzero cost, inconsistent totals accepted | 0/5 | 5/5 |

SDK import 1984.75 ms; first SDK call 151.77 ms. Process peak RSS before
SDK import was 23168 KiB; combined process peak 272188 KiB, not isolated
per-arm memory. All paired successful requests had expected required fields.
The SDK automatically injected a usage field, followed a redirect despite
zero configured retries, and accepted semantic mismatches; these are mock
HTTP outcomes, not provider charges or security certification. The direct
fixture rejected all 13 negative controls. The SDK rejected eight negative
cases at the interface, but the redirect already sent a second request.
No claim about real provider inference latency, quotas or SDK vulnerability
in general. Decision: HOLD adoption; retain direct strict wire contract;
SDK candidate only behind independent raw transport/identity/accounting
validation. No host dependency, routing or authorization change.

## Build acceleration roadmap: OpenCode remains the agent harness

Decision: reuse existing contextual retrieval, bounded candidate edits, CTO,
PIR and Governor; no competing persistent agent framework. OpenCode supports
child agents with fresh contexts and separately configured permissions; do
not equate a child session to a sandbox or worktree. Official references:
[agents](https://opencode.ai/docs/agents/), [permissions](https://opencode.ai/docs/permissions),
[worktrees](https://git-scm.com/docs/git-worktree),
[ast-grep](https://ast-grep.github.io/), [Cargo cache](https://doc.rust-lang.org/cargo/reference/build-cache.html),
[Nextest resource groups](https://nexte.st/docs/configuration/test-groups/),
[BuildKit cache](https://docs.docker.com/build/cache/optimize/),
[GitHub cache trust](https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching),
[Actionlint](https://github.com/rhysd/actionlint).

Read-only inventory: `sccache`, `cargo-nextest`, `ast-grep`, `rg`, and
`actionlint` not on Windows PATH (not proof absent elsewhere). Existing
`.github/workflows/build-llama-artifact.yml` and `ci-bootc.yml` have registry
cache settings; `scripts/validate.py` already invokes Actionlint when
available. Do not duplicate these features or install tools blindly.

| Priority / atomic ticket | Existing integration point | Verification before promotion |
|---|---|---|
| BLD-01: exact dependency navigation | `scripts/eaa_context.py`, `scripts/eaa_retrieval_bench.py` | Git-pinned named symbols, explicit dependencies and full policy/verifier retained; compare held-out capsules; no silent truncation |
| BLD-02: offline task manifest | `tools/ai_forge/queue.py`, CTO review pack, PIR | Immutable revision, task ID, allowed files, dependency IDs, test command, model/provider policy and evidence IDs. Reject overlap, stale identity and protected paths |
| BLD-03: isolated online work lanes | OpenCode worktrees, strict provider/quota adapters | Synthetic conflict and budget fixtures first; separate authority/credentials per lane; no parallel live dispatch until authorized and trusted coordination verified |
| BLD-04: tool acceleration pilot | `scripts/local-ci.ps1`, `scripts/local-ci.sh`, `scripts/validate.py` | Pinned official binaries; isolated matched cache/test trials; preserve doctests and platform-specific checks; no shared writable cache across trust boundaries |
| BLD-05: build evidence | existing GitHub cache, candidate OCI and VM pipeline | Capture cache hit/miss, artifact hashes, timings, skips; Linux boot and rollback evidence remain separate |

Suggested online start after gates: two independent hosted tasks, one
integrator/reviewer, no shared writable checkout. CPU-only scout, at most
one GPU model and bounded deterministic verification on the laptop. Respect
existing 13500 MiB RAM, 5300/4800 MiB VRAM ceilings. Never infer complete
active-job inventory from process observations. Include free/local/paid policy,
explicit no-charge rules and quota freshness; no hidden fallback. Do not
allow untrusted agent output to execute actions or override deterministic tests.

Measure in the existing PIR contract (`docs/operations/performance-registry.md`):
matched task/revision, actual model identity, context tokens, p50/p95 total time,
queue/rework/verification, sampled resource peaks, verified first-pass/recovered
success, cache state, cost and missing-data reasons. Proposed promotion is
at least 10% faster time per verified delivery, no quality/security/cost
regression, and independent approval. No measured claim yet. Stage BLD-01
and BLD-02 as offline candidates; keep live dispatch, OS release and automatic
recovery HOLD (readiness 38/100; AWAITING_HUMAN).

Post-run verification: the first full Windows CI failed on the strict Python
file inventory (ignored owned benchmark staging script had a .py suffix)
and one Windows Job Object inventory fixture returned unknown. Preserved
the script bytes as `benchmark.py.txt` (SHA256
`66d52c76089e48450fd74ebf09c2e908e1b2379ddefacff29177d854055869d3`);
no receipt or payload changes. Inventory regression then passed, and the
Windows job-tree fixture passed five consecutive targeted runs. Treat the
initial transient job inventory failure as evidence of imperfect stability,
not a proven repair. Full CI revalidation required.

Second full CI reproduced the job inventory failure: an extra PID appeared
while the fixed child was still blocked. Bounded native diagnostic of the
owned Job Object identified `conhost.exe`, not the intended Python grandchild.
Change the fixed fixture parent and grandchild to `DETACHED_PROCESS` rather
than `CREATE_NO_WINDOW` (no job breakaway flag, explicit pipes, strict member
checks unchanged). [Microsoft process creation flags](https://learn.microsoft.com/en-us/windows/win32/procthread/process-creation-flags).
All 31 native/mocked Windows fixture tests passed in five consecutive module
runs (155 total). This is fixture stability evidence only; not a new trusted
Windows or Linux execution boundary.

## BLD-01: pinned lexical dependency navigation (offline, 2026-12-29)

Reuse `scripts/eaa_context.py`: opt-in `--expand-candidates` nominates same-file
module-level definitions transitively from lexical loaded names. This is not
Python binding analysis: imports, assignments, shadowing, attributes and dynamic
calls remain unresolved. Keep explicit seeds, full policy and verifier, exact
Git source and provenance. Reject ambiguous definitions, overlapping spans and
more than 16 symbols; over-budget complete capsules are HOLD, never truncated.
No inference or dispatch. Dependency completeness and verified quality remain
unknown. Default explicit retrieval is unchanged.

Reproduce `python -B -m scripts.eaa_retrieval_bench --revision <full-commit>
--dependency-navigation`. Seed the first symbol from each fixed historical
manual selection; the manual list is a reference, not complete ground truth.
Base fixture revision `fc780c289401db3185c137741a1faf4222381fbd`:

| Ticket | Manual token estimate | Candidate estimate | Missing reference definitions | Result |
|---|---:|---:|---:|---|
| L-15 | 7018 | 7586 | 0 | HOLD |
| L-109 | 4901 | 4700 | 1 | HOLD |
| L-112 | 5887 | 5436 | 2 | HOLD |
| L-114 | 6867 | 4220 | 4 | HOLD |
| L-124 | 9626 | 10339 | 0 | HOLD |
| L-129 | 5903 | 5935 | 0 | HOLD |

Six cases HOLD; three missing manual symbols, three covered reference names
but did not fit or did not reduce the full capsule. No token-efficiency or
model-quality claim. Scout candidates only; explicit required-symbol manifests
remain necessary. 28 Git commands across the cached comparison. Timing is a
single warm candidate observation, not a paired latency benchmark. Local JSON
receipt `tools/ai_forge/state/model-comparison/bld01-dependency-navigation-20261229.json`.
PIR: `retrieval.context`, `retrieval.query`, `verify.command`; actual tokenizer,
verified model success and full task timings unmeasured.

### BLD-04 inventory: existing Windows compiler tools

Verified Visual Studio Build Tools 2026 (18.12.12412.261), installed MSVC x64
14.52.37025, CMake workload and Windows SDK 26100 via vswhere. A scoped x64
VsDevCmd shell located cl/link, CMake 4.3.1-msvc1, Ninja 1.13.2, MSBuild
18.12.3.55912. Rust 1.100.1 host x86_64-pc-windows-msvc; Cargo 1.100.1. Not on
ordinary PATH; use scoped developer environment, not global environment edits.
No new install, compiled performance, real native worker build or Linux OS
evidence. Consider pinned CMake/Ninja incremental build pilot after task
manifest; keep Linux-specific enforcement and boot testing isolated.
[Microsoft build-tools documentation](https://learn.microsoft.com/en-us/cpp/build/building-on-the-command-line).

## BLD-02: explicit pinned task manifest (offline, 2026-12-29)

Use `python -B -m scripts.eaa_task_manifest <manifest.json>`. Schema 1:
`revision` is the exact current commit; `tasks` contains 1-8 entries with
`ticket_id`, `required_symbols`, `depends_on`, and `evidence_ids`. Read
the existing task and verifier from the pinned queue, never accept replacements
from a manifest. Reject duplicate IDs/JSON keys, missing or cyclic dependencies,
unsafe/protected targets, overlapping file ownership, missing symbols and stale
revision. Explicit `--historical` permits historical analysis only. Exact
policy and verifier remain in the hashed capsule. Evidence IDs are references,
not verified evidence; all decisions remain HOLD, including estimated fits.
No provider credentials, network dispatch, or changes to the execution path.

At revision `5223a34c420c25435f5518302ed66ff864c27c18`, all six predeclared
manual reference selections were recovered exactly. Full input budget estimate
5632 (8192 context less 2048 completion and 512 harness). Measurements:

| Ticket | Estimated compact tokens | Estimate | Next scoped action |
|---|---:|---|---|
| L-15 | 7018 | Over | Single oversized function; design a smaller objective and verifier |
| L-109 | 4901 | Fits | Offline candidate only; independent dependency review |
| L-112 | 5887 | Over | Individual symbol estimates 4159-5297; independently scope subtasks |
| L-114 | 6867 | Over | Individual estimates 4188-5449; security-sensitive tasks stay gated |
| L-124 | 9626 | Over | Single oversized main; design bounded helper-level tasks |
| L-129 | 5903 | Over | RouterExpert alone 5832; scope methods separately; gateway helper 3885 |

These are character-based token estimates, not measured tokenizer counts or
coding success. Split diagnostics retain all declared scope and never silently
trim the prompt or declare an independent task. Smaller synthetic tasks on
different files verify manifest ordering and estimated fit; no evidence of
real model quality. Receipt: `tools/ai_forge/state/model-comparison/bld02-explicit-manifest-20261229.json`.
PIR: retrieval.context, retrieval.query, verify.command. Actual tokenizer usage,
model quality, independent dependency completeness and delivery time unmeasured.

## BLD-03: isolated hosted work-lane simulation (offline)

`scripts/eaa_lanes.py` composes the pinned task manifest and the existing
`provider_advice.plan_free_first` simulator, with two independent hosted
candidate lanes at most. Each lane carries an exact scope, verifier, capsule
hash, explicit input/output bounds (including tools and reasoning overhead),
and a stable proposed worktree slot. Task dependencies wait for a new
integrated revision; conflicting file ownership and stale revisions fail.
Catalog must establish tool support. All required provider quota windows
are checked conjunctively and shared pools are debited within one simulation;
no paid/local fallback inside these hosted lanes. No credentials or source
are sent, no worktree is created, no quota/resource is reserved, and all
decisions remain HOLD. Caller-supplied catalog, scope and quota claims are
not authoritative.

Run `python -B -m unittest scripts.test_eaa_lanes scripts.test_eaa_task_manifest
tools.ai_forge.tests.test_provider_advice`. Disposable Git fixtures establish
two distinct logical slots, shared request/token exhaustion, quota freshness,
cost/capability gates, dependency deferral, identity and overlap rejection,
and the two-lane limit. Before live use: independently verify actual roots,
branch ownership, OS ACLs, isolated credentials, trusted quota observations,
tokenizer bounds, tool approval/containment, launch/reconcile/cleanup,
resource reservations, and one independent integration review. A Git
worktree alone is not a security sandbox. No production dispatch.
PIR: task.route, retrieval.context, verify.command. Actual overhead, agent
runtime, token/cost and verified delivery quality remain unmeasured.

### BLD-03b: disposable Git candidate boundaries

`scripts/eaa_lane_review.py` checks at most two exact candidate commits with
one parent equal to the current pinned manifest revision. Require exactly one
owned regular file modified with unchanged file type/mode, independent declared
function-body scope, exact bytes outside that body, unchanged AST signature
and surrounding definitions, bounded edit envelope and syntax validation.
No patch apply, merge, verifier invocation or authority. Real disposable
Git worktrees in tests produce fixed synthetic commits and reject edits to
other files, symbols, signature, policy, oversized edit and stale/duplicate
commits. This tests Git patch scope, not process or credential isolation.
Run `python -B -m unittest scripts.test_eaa_lane_review scripts.test_eaa_lanes
scripts.test_eaa_edit`. PIR: verify.command, retrieval.context, task.route.
Actual model delivery and trusted worktree ownership evidence remain absent.

### BLD-03c: paired parallel fixed-edit measurement and shared wire quota

`python -B -m scripts.test_eaa_parallel` measures three alternating paired
serial/parallel trials with two fixed synthetic edits in disposable Git
worktrees. Both proposals pass the existing scope reviewer and an independent
AST literal assertion; no generated source or ticket verifier is executed.
Median pair wall time: serial 2.155 s, parallel 2.020 s (1.067x, 6.3% lower).
All six pairs passed both assertions; observed worker interval overlap was
176-191 ms in all three parallel trials. Setup/cleanup and model inference
are excluded; this is a small fixture result, not production throughput or
host/process/credential isolation. Receipt: `tools/ai_forge/state/model-comparison/bld03c-parallel-fixture-20261229.json`.

`provider_wire.prepare_two_fixtures` first checks the existing closed synthetic
request, then debits all required quota dimensions once in the existing
batch simulator. Two independently prepared requests must not reuse one unit
of remaining quota. With 0/1/2 remaining in either request window, precisely
0/1/2 fixture bodies are produced. Responses independently reject 429/402,
redirects, wrong models and nonzero cost. Identical OK challenge bodies do
not establish worker identity or task association. All results remain HOLD;
no HTTP, authorization, fallback or real quota reservation.

Independent review: OpenRouter's previous account receipt lacks fresh
minute reset and provider-attested scope, Pollinations lacks verified free
entitlement, and endpoint price/add-on/data-policy evidence is incomplete.
For host isolation, plan an independently authorized, offline two-worker
fixture with distinct OS identities, private roots and cgroups, synthetic
credential markers, negative cross-lane access tests, independent cleanup
and fail-closed crash reconciliation. Git scope is not an OS sandbox.
PIR: task.route, verify.command. Actual provider usage, live dispatch,
inference time, host isolation and verified model coding remain unmeasured.

### BLD-03d: native OpenCode profiles and gated dual-worker fixture

OpenCode v2.6.7 native CLI is available on the workstation. The installed
CLI's `debug config` identified this project configuration and `debug agents`
listed active built-ins, without inference. `opencode.json` now stages the
disabled `aios-eaa-coordinator`, `aios-eaa-lane-a`, and `aios-eaa-lane-b`
profiles. The coordinator may only request the two named subagents; each
child has an independent deny-all tool policy and a one-step bound. The
profiles remain disabled, with no inherited model selection permitted for
future admission. Existing Build/Plan settings are unchanged. Static tests
check the candidate rules; native agent listing confirms no staged agent is
available. This is not a permission enforcement or child-launch receipt.
See OpenCode [agents](https://opencode.ai/docs/agents/) and
[permissions](https://opencode.ai/docs/permissions/). Agent permissions
are not an OS sandbox, nor do they constrain automatic provider billing.

`tools/ai_forge/tests/test_eaa_lane_isolation.py` stages a fixed offline
two-worker native Linux fixture reusing the existing strict disposable QEMU
guest guard, plus a separate opt-in. The test proposes distinct UID/GID,
private roots, two 64 MiB/4-PID cgroups, blocked startup before placement,
fixed read/write and cross-lane DAC/IPC negative controls, independent
termination and observed cleanup. Windows tests verify no files/worker
launch when opt-in or guest evidence is absent. Native test is skipped on
the workstation; it requires separately authorized isolated VM execution.
No live model or OpenCode invocation, credential access, network access,
or actual shared resource admission; crash reconciliation remains pending.

Read-only quota review at `d839a52`: zero providers meet complete fresh
free entitlement; refreshing public metadata or the fixed OpenRouter key
GET cannot prove all shared request/token resets and price/policy axes.
Keep profiles inactive until actual isolation, controller-pinned quota,
model identity, egress and trusted admission are established. No paid
fallback, production dispatch, promotion or OS build. PIR: task.route,
verify.sandbox, verify.command. Actual agent model speed, token use and
quality not measured.

### BLD-03e: two-worker isolation evidence and shared crash candidate

The separately authorized native Linux run pinned to `b0a1061` passed
4/4 tests: distinct UID/GID and cgroups, eight denied protected accesses
per worker, simultaneous independent results and independent cleanup.
QEMU exited 0, base and seed hashes unchanged; guest test 0.058 s,
VM 164.391 s including offline boot, 157 host samples, peak RAM
8795.15625 MiB and VRAM 323 MiB (external). Local evidence receipt
`pir-eaa-two-lane-b0a1061.json`, SHA-256
`bbbca9c0153897ea7d0b7540ebccd55308e62cabec44ce3914e5f973b8981a88`.
Fixed synthetic Python processes only; not native OpenCode or model evidence.

The next separate-opt-in fixture extends this with two owner-bound 64 MiB
synthetic reservations in an existing private managed-job store. It tests
third-request HOLD, exact identities/tokens, abrupt broker death with both
workers alive, stale socket refusal, restart to UNCERTAIN, new requests
HOLD, and retention after independent reap of each worker. The broker has
its own root-only directory. The old two-worker opt-in cannot invoke the
crash variant. Windows unit tests exercise the guard and simulated store
reconciliation; native crash execution remains pending separate approval.
No production changes to the store or controller, and no dispatch authority.

Review results: [OpenRouter limits](https://openrouter.ai/docs/api_reference/limits)
do not provide live free-tier RPM before dispatch; repeat key GET cannot
establish full entitlement. [Groq limits](https://console.groq.com/docs/rate-limits)
and [billing](https://console.groq.com/docs/billing-faqs) suggest checking the
actual account tier, project/organization scope and model-specific remaining
and reset values, not inferring from a catalog. Gemini [rate limits](https://aistudio.google.com/docs/rate-limits)
are project scoped, with daily reset at Pacific midnight; account free status
and live remaining/reset values remain unproven. No authenticated inference.

Native OpenCode assurance is a separate test: fully offline actual ACP
runtime, deterministic local synthetic endpoint, exact model/request caps
at the wire, verified native child IDs/depth and rejected forbidden tools,
no external network or hidden fallback. Native child sessions alone do
not create separate OS identities; use separately contained processes when
actual isolation is required. ACP parent usage excludes child sessions;
count all calls in the independent wire ledger ([ACP](https://opencode.ai/docs/cli/acp/)).
Keep live routes disabled. PIR verify.sandbox, verify.command, task.route;
model speed, quality and real quota capacity remain unmeasured.

### BLD-03e isolated crash receipt and BLD-03f ACP contract staging

Authorized native Linux crash fixture at c2e2a8bd75b14723d095138830c68c5c76febce2:
6 tests passed, 1 intentionally skipped; 16 access denials across two
fixed workers, 128 MiB retained in two UNCERTAIN reservations after broker
restart and independent worker reap. New requests HOLD. QEMU exit zero,
owned exit confirmed; base and seed hashes unchanged. 156 host samples,
peak 11021.234375 MiB RAM and 362 MiB VRAM (external), wall 163.094 s
including offline boot. Receipt `pir-eaa-two-lane-crash-c2e2a8b.json`,
SHA-256 `a9f41c4bbd2f744de947e91c6edd8a4cabf6d588db5c018362ab0eb1a40115e8`.
No actual OpenCode execution, dispatch or release authority.

Staged media-independent ACP initialization contract in
`tools/ai_forge/tests/test_eaa_opencode_native.py`: exact two fixed requests,
bounded newline-delimited frames, protocol/model/role pins and fail-closed
unexpected frames. Synthetic fixtures always HOLD; a native capture is still
required to validate the actual response shape and notifications. No runtime
download, start, prompt, or provider call from this module. The official
Linux x64 baseline package @opencode/cli-linux-x64-baseline 2.6.7 is about
271 MB unpacked; current 1.44 MiB seed cannot carry it. Plan a larger
read-only pinned seed preserving the two-disk guard, independently bounded
non-root ACP process and no outbound model request for initialization.
Do not treat npm integrity metadata as a code signature.

Groq connection recheck: OpenCode lists stored and environment credentials
without revealing them. Exact official GET /openai/v1/models with the existing
environment credential returned HTTP 403 (non-JSON); no generation attempted.
After user sign-in, the console confirms the Free plan and configured
organization limits inherited by the default project. Local credentials do
not match the selected account key mask. Delayed usage is not live remaining
quota or reset evidence; model entitlement of the API key remains unproven.
Private account observation stored separately in the ignored performance registry.
Grok (xAI) is a different provider.
No paid fallback or automatic retry; retain HOLD. Primary sources:
https://console.groq.com/docs/models and https://console.groq.com/docs/rate-limits.
PIR: verify.command, verify.sandbox, task.route; latency/quality of native
OpenCode and live models not measured.

### BLD-03g: parallel fixture preparation, quota gate and paired measurements

Independent tracks staged: pinned official OpenCode Linux x64 baseline
2.6.7 archive (129175642 bytes, SHA-512 matches registry integrity; extracted
ELF member independently hashed from archive, 271288496 bytes, SHA-256
`e92f7128630d206bd32ae5a8e9adfed106b1c97082ffdc591e742ae6a396d34f`).
No signature or publisher runtime attestation. `scripts/eaa_opencode_seed.py`
streams bounded FAT16 CIDATA with three fixed files, verifies exact package
and executable, never runs installation or native code. Native mount/boot
requires separate authorization and evidence.

The separate guest-only controller in `tools/ai_forge/tests/test_eaa_opencode_guest.py`
uses the existing disposable Linux guard and a third opt-in for one pinned
non-root ACP initialize request, bounded cgroup and pipe capture. No session
creation, prompt, credentials, hosted request, real agent or model dispatch.
A native capture can refute the staged protocol assumptions; incomplete
identity or cleanup remains HOLD. No production trust claim.

Groq: replacement stored in OpenCode; catalog GET returns 403 Cloudflare
access block, no inference. Three observed free text-model IDs now require
explicit RPM, RPD, TPM and TPD bindings; known headers alone cannot count as
complete coverage. Unsupported split quota and unknown models HOLD. No free
cloud route has proven current complete quota/entitlement, so hybrid planning
remains on HOLD. No paid fallback.

`tools/ai_forge/bench_parallel.py` compares supplied matched sequential and
parallel run receipts with exact task/input/verifier hashes, successful
verification, monotonic interval overlap, token and cost counts, and sampled
whole-host telemetry within unchanged ceilings. Missing or unmatched evidence
HOLD; supplied data is not authenticated and comparability is not promotion.
No observed native agent speedup yet.

Next: one separately approved native initialization-only guest; then review
actual protocol frames before session/new and deterministic mock-wire tests.
Separately prepare a held-out local Qwen choice or scoped expression FIM
probe, not a retry of rejected coding tasks. Pairing requires an untrusted
planner proposal reconciled to pinned task manifest and independently authored
verifier; no live planner call before quota/egress/admission.
PIR: verify.sandbox, verify.command, task.route, task.execution, model.tokens,
host.ram/host.vram. Real agent speed, tokens, quality, and cost UNMEASURED.

### BLD-03h: first offline native initialization (failed)

At 3ec6825 the guest guard and package extraction succeeded, but the native
post-capture identity/live-process/sole-cgroup check failed after 2.181 s.
The controller did not retain the failing axis or captured bytes; root cause
is unconfirmed. The offline VM ended after 166.609 s with sampled peaks
11767.93 MiB RAM and 439 MiB VRAM (external); base and seed hashes unchanged.
Host wrapper exit confirmed, no native success receipt or application session.
Next isolated test must preserve independent observations and bounded
diagnostic output while retaining all existing gates. No model or provider
request, promotion, or dispatch evidence.

Deferred after local execution readiness: agent-first numbered engineering
atlas (logical IDs rather than directory renames), reuse CTO/PIR, C4-style
map, read-only MCP navigation and timed DAG smoke checks. Research references:
https://c4model.com/diagrams, https://backstage.io/docs/features/software-catalog/system-model/,
https://opentelemetry.io/docs/specs/semconv/cicd/,
https://modelcontextprotocol.io/specification/2025-11-25/server/resources,
https://doc.rust-lang.org/cargo/reference/timings.html. No implementation yet.

### BLD-03i: native ACP response observed; process inventory still HOLD

At b47d9c7 the authorized diagnostic retry returned one real ACP v1
initialize response (571 bytes, exact `agentInfo.name=OpenCode`, version
2.6.7; stderr empty). The prior synthetic lower-case name was incorrect.
The direct worker identity matched and it was alive; two cgroup process
IDs were observed instead of the required one. Additional process identity
and parentage remain unknown. No OOM or PID-limit events; guest cgroup peak
169.52 MiB. Guest exit 1; host VM exit and unchanged base/seed confirmed,
165.312 s VM duration, 159 samples, peak RAM 11643.94 MiB and VRAM 439 MiB
(external). Captured response validates against the exact corrected parser;
this is not a successful native isolation or session test.

The next diagnostic collects stable birth identity, parent PID, executable
basename/device/inode and no-new-privileges for unexpected cgroup members.
Missing or changed observations remain unknown. Do not admit additional
processes solely from an executable name, child PID or one sample. Existing
sole-membership, cleanup, isolation and resource checks stay unchanged.
Neither session/new nor a model/provider request was attempted. Re-run only
with specific authorization; no live dispatch or release evidence.
PIR: verify.sandbox, verify.command, host.ram, host.vram; no model performance.

### BLD-03j: bounded native two-process initialization fixture

At e1e4884 the authorized retry captured OpenCode 2.6.7 ACP v1 again.
The direct worker PID 646 and child PID 653 had verified same UID/GID;
child birth ticks 16133, parent PID 646, executable basename `opencode`,
no-new-privileges 1, device 64769, inode 16238. This is observational
provenance, not proof of executable equality or a complete lifecycle.
The sole-process guard still rejected the run (guest exit 1), no OOM or
PID-limit events; guest peak 174964736 bytes, guest test 2.181 s, host
165.875 s, 160 samples, RAM 11455.29 MiB/VRAM 95 MiB external. Base/seed
unchanged, owned VM exit confirmed. Local receipt SHA256
`8da86d03ca6646f622db3f510603c4b44bd18ce2d464a6399879cfe5c97d46f8`.

The fixture now requires exactly the observed direct two-member shape,
with the root and child matching the device/inode of the pre-hashed
root-owned executable, restricted credentials, no-new-privileges,
correct parentage and stable identities across two observations. Pin
both observed processes using Linux pidfds, retain the original
cgroup placement/kill, empty inventory and removal checks, and require
exit notifications from both pidfds before a success receipt. Unknown
or extra processes still fail closed. PID-limit and memory-limit events
must be zero, including final counters and peak checked after cgroup
emptying and before removal. This applies only to the disposable offline initialize
fixture; snapshots are not full continuous process-tree attestation.
No session creation, model/provider request, authorization or release.
PIR: verify.sandbox, verify.command, host.ram, host.vram; fresh Linux
run required for runtime evidence.

### BLD-03k: offline native session setup candidate (parallel preparation)

The separately authorized 933230f initialize VM passed the pinned two-member
process-tree/exit checks. Guest ACP initialization 1.085 s, guest test 2.120 s;
host 166.047 s, sampled peak RAM 11275.60 MiB / VRAM 95 MiB external;
guest cgroup peak 175783936 bytes. The host receipt parser initially failed on
a verbosity prefix; replay of the retained evidence with the corrected exact
prefix passed without another guest. This is initialize only, not a session or
permission enforcement receipt.

The next candidate uses a distinct, mutually exclusive session opt-in, an
empty disposable directory, native V2 provider/agent/policy configuration,
and one fixed initialize followed by one fixed session/new only after exact
initial identity and pinned process/resource verification. Only the single
fixture model and primary agent may appear. The corrected validator accepts
only the observed default effort selector (no selection) and at most one exact
command metadata notification (init/review/goal/automation/compact); none are
invoked. No prompt, user credentials,
production configuration, MCP, or hosted requests. The same 25-second guest
deadline, cgroup limits and final cleanup remain. Private HOME/XDG directories
are not kernel-enforced filesystem write confinement; the disposable offline
VM is the isolation boundary for this no-prompt setup fixture. No arbitrary
filesystem or permission enforcement claim.

Independent parallel review (no execution): a future mock-wire permission
fixture needs a positive allowed canary and an equivalent denied canary,
with tools actually exposed (steps >= 2); missing tools alone prove only
filtering. No prompt is authorized here. The next distinct CPU pilot may
use F11 in scripts/eaa_fim.py (four exact typed vectors, AST-only independent
verifier), fixed pinned 1.5B Instruct GGUF, raw expression completion,
512 context / 24 generated tokens / two CPU threads, no GPU/network.
Fresh resource admission and separate authorization are required; prior
failed FIFO/statistics tasks remain closed. No route promotion.

Contract references: https://agentclientprotocol.com/protocol/v1/session-setup,
https://agentclientprotocol.com/protocol/v1/slash-commands,
https://opencode.ai/docs/cli/acp/, https://opencode.ai/docs/providers/,
https://opencode.ai/docs/policies/, https://opencode.ai/docs/agents/.
PIR: verify.sandbox, verify.command, host.ram, host.vram; session, permission,
model latency, tokens and throughput remain unmeasured pending new tests.

### BLD-03k diagnostic: native session contract HOLD

At d7d63ec the separately authorized offline session fixture received a native
session/new response but failed on unexpected configuration options; guest
test exit 1, launcher exit 1. Host duration 173.188 s, 167 samples, peak RAM
11417.90 MiB / VRAM 95 MiB external; unchanged base/seed and owned host exit
confirmed. The diagnostic peak guest cgroup was 317599744 bytes, with two
observed processes; no OOM or PID-limit events in captured counters. No prompt,
model call, permission proof, dispatch or release evidence.

The full captured session bytes (SHA256
db2342767463404773b57ee59d07707493a00decf2ae143c42533cc945055805)
contain the explicit effort option and five command listings. Correction is
strict metadata matching only, not activating a command or weakening policy.
Synthetic regression tests do not establish native session correctness.
A new separately authorized isolated run is required.

PIR: verify.sandbox, verify.command, host.ram, host.vram; session, permission,
model throughput and live dispatch remain unverified.

### BLD-03l: separate Landlock canary candidate

`tools/ai_forge/tests/test_eaa_landlock.py` is a distinct offline guest-only
fixture requiring Landlock ABI >= 3, explicit lifecycle guard and opt-in.
Two DAC-writable baseline directories establish the positive control. A
non-root worker with an exact cgroup limit and no_new_privs then permits
selected write operations inside one directory and checks ten denied operations
outside it, including truncate, rename/link across boundaries and symlink
target write. The parent verifies unchanged canaries, process identity,
resource counters and owned cleanup. This is not complete filesystem,
metadata, read, network or dispatch isolation. Native Linux test pending;
Windows tests exercise static guards only. The session correction and canary
may use one separately authorized offline disposable guest sequentially to
reduce VM boot overhead, never concurrently or with a prompt/model call.
PIR: verify.sandbox, verify.command, host.ram, host.vram.

### BLD-03l: verified offline native session and write canaries

At c6f2688 (checkpoint 113), the separately authorized single 1-GiB, 2-vCPU
offline guest ran both fixtures sequentially and passed both exact receipt
validators. Native session/new completed in 1.977 s with exact model, agent,
effort and inert command metadata; peak guest cgroup 328945664 bytes; two
pinned processes and both pidfd exits verified. Landlock ABI 4 verified two
DAC-positive baselines, one restricted positive, ten denied write operations,
unchanged canaries and owned cleanup; peak guest cgroup 2883584 bytes. Host
168.047 s / 162 samples / peak RAM 11620.91 MiB / VRAM 95 MiB external;
VM exit, unchanged base and seed and both receipts verified. Both tests remain
fixture-only: no model/provider request, prompt, dispatch, or release approval.

The next proof separates native read-tool policy from kernel write scope.
A mock-wire offer-only endpoint must be confined to private loopback in an
offline guest and return one fixed response without any tool call or upstream
request. The tool schema is observed, not guessed; offered tooling alone
is not proof of enforcement. The subsequent paired canaries use the same read
tool against equivalent readable synthetic fixtures, checking native success
and denial independently. A pre-exec write-scope wrapper must have its own
proof pipe and fixed canaries before any synthetic prompt. The next F11 CPU
control is zero-inference: demonstrate retained systemd unit/cgroup final
resource counters and owned cleanup using fixed `/usr/bin/sleep` before a
bounded model run. Missing final evidence remains HOLD. No real execution
permissions change. PIR: verify.sandbox, verify.command, host.ram, host.vram.

### BLD-03m / F11 retention control: native HOLD

At 3e9f2cb (checkpoint 114), the fixed sleep control in a 1-GiB,
2-vCPU offline guest ran for 3.182 s but failed its composite final retained
unit-state check. Exact failing property was not captured. The guest exited
1; the host launcher rejected the missing success receipt. Owned VM exit
confirmed, base/seed unchanged; 164.781 s, 159 samples, peak RAM 10930.89
MiB and VRAM 95 MiB external. No model or external provider calls. Do not
assume RemainAfterExit proves counter retention. A separate controlled
child-reap handshake is staged to observe counters after the fixed sleep
child is reaped, before acknowledging the still-running wrapper. This does
not measure counters after the entire unit exits; missing data remains HOLD. The mock offer-only fixture is staged
separately, without verified native protocol or permission enforcement.
PIR: verify.sandbox, verify.command, host.ram, host.vram.

### BLD-03m / F11 and native offer: two offline controls remain HOLD

At 1ebc2c2 (checkpoint 115), two separately scoped 1-GiB, 2-vCPU
offline guests ran sequentially. F11 test (3.156 s) rejected systemctl
stop exit 5 during cleanup; no success receipt, so earlier handshake and
final counters are not established. The second fixture (1.611 s) rejected
the ACP initialize frame before verifying the mock offer; guest cleanup
marker 0. Both guest and launcher exits were 1, each host QEMU exit 0 with
owned exit confirmed; no QEMU processes remained. Host peaks respectively
10988.81/11773.76 MiB RAM and 95 MiB VRAM external; 160 samples each,
166.000/165.953 s, pinned base and seeds unchanged. No real model or
external provider calls, dispatch or release evidence. Receipts
`pir-eaa-f11-handshake-hold-1ebc2c2.json` and
`pir-eaa-native-offer-hold-1ebc2c2.json` in ignored performance state.
A native retry requires authorization and fresh resource checks; trusted
shared admission is still missing independently of both fixture results.
PIR: verify.sandbox, verify.command, host.ram, host.vram.

Prioritize the actual admission blocker over additional same-strategy canaries:
trusted and complete active-job sources, fresh host telemetry, protected
atomic shared reservations and controller-owned process identity, with
crash reconciliation. Do not equate observed process enumeration or a
consistent fixture store with authoritative host inventory. A successful
offline control would still not authorize local model or hosted dispatch.

### Native ACP initialization diagnostic retention (source-only)

A malformed complete frame can fail inside the bounded capture loop before
its return, so the prior diagnostic lost already-observed stdout/stderr.
An opt-in private failure sink now retains only already-captured bounded
bytes, with the original exception re-raised. The offer fixture emits only
existing hashes, sizes and allowlisted shape/error tags; diagnostic failure
cannot replace the primary error. The cgroup memory.peak diagnostic read is
bounded to 32 bytes and accepts only a uint64 decimal value, else unknown.
Mocked selector/read regression covers real loop rejection and retained
stream hashes; successful capture is unchanged. No native retry, model
request or dispatch. Native offer enforcement and resource evidence remain
HOLD; PIR verify.command deterministic tests only, verify.sandbox, host.ram
and host.vram native component measurements remain UNMEASURED.

### Synthetic deny-only OpenCode wire contract (source-only)

The bounded synthetic responder fixture rejects any nonempty tool offer,
non-none tool choice, parallel tool requests, unexpected history/model,
malformed frames, unbounded completion or repeat request. A separate fixed
adversarial SSE response contains an inert forbidden read request; the
fixture does not execute it or prove the native runtime denies it. The
one-shot ledger records only a body hash and size, bounded output limit,
synthetic usage and explicitly false evidence/dispatch flags. A receipt is
only a snapshot; independently verified shutdown is required for final
request-count evidence. No listener, subprocess, credentials, actual model,
provider request or dispatch was launched. Native deny behavior, fallback,
quota and process/permission enforcement remain HOLD. PIR verify.command:
deterministic fixture tests only; actual hosted inference and native sandbox
measurements remain UNMEASURED.

### Deny-text ACP fixture (source-only)

A separate exclusively opted-in offline fixture reuses the bounded ACP parser,
private config, Landlock proof, pinned process tree, cgroup cleanup and pidfd
exit checks. The fixed mock response is text only, with one request, no offered
tools, no provider and a hard synthetic wire cap of 32 output tokens. Native
initialize/session, offer-only and deny-text modes reject conflicting
authorizations before guest/runtime/socket work. Pure regressions verify
guards, closed configuration and completion/diagnostic parsing. Even a future
native text success only establishes the captured exchange, not effective
adversarial runtime tool denial, subscription quota, live provider/fallback
control, or dispatch authority. No guest launch in these source tests; native
retry requires a fresh pinned seed, separately authorized offline test and
rechecked host resource limits. PIR: verify.command; verify.sandbox, host.ram,
host.vram native execution UNMEASURED.

### Native deny-text canary: initialization HOLD (checkpoint 156)

The separately approved fresh offline VM at `05509f75026d` exited after
166.5 s, with owned wrapper exit confirmed, guest cleanup exit 0, and unchanged
base/seed hashes. Host peak RAM 12,807.29 MiB and VRAM 941 MiB were below
13,500 / 4,800 MiB limits (external display). Independent guest observations
confirmed two CPUs, loopback only, no GPU, read-only seed and local mounts.
Native guest test exit 1: initialization stopped with zero stdout, rc 1,
1,052 stderr bytes (19 lines; SHA-256
`28b2d93d8ffbf0f14a42c2b64ca8a5e8a424d7e941dd3b6c1b3b0233ad1d55ad`),
fixed tags permission_denied/runtime, zero synthetic connections, and no
memory or PID limit events. Observed cgroup peak 70,864,896 bytes. No prompt,
model or provider request completed; no real dispatch authority.

The previous no-prompt session passed without inherited Landlock; the offer
and deny-text fixtures both failed after the pre-exec write scope. The strongest
candidate is a denied startup operation, but the message hash and tags cannot
identify the exact syscall/path. Keep the existing rules, canaries, process
identity and no-new-privileges gates. A new source-only diagnostic classifies
bounded message mentions into fixed errno, operation and path categories;
no raw output or concrete private path is retained. Mentions are not syscall
proof; if inconclusive, a separately pinned and authorized diagnostic-only
observer is required, not a broader write allowance or unrestricted retry.
PIR: verify.sandbox = HOLD, observed host.ram/host.vram as above; hosted
inference, quota and actual model calls remain UNMEASURED.

### Native startup diagnostic: narrower HOLD (checkpoint 157)

One separately authorized offline diagnostic VM at `e474e1907ea3` ran for
167.719 s, exited its owned wrapper, and reported guest cleanup 0; base and
seed hashes were unchanged. Host peak RAM 13,041.87 MiB and VRAM 821 MiB
stayed under 13,500 / 4,800 MiB external-display limits. The guest retained
two CPUs, loopback only, no GPU, read-only seed and local mounts. Test exit
1 occurred during initialize, with zero synthetic connections, empty
stdout, 1,052 stderr bytes (19 lines, SHA-256
`22995ff00ead184831c6ef8fa75e7c9c4a5673c2f8d853d00255f31fb324d891`),
zero memory/PID-limit events and 74,969,088 cgroup peak bytes.
The new diagnostic reported EACCES, Bun virtual filesystem and fixture
executable mentions; no operation was identified. These are message
mentions, not evidence that a specific path was denied. No real model or
provider request, no permission relaxation, no dispatch.

**Parallel next steps, all still candidates:**

- Native startup: Bun documents `BUN_TMPDIR` for temporary materialization
  of embedded native addons ([compiler executables](https://github.com/oven-sh/bun/blob/main/docs/compiler/executables.mdx)).
  Existing fixture already routes TMPDIR into its private writable root.
  A Bun-specific temporary path is a hypothesis, not a confirmed cause.
  Do not create or grant access to the virtual `/$bunfs` path or widen
  Landlock based on the message. Prefer an independently pinned official
  tracer package (absent from the existing guest package manifest);
  verify its provenance and dependencies before staging, with separate
  authorization for any native observer test. Observe initialization only,
  exact retained worker and descendants, with unchanged UID, Landlock,
  canaries, resource limits and isolation. Bound trace time, bytes and
  complete records, emit fixed syscall/errno/path-category counts only,
  reject incomplete/truncated records, and verify tracer/worker cleanup.
  No prompt, listener, provider, injection, broad path allowance or
  performance/security proof from a traced run.
- Local CPU pilot: reconcile the ignored F11 pilot guest with the existing
  tracked READY/DONE/ACK and retained pidfd control protocol. Host receipt
  parsing must require counter_scope, wrapper_acknowledged and
  child_pidfd_exit_verified. Do not remove trusted admission HOLD or
  reinterpret the zero-inference control as model execution permission.
- Hosted route: existing ChatGPT OAuth plus GPT-6 Luna Low is a candidate,
  pending verified app allowance, account binding, credit-spending state,
  effective per-request bounds and no fallback. The existing provider-wire
  and shared-quota contracts should be reused; no provider is authorized.
- Boot latency: a previous 166.5 s run spent approximately 120 s waiting
  for network readiness in the intentionally offline guest. Treat this
  as measured setup overhead, not model latency. A future matched
  disposable-boot experiment may optimize the wait only after confirming
  exact supported offline settings and preserving all independent guards,
  pinned inputs and resource limits.

PIR: verify.sandbox = HOLD; host.ram and host.vram peaks observed as above.
Boot timing is one historical observation; optimized speed, actual model
usage, provider quota and verified task throughput remain UNMEASURED.

## Native attempt readiness (read-only before asking for approval)

Do not request a scoped native test approval until the exact candidate has
passed all safely testable preconditions using the same implementation as
the launch path. Check: clean pinned Git revision, reviewed launcher and
manifest/seed hashes, fresh run directory and absence of old lock/worker
conflicts; direct pinned executable and dependency paths; actual restricted
subprocess environment and cwd (including verified ProgramFiles for this
NVIDIA driver); exact GPU parser/sensor, RAM, available/commit headroom,
display topology, hard VRAM/RAM caps, disk, and bounded timeouts. Review
existing platform fixtures and error ledger first. Preserve failure
receipts and stop on missing, stale or mismatched facts. Read-only readiness
creates no lock, overlay, VM, service, account, model request or reservation
and grants no authorization; revalidate immediately before real launch.
Native-only unknowns remain explicitly identified and require separate
scoped human approval. Do not retry a consumed attempt or loosen a guard.

The 2026-12-30 F11 DATA control stopped at preflight because a restricted
NVML query omitted ProgramFiles. Native read-only A/B proved that adding
only the verified path restored sensor access; no model/VM ran. Treat
this as a readiness-gate failure, not a Linux or model failure.

### F11 native offline DATA/ACK control (passed, model qualification HOLD)

Run `fc69de00cab84e8f881e52f268adf9ec`, source revision
`86bc1b7e5857d030886312e928bb7de0231e2b45`, completed the separately
approved offline no-model control. The retained DATA receipt SHA-256 is
`7622a3a3a5c79cd969d79a4c360530b08fec56cc62e707cde40fddd708ed5e73`;
linked host receipt SHA-256 is
`b205a970d6f10ed901468f93e663cd70bee40016e8fc87fb508bb41080e0bb35`.
The guest verified fixed DATA, retention, child pidfd exit and wrapper ACK;
all memory/PID-limit event counters were zero. Guest control elapsed 3.115 s
and cgroup memory peak was 8,847,360 bytes. The host retained 309 observations,
peak RAM 9,837.902 MiB and VRAM 720 MiB; both owned Jobs were empty, QEMU
and wrapper exited, and elapsed time was 167.375 s. No GPU/NIC/share was
attached to the guest and model invocation count was zero. This is native
fixture evidence, not proof of model fit, protected host admission, complete
active-job inventory, or permission to dispatch. The receipt decision is HOLD.

The run's successful lock remains retained pending independently reviewed,
separately approved no-replace archival; an unexpected run-local literal
`%SystemDrive%` cache directory is retained, not silently deleted. Its writer
is unverified. A root-derived SYSTEMDRIVE environment contract is a future
candidate, not proof of host-write isolation. Historical serial shows the
intentional offline network wait dominated setup; do not attach a NIC or
weaken isolation to improve that time. A future matched offline boot control
must preserve the evidence and security gates. PIR verify.sandbox (native
no-model fixture), host.ram, host.vram: measured above; model inference,
verified coding throughput and native admission remain UNMEASURED/HOLD.

### Local-first agent parity: scoped worker budgets (2026-12-31, offline)

`scripts/local_worker.py` now matches the documented `LocalGatewayBackend`
thinking-suppression behavior for bounded scout/builder JSON passes: each
request sends `reasoning_effort: none`, with one compatibility retry that omits
the field only when an HTTP 400/422 error body mentions `reasoning_effort`.
Unrelated 400s are not retried, so no extra model attempt is added.
`ROLE_CONTEXT_TOKENS` (scout 4096, builder 8192) and `ROLE_MODELS` mirror
`tools/ai_forge/profiles/*-single.json`; `run_worker` rejects unknown roles and
`max_input_tokens + max_output_tokens` above the role context before any POST,
and `--max-output-tokens` is explicit on the CLI. An empty prompt without
`--input-file` fails before endpoint discovery.

New `scripts/test_local_worker.py` covers role/profile parity, payload schema,
line-range chunking, pre-POST rejections, bounded escalation capsules, the
single-resident and forbidden-endpoint guards, reasoning compatibility retry
and loopback response failures. A03 (`2e66bc2`) unified CLI/daemon inference
planning on the same manifest geometry. Neither change dispatches a model,
loads a GPU model, reserves resources, or changes routing authority. Local
model latency/token counts and live provider eligibility remain UNMEASURED;
readiness stays 38/100, release HOLD, approval AWAITING_HUMAN. PIR:
task.route, verify.command; host.ram/host.vram and model.tokens unmeasured.

### A04/A05: AI-OS layer contract and recovery boundaries (2026-12-31, offline)

The ADR-005 eight-layer map now exists as a pure-`std` contract in
`crates/ai-osd-core/src/layers.rs` instead of documentation only. `LayerId`
encodes `L0_firmware_and_boot` through `L7_display_shell_and_apps` with strict
parsing and fixed order; `RecoveryMode` and `RecoveryGate` state each layer's
intended recovery boundary and authority; `LAYER_CONTRACTS` pins anchors to
real repository paths plus the frozen invariant. `render_layers_json()` backs
the new read-only `ai-ctl layers` command and is explicitly
`"advisory_only": true`, `"runtime_enforced": false` and
`"target_linux_evidence": "BLOCKED"`.

Design and limits are recorded in
[the layer contract note](ai-os-layers.md). This adds no service, crate
dependency, RPC method, SDK change, systemd unit, Containerfile change or
routing/approval authority; layer labels do not enforce anything. Tests verify
id/order round-trips, that every anchor exists in the repository, the per-layer
recovery/gate mapping, deterministic advisory JSON and escaping; `ai-ctl` has a
renderer test, and `scripts/smoke-linux.sh` adds a future in-image assertion
(syntax-checked only; executing it remains BLOCKED). L0/L2 disposable-VM
boot/rollback evidence remains future work; no live dispatch, model load, VM or
provider request was performed. PIR: task.route, verify.command; Linux
boot/rollback and model/latency metrics stay UNMEASURED. Readiness stays 38/100,
release HOLD, approval AWAITING_HUMAN.

### A04 follow-on: portable capability contract vectors (2026-12-31, offline)

`crates/ai-osd-core/src/capability.rs` adds a pure-`std`, versioned capability
record and workload-requirement contract that delegates envelope math to the
existing `hardware::compute_profile` instead of duplicating VRAM/RAM policy.
`evaluate_workload` fails closed on unknown versions/fields, incompatible
ISA/backend/model format/quantization, context overflow, mixed unified/discrete
memory accounting, display cap change, GPU on battery, stale/partial or
uncorrelated telemetry, the Tier 0 floor, invalid peaks and duplicate/replayed
worker identity via `AdvisoryIdentityLedger`. `render_fit_json` is explicitly
`"advisory_only": true`, `"runtime_enforced": false`,
`"authorization": "NOT_AUTHORIZATION"` and `"dispatch_allowed": false`.

No dependency, RPC/ABI, CLI or daemon change was made; no hardware was probed,
no device was certified and no work is authorized by a fit result. Nine offline
vectors in `cargo test -p ai-osd-core --locked capability` cover the contract;
L0/L2 Linux-VM boot/rollback remains BLOCKED. PIR: verify.command; host.ram,
host.vram, task.route dispatch and model latency remain UNMEASURED. Readiness
stays 38/100, release HOLD, approval AWAITING_HUMAN.

### Fast-local Forge routing and first boot/recovery slice (offline)

Forge tier overrides now move the model, endpoint and resource metadata
together. Automatic selection respects a supplied VRAM cap, falls back to CPU
when available and returns an unavailable result when neither route fits.
The optimized runner and legacy Forge API honor that unavailable result.
Explicit CPU/GPU API selections use the configured model and endpoint for
the requested role. The default local model IDs match the checked-in
single-model profiles; explicit saved configuration still wins.

PIR `task.route`, `verify.command`: offline Forge regression covers tier
overrides, the VRAM-cap fallback, no backend for an over-cap GPU with CPU
offline, and forced model/endpoint pairing. `model.ttft`, `model.tokens`,
`host.ram` and `host.vram` are unmeasured for this change.

The [L0/L2 integration slice](ai-os-layers.md#first-integration-slice-l0-boot-and-l2-hardware-recovery)
defines evidence for the model-free good boot, hardware probe and bad-boot
rollback on the Bazzite reference. The pre-boot fixture now runs the shipped
first-boot check under the Greenboot script with disposable stand-ins.
Live local and cloud dispatch, candidate builds and target Linux experiments
remain blocked pending separate authorization. Readiness is 38/100,
release HOLD, approval AWAITING_HUMAN.

### Studio readiness sequence

1. Integrate and independently verify the CPU pilot's pre-exec GO handshake,
   exact extracted runtime provenance and strict bounded receipt validation;
   verify retained control evidence, known Windows roots and lock disposition.
2. Finish native Windows protected staging, authenticated controller/peer,
   never-started service lifecycle, actual shared admission, process identity,
   atomic claim consumption and crash recovery evidence. Synthetic contracts
   may not confer authority.
3. Run only a separately authorized bounded offline CPU pilot after all
   admission/containment/resource/identity preconditions. Record independently
   verified correctness, wall time, model/runtime pins, RAM and VRAM. A false
   or missing result holds; never reinterpret the DATA control as inference.
4. Exercise routed bounded coding on matched public/synthetic tasks with real
   account/token constraints where applicable, one controller, one GPU model,
   independent verification and measured outcomes. Offline lane/proposal
   shape tests are preliminary; cloud remains optional and unverified routes
   are excluded.
5. Rehearse the full Studio task-to-review workflow with scoped independent
   candidates and deterministic verification, evidence lineage and clean
   exit/reconciliation. No real release, OS build or deployment until its
   separate gates are satisfied. Native evidence, not task count, decides.

### Owner-supplied architecture acceleration proposal: reconciliation (2026-12-31)

Source: "AI-OS â€” Architecture Acceleration Strategy", user-supplied text,
reported checkpoint 164. The proposed nine responsibility bands map onto the
existing ADR-005 L0-L7 layer contract; they do not imply nine processes or a
new authority plane. Keep Studio separate from the product and Bazzite as the
reference foundation until a measured, reviewed alternative wins.

- A01/A02: use existing layer anchors, ADRs and the research registry. The
  outstanding Gemini Report B comparison remains an explicit evidence gap.
- A03: the reported CLI 144 MiB / daemon 288 MiB discrepancy and battery
  CPU GPU cache mismatch are already addressed in commit `2e66bc2`.
  `format_inference_plan` and `handle_select_inference_plan` both invoke
  `hardware::plan_inference`; the shared manifest-aware 32k Q4 floor is 288
  MiB and the battery CPU GPU reservation is zero. These are estimates, not
  measurements. Retain the shared helper and test parity; do not reimplement.
- A04/A05: `f7be400` and `3373bc7` supply advisory layer/recovery and portable
  capability contracts. `a95aee7` adds model-free preboot checks. Native
  enforcement, boot/rollback and device support are not established.
- A06-A09: keep the existing Studio qualification sequence, followed by
  comparative experiments, reviewed decisions and separately gated product
  integration. Use a dependency-driven queue, not a fixed 40/35/25 allocation;
  parallel read-only/source work and serialize resource-intensive work.
- The 50-70% token reduction, 30-50% cycle-time reduction and 2-3x verified
  throughput are objectives, not achieved results. Report paired verified
  tasks/hour, wall time including rework and verification, actual tokenizer
  counts, costs and hardware peaks. Existing retrieval microbenchmark is
  operation-specific and does not establish those end-to-end goals.

No new runtime permissions, dispatch, foundation replacement or release
approval follows from this proposal. Readiness 38/100; release HOLD;
approval AWAITING_HUMAN.

### Studio qualification source increments (2026-12-31)

The normal sampling actor now returns an immutable genuine request-cutoff and
snapshot pair through `WaitForFreshRequest`; `WaitForFreshLive` retains the
existing canary contract. The pair repeats the existing freshness checks,
retains HOLD and does not claim native evidence. The pure harness covers
cutoff preservation, the equality boundary and rejection paths. A dedicated
stage transport and RAM-only high-controller observation remain required.

`provider_wire.project_cloud_preflight` joins the existing bounded raw catalog,
exact endpoint and account observations for the single pinned OpenRouter
candidate. It reports sorted missing prerequisites, exact freshness, listed
price coverage and request bounds, and an observational daily counter only.
Account scope, reset/pool binding, effective eligibility/cost/privacy and
trusted admission remain unknown; status is always HOLD and dispatch and
coverage are always false. No new provider calls or model authority.

PIR task.route and verify.command only; actual latency, token usage, RAM/VRAM
peaks and native qualification remain unmeasured for these changes.


### Research delta review: next measurable increments (2026-12-31)

The planner reconciliation above remains current; no replacement scheduler or
planner rewrite is proposed. Ranked follow-ups after the canary critical path:

1. **Studio, failure-inclusive benchmark**: retain the strict PASS-only
   comparability gate in `tools/ai_forge/bench_parallel.py`; add a separate
   observational summary counting every assigned episode, including failed
   attempts and rework. Use matched task manifests, rotated cold/warm runs,
   identical independent verification, end-to-end wall time, token/cost and
   resource receipts; report N, median/P95 only where supported, verified
   tasks/hour and critical path. No execution before admission.
2. **Studio, advisory dependency map**: `tools/ai_forge/queue.py` currently
   selects pending tiers without explicit prerequisite metadata; queue prose
   carries dependencies. Validate exact task-ID edges in a reviewed sidecar
   for the qualification subset. Unknown IDs, cycles, failed prerequisites
   and writer conflicts HOLD. Compute deterministic ready waves and critical
   path without adding a dispatch path or competing scheduler.
3. **Product, interface parity**: keep the shared `hardware::plan_inference`
   introduced by 2e66bc2. Add frozen cross-surface serialization cases for
   battery/AC, internal/external, exact manifest revisions, UMA, missing or
   invalid telemetry. Native boot/rollback and hardware enforcement are
   independent gates; no inference, boot, or release claim from pure cases.

All are candidates, not achieved throughput gains or new approvals.

## CI Kaizen: measure, select, and preserve the full gate (2026-12-31)

- Python test suites print the twelve slowest test durations when supported.
  The existing suite selection and check-failure propagation are unchanged.
- Forge's canonical structural check runs before expensive CI or any targeted
  edit-loop verification. The existing strict recursive `*.py` inventory is
  unchanged and still runs during full discovery. Ignored state beneath
  `tools/ai_forge/` is included: do not create executable Python helpers there.
  Keep review-only drafts as clearly labelled non-executable `.patch`, `.md`
  or `.txt` files; do not disguise an executable helper with a text extension
  to evade the check. Promote reusable Python helpers to reviewed tracked
  `scripts/` (or explicitly register a necessary Forge module in the canonical
  inventory), with tests and preserved admission checks. Before placing a new
  file under Forge, check its full relative path and intended type. Never
  broaden the allowlist or exclude ignored directories to clear a failure.
- `python scripts/validate.py --impact-plan` or `scripts/local-ci.ps1
  --impact-plan` emits an advisory JSON plan and runs no tests. Separate
  NUL-delimited cached/unstaged changes and untracked paths are considered;
  unknown, protected, ambiguous paths or Git failures fall back to FULL.
  A deliberately narrow audited allowlist can request targeted validation;
  benchmark DB source changes are FULL, not just its direct unit test.
- Windows always retains Studio and worker checks, including after Python
  full fallback. The Linux shell wrapper does not run npm/worker checks;
  retain its existing CI workflow coverage and record separate checks. Full
  local CI remains required before integration; neither advisory plan nor
  scoped fast result grants execution/admission approval.
- Baseline Python suite durations: 70.120 s and 82.412 s in prior full CI.
  Ideal overlap for these two portions only has floor 82.412 s (1.85x),
  not an observed end-to-end speedup. Evaluate matched tasks under the
  existing RAM ceilings before enabling any concurrency or cache change.
- Windows GitHub CI adds an exact compiler/runner OS/arch/host/lock dependency
  cache (crates.io registry archive and index only; no target binaries or
  credentials). Save only on successful protected main/master pushes. Local
  tests cannot establish actual hosted cache hits or speedups.
- The final Windows wrapper emits COMPLETE only after Studio and worker
  both pass, INCOMPLETE if Studio is skipped, and neither on failure. The
  marker is not a trusted CI receipt: next bind exact tracked input digests,
  final wrapper exit and actual log hash, preserving skipped checks as
  unverified. No approval broadened.

References for the approach: Python unittest durations
(https://docs.python.org/3/library/unittest.html), Microsoft test impact
(https://learn.microsoft.com/en-us/azure/devops/pipelines/test/test-impact-analysis),
Cargo build cache (https://doc.rust-lang.org/stable/cargo/reference/build-cache.html),
Bazel content-addressed caching (https://bazel.build/versions/9.4.0/remote/caching),
SLSA provenance (https://slsa.dev/spec/v1.2/provenance). These are research
references, not verification of local performance.


### Scoped proposal immutable-read reuse (candidate)

The manifest inspector already constructs a bounded `PinnedSnapshot`. Reuse
its validated source and policy bytes in the same proposal preparation call,
instead of opening each exact Git blob a second time. No persistent cache,
caller-supplied snapshot, CI skip, or reuse across requests/commits. A fresh
snapshot is created on each invocation; validated bytes are tied to the exact
commit and repository. Final HEAD validation and independent typed queue row
re-read remain mandatory, as do all finish-time reconstruction and verifier
checks. Existing actual-fixture regression records the exact `ls-tree` call
count (one per source/policy and two for queue) without substituting Git
results. Expected reduction: 12 Git subprocesses per successful prepare (three
immutable paths, four commands per previous repeated read). No elapsed time
improvement claimed until measured on identical fixture inputs.


### Studio system-map source inventory (Python only)

`python -B -m scripts.eaa_context --revision <full-commit> --system-map`
returns a bounded deterministic summary of 17 explicitly reviewed files across
eight common engineering stages (Discover, Plan, Check, Assign, Execute,
Verify, Review, Learn). Add `--map-stage 03 --map-detail` for one exact stage's
metadata, definition spans and unresolved AST call expressions, or use
`--map-path scripts/eaa_context.py --map-detail` for just one exact catalog file.
No arbitrary path or source text is returned. Stage membership is a reviewed classification,
not execution ordering. Each file retains the exact Git revision, blob and
SHA-256; each detailed definition includes a statement line hash and UTF-8 byte
column coordinates. Calls are counted once at their syntax location, including
module/class/default/decorator/lambda contexts, and `lexical_owner_location_id`
is lexical containment, not a runtime caller. Class/async/function definitions
and duplicate names at distinct locations are preserved. No resolved edge is
inferred, even for direct name calls. Definition statement spans exclude
preceding decorators; full file provenance remains exact. Counts may differ
from earlier exploratory pilots that walked each enclosing function separately.

No new runtime, scheduler, provider, test linkage or optimization evidence.
Keep full details local; use compact summary and exact catalog path/stage detail
only when needed, never send the whole index to a model. Exact symbol retrieval
is already available through the separate ticket-scoped context command;
standalone map-symbol selection is a next criterion. Strict source/file/AST,
definition/call/output caps fail rather than returning a partial inventory. The
full summary is capped at 64 KiB; one detailed stage at 512 KiB. Existing pinned
retrieval remains unchanged, with a fresh per-invocation bounded snapshot and
no working-tree fallback. PIR `retrieval.context`, `retrieval.query`; actual
lookup latency, caller/test linkage and token savings remain unmeasured.

### Cross-language source map and reviewed links

Use `--system-map --map-family studio-js|rust|shell-native` for an opt-in
bounded catalog; the Python default is unchanged. For example,
`python -B -m scripts.eaa_context --revision <full-commit> --system-map --map-family studio-js`.
The non-Python catalogs report exact pinned source, reviewed text anchors and
manifest declarations only. Rust conventions are candidates, not a resolved
module graph; shell/native declarations are not launches. No TypeScript parser
or arbitrary command execution is introduced. Use `--map-path` or `--map-stage`
for scoped detail, and keep large reports local. Unknown calls and wiring stay unknown.

`python -B -m scripts.eaa_source_links --revision <full-commit>` checks three
fixed reviewed source/test links against pinned blob hashes and exact line anchors.
A changed blob invalidates its link until independently reviewed; test linkage
is not test execution. Neither tool provides runtime or dispatch evidence.
The compact Studio MCP status route is a separate read-only projection of the
existing status fields, not host admission or a new execution capability.

### Critical-path qualification: protected identity, allowance, coding quality, CI

- **Native validity before approval:** [Microsoft process handles](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getcurrentprocess), [named pipe access checks](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights), and [peer process ID](https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-getnamedpipeserverprocessid) distinguish local pseudo-handles, retained real handles, and peer identity. Compile success does not establish these semantics. Before any owner request verify the exact two-way observation-only pair, matching protocol version, actual handle rights/lifetime, artifact pins, bounded exit and independent provenance. Negative cases include pseudo handles, wrong peer, expired lifetime, stale/reused receipt, incompatible version, and controller self-interference. Stage/consume and terminal custody require separate actual proofs; no claim of protected authority from a source test.
- **Provider/account boundary:** [ChatGPT plan in other apps](https://help.openai.com/en/articles/20001542-using-your-chatgpt-plan-in-other-apps-and-sites), [OpenCode provider setup](https://opencode.ai/docs/providers/) and [model variants](https://opencode.ai/docs/models/) distinguish shared plan allowance, app weekly cap, credit permission and exact configured model/effort. Catalog discovery or 0 balance is not account access or zero-cost proof. Keep app credit usage disabled for included-plan-only trials; establish current app/account scope and actual available allowance, then one purpose-bound, synthetic, bounded pilot with model/effort/usage observations and no hidden request. Unknown means HOLD; no automatic paid route/fallback. Measure useful verified output per total elapsed minute and allowance consumed, not just tokens/s.
- **Fair coding evaluation:** [OpenAI's coding evaluation audit](https://openai.com/index/separating-signal-from-noise-coding-evaluations/), [METR task horizons](https://metr.org/time-horizons/) and [LiveCodeBench](https://arxiv.org/abs/2403.07974) motivate fresh private tasks and independent holdout checks. Use existing matched task runner; same task snapshots, allowed tools/context and verification budget; pin actual model, effort, harness and cold/warm state. Separate short code fixes, test generation and multi-step debugging; measure task pass rate with uncertainty, verified tasks/min, rework, human active time, queue, all tokens/cost, RAM/VRAM, and failures. Avoid rote known public solutions, test overfitting and false negatives via separate independent verifier and refreshed holdouts. Initial synthetic pilot is not the N>=20, two-trial qualification and private project data stays local absent explicit permission.
- **CI:** [Microsoft command-line compiler setup](https://learn.microsoft.com/en-us/cpp/build/building-on-the-command-line/) supports one configured developer shell. [Bazel hermeticity](https://bazel.build/basics/hermeticity) explains why incomplete input identity defeats cache correctness. Trial an explicit opt-in one-shell setup, fresh default, same every compile/test, exact selected tools and observed dependencies, discard on drift/unknown/failure; no output caching or persistent cache. Current matched setup experiment (3 paired runs, two requests each): fresh median 2887.55 ms, frozen median 1522.59 ms, paired median saving 1364.96 ms (47.3%); all 12 observed environments/tool selections matched apart from experiment flags. Fingerprint cost included. No full CI speed claim. Compare integrated CI with identical workload and complete counts; include maintenance and agent coordination cost; default promotion requires measured net benefit and no validity regression. Reserve exact paths/contracts before assignment, dedupe only identical scoped inputs, and keep one full integrated verification.

Source review and small setup experiment only. No new registry, autonomous dispatch, native protected launch or live model request.