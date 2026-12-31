# Studio / OpenCode: agent landing map

Scope: AI-OS Studio engineering factory, not the final AI-OS runtime. This is a navigation map, not a second registry, runtime status feed, permission grant, or release score. Physical folders remain unchanged. `llms.txt` is the canonical short entry point; use the following numbered logical shelves as needed, not as context to load wholesale.

| Shelf | What you need | Existing canonical location |
| --- | --- | --- |
| 01 Orient | Current task, invariants, current revision, failures | `AGENTS.md`, `llms.txt`, `docs/ERROR_LEDGER.md`, `docs/operations/governor-shadow.md`, CTO brief/resume |
| 02 Locate | Exact symbols, pinned source, reviewed wiring | `scripts/eaa_context.py`, `scripts/eaa_source_links.py`, `docs/operations/engineering-acceleration.md` |
| 03 Knowledge | Lessons, source provenance, research, handoffs | `knowledge/README.md`, `knowledge/packs.manifest.json`, `knowledge/lessons.jsonl`, `docs/operations/knowledge-transfer.md`, `docs/research/source-packet-template.md` |
| 04 OpenCode | Harness profiles, commands and model/provider contracts | `opencode.json`, `.opencode/commands/`, `workstation/opencode/opencode.json` (different workstation template), `tools/ai_forge/provider_advice.py`, `provider_quota.py`, `provider_wire.py` |
| 05 Assign | Small task package, independent review, resource admission | `tasks/queue.json`, `scripts/eaa_task_manifest.py`, `scripts/eaa_lanes.py`, `scripts/eaa_lane_review.py`, `scripts/eaa_studio_proposal.py` |
| 06 Verify | Contract tests, actual evidence, CI | `scripts/validate.py`, `scripts/local-ci.ps1`, `scripts/local-ci.sh`, `tools/ai_forge/tests/`, `docs/operations/audit-evidence-index.md` |
| 07 Measure | Speed, token/cost attribution, observed versus unknown | `docs/operations/performance-registry.md`, `studio/performance-registry.js`, compact MCP status, local change attribution/event receipts |

## Start here (read-only)

- `python -B tools/ai-forge.py cto brief "<task>"` and `python -B tools/ai-forge.py cto resume`; `cto verify` checks local Git/policy state only.
- `python -B -m scripts.eaa_context --revision <full-commit> --system-map` (use family/path/symbol selectors for small exact slices). Unresolved lexical call hints are not verified wiring; inspect direct source and tests when needed.
- `python -B tools/ai-forge.py cto cloud-preflight` only projects local bounded observations. It never authenticates, refreshes quota or invokes a model.
- `python -B scripts/validate.py --impact-plan` for affected test planning; deterministic targeted checks first, mandatory full CI before integration. No cached security/approval evidence.

## OpenCode integration: evidence and next gates

| Step | Evidence at checkpoint 185 (source changes later must be reviewed) | Next |
| --- | --- | --- |
| Desktop/catalog | Windows OpenCode 2.6.6 local listener; authenticated native `opencode models` listed `openai/gpt-6.2-sol` and `openai/gpt-6.3-astra`; unauthenticated direct API returned 401. This is discovery, not model invocation or quota proof. | Use CLI-authenticated metadata only; let owner configure secrets in app `/connect`. Never log raw auth/catalog response. |
| Candidate agents | `opencode.json` contains disabled primary coordinator and two disabled bounded subagent profiles. `scripts/test_eaa_opencode_profiles.py` verifies inactive settings and deny-all lane policies. | Keep these disabled until trusted admission; no `--auto`, no default-agent bypass. |
| Seed | `scripts/eaa_opencode_seed.py`, `scripts/test_eaa_opencode_seed.py` pin Linux guest runtime (2.6.7); distinct from installed Windows version. Hash pin is not publisher-signature proof. | Verify exact source/dependencies and exclusive seed outputs. |
| ACP control | `tools/ai_forge/tests/test_eaa_opencode_native.py` pure wire contracts; `test_eaa_opencode_guest.py` opt-in native initialize/session. Historical initialize/session passed checkpoint 113, without Landlock attached or prompt. | Revalidate exact current fixture and retained containment, not historical success. |
| Tool isolation | `test_eaa_opencode_mock_wire.py`, `test_eaa_opencode_offer_guest.py`, `test_eaa_opencode_deny_wire.py`, `test_eaa_opencode_deny_guest.py` provide pure offer/deny wire checks. Historical native denied startup at checkpoints 156/157: EACCES, Bun virtual filesystem mention, zero mock connections. Exact syscall cause unknown. | Pin provenance-verified diagnostic tracer/dependencies in disposable offline seed; strictly bounded read-only diagnostics under existing protections, separately authorized. Do not relax Landlock or retry blindly. |
| Actual model work | Provider metadata and profile declarations are not eligibility. `provider_advice.py`, `provider_quota.py`, `provider_wire.py` and `cto cloud-preflight` project evidence only. | Exact model/adapter, account free entitlement or approved spending, quota/pool/reset, privacy, purpose-bound egress, trusted admission and actual bounded verified task. |

Historical evidence is in `docs/operations/engineering-acceleration.md` BLD-03 and `docs/ERROR_LEDGER.md`; native account/service/lease prerequisites remain in `docs/operations/governor-shadow.md`. The Studio route remains HOLD. No candidate activation, native launch or provider dispatch is authorized by this map. Use separate exact permission for protected execution. No physical renaming, credential movement, alternate scheduler, or proprietary repo upload.

## Known blockers and cheap checks (advisory; never skip actual evidence)

| Historical failure | Focused existing check / prevention |
| --- | --- |
| L057 reserved ports | `python -B -m unittest tools.ai_forge.tests.test_cto.TestCTO.test_workstation_opencode_ports_do_not_collide_with_reserved_ports` |
| L095-L098 ACP identity, process tree, session schema | `python -B -m unittest tools.ai_forge.tests.test_eaa_opencode_guest.NativeControllerTests tools.ai_forge.tests.test_eaa_opencode_native.AcpContractTests` |
| L102/L123 loss of bounded malformed initialization diagnostics | `python -B -m unittest tools.ai_forge.tests.test_eaa_opencode_offer_guest.OfferControllerTests.test_actual_capture_rejection_retains_only_bounded_diagnostic tools.ai_forge.tests.test_eaa_opencode_offer_guest.OfferControllerTests.test_initialize_failure_diagnostic_is_bounded_and_never_licenses_retry tools.ai_forge.tests.test_eaa_opencode_offer_guest.OfferControllerTests.test_peak_diagnostic_is_bounded_and_unknown_is_not_zero` |
| L116/L132 NVIDIA restricted environment | Existing controller pure harness checks OS-derived ProgramFiles and exact allowlist; not live NVML proof. |
| L135 local model context mismatch | `python -B -m unittest scripts.test_local_worker.LocalWorkerContractTests.test_role_models_and_context_match_single_model_profiles scripts.test_local_worker.LocalWorkerContractTests.test_oversize_and_budget_rejections_send_no_request` |

Source review candidate gaps (not verified fixes): enforce pinned per-attempt context budget including appended retry hints and system framing, check returned model identity instead of requested alias, reconcile runbook 12K startup claim with pinned GPU 8K role. For local models, no direct default LM Studio port bypass; one GPU model, exact CPU/GPU profile plus trusted admission; offline no-model control does not establish coding quality.

## Optimization and learning

- Stable prefix and exact source retrieval: measure useful retrieval (code-to-test, trace-to-code, edit ripple, no-context abstention), cached/uncached usage, wall time and verified outcomes; do not infer token savings from response bytes. Review [ContextBench](https://arxiv.org/abs/2602.05892), [cache-aware context study](https://arxiv.org/abs/2611.22238).
- Measure actual critical path with fixed stage intervals and queue/review time, not agent count; [OpenTelemetry traces](https://opentelemetry.io/docs/specs/otel/trace/data-model/). Use [DORA fast feedback](https://dora.dev/capabilities/continuous-integration/) and [resource-aware test grouping](https://nexte.st/docs/configuration/test-groups/) as patterns. Full CI at checkpoint 185 took 178.8s; Python script and Forge suites took 167.1s, so investigate repeated fixture/setup time before adopting [sccache](https://github.com/mozilla/sccache) or a new build system. Only local disposable developer-artifact cache experiments after input/output parity, never cached native safety receipts or secrets.
- Register each task, exact source revision, agent origin and claimed versus observed model ID, actual token/cache/price provenance, timing, retries/rework, result and independent verification; unknowns stay null. Keep knowledge in existing ledgers; product-runtime ideas go separately to `docs/research/AI-OS-RUNTIME-RESEARCH-INDEX.md`. No automatic fact or skills promotion from unverified model output.


## Behavioral quality controls (AI Psychiatry reference; candidate, not installed)

Treat agent-control skills as versioned, untrusted candidate guidance under ADR-007, not new authority. The installed Dot plugin can select a relevant control; that does not establish integration with OpenCode, Forge or the OS. Use the existing CTO brief, Forge runs/learning signals, independent CI and performance registry rather than another scheduler or a second learning store.

| Observable condition | Cheapest intervention | Proof before credit |
| --- | --- | --- |
| Proposal exists but candidate was not applied | Keep proposal unverified; do not test original bytes as candidate | Candidate revision/diff identity and independent verifier receipt |
| Same failure signature with unchanged inputs | Stop identical retry; retrieve prior lesson and prerequisite | Changed source, environment or verified strategy, not another agent report |
| Controller or reviewer repeats requests without new evidence | Collapse duplicate review; require a concrete remaining requirement and owner | New evidence or an explicit real blocker |
| Context or token budget exceeded | Decompose or retrieve only necessary source; never silently truncate invariants | Exact tokenizer/contract where available; conservative estimate otherwise |
| Multiple workers claim same work | One owner per scope, independent reviews and one integrator | Verified artifact/revision, not process count |

Controls operate on observed events with task/attempt IDs, input revision, candidate hash, action/result, elapsed time, token usage (nullable), failure signature and evidence ID. Choose at most one applicable intervention per task state; no repeated treatment without changed evidence. A failed gate does not grant authorization or modify deployment, provider, or native admission policy. Scope the first pilot to one deterministic regression; compare matched held-out tasks with/without controls by verified tasks/hour, repeated error count, false positives/blocks, tokens and review overhead. Keep controls only if measured net benefit and no correctness or safety regression. No speculative multi-agent or runtime claims.

## Native startup diagnostic prerequisites (candidate only, 2026-12-31)

The Linux isolated OpenCode 2.6.7 initialization failure has not been localized to a syscall. Ubuntu Noble amd64 base `release-20261211`, kernel 6.8.0-155-generic, image digest `998917f30f02a11770923b651ee0b8526b54096b375981b4b3d1fbf232e59b60`; prior manifest identifies libc6 2.39-0ubuntu8.13 and no strace/libunwind8. Candidate packages: [strace 6.8-0ubuntu2](https://packages.ubuntu.com/noble/strace), [libunwind8 1.6.2-3build1](https://packages.ubuntu.com/noble/libs/libunwind8). Before staging: verify exact signed snapshot/InRelease and archive keyring independently, package/index digests and sizes, ELF dependencies, closed seed and exact offline fixture. See [Ubuntu archive verification](https://documentation.ubuntu.com/security/software-integrity/archive-verification/) and [snapshot](https://snapshot.ubuntu.com/). No tracer installation or native launch has occurred. Proposed diagnostic retains only bounded syscall/errno/category evidence; preserve existing kernel and isolation constraints, do not change Yama or assume Linux 6.15 Landlock audit features on 6.8. Separately authorize the reviewed native diagnostic after these prerequisites. Neither source findings nor package provenance authorize model dispatch.

Retained evidence from both deny-text runs (05509f75026d/e474e1907ea3): fixture archive and serial hashes match their receipts; base and seed hashes unchanged; extraction receipt pins 271,288,496-byte OpenCode ELF SHA-256 `e92f7128630d206bd32ae5a8e9adfed106b1c97082ffdc591e742ae6a396d34f`. Archived launcher sources have private TMPDIR but no BUN_TMPDIR marker; actual child environment not captured. Mount checks preserved filesystem/device identity but discarded option flags, so execution permissions on private TMP and /tmp are unknown. [Bun executable docs](https://github.com/oven-sh/bun/blob/main/docs/compiler/executables.mdx) identify native-addon extraction and BUN_TMPDIR; [tagged OpenCode build](https://github.com/anomalyco/opencode/blob/v2.6.7/packages/cli/script/build.ts) embeds native dependencies, but declared Bun version is not embedded binary provenance. Next diagnostic should collect exact read-only mount flags, closed environment and identity first, before any ACP launch, and trace only if needed. No scope/NoExec relaxation. Official Ubuntu [archive fingerprint](https://wiki.ubuntu.com/SecurityTeam/FAQ) F6ECB3762474EDA9D21B7022871920D1991BC93C and fixed candidate snapshot `20261211T120000Z`; this timestamp is a chosen reproducible reference, not proof of base build timestamp. Signed metadata and exact package hash/size remain to be checked.
