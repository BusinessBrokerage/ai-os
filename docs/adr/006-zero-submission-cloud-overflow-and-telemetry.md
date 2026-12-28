# ADR-006: Zero-Submission MVP Stack, Cloud Overflow & Telemetry Boundary

- **Status:** Accepted (Phase 1 Architecture Lock — Phase 2 implementation pending human review)
- **Date:** 2026-12-28
- **Baseline:** branch `feat/unify-ai-os-v3` at `2920050` (draft PR #5, **5/5 DeepSource**, **5/5 CodeQL**, `test-engine`, `test-windows`, `Clippy/Ruff/ShellCheck` PASS)
- **Related:** [ADR-001](001-kernel-and-os-base.md), [ADR-002](002-hardware-and-model-matrix.md), [ADR-003](003-taint-security-and-sandbox.md), [ADR-005](005-enterprise-os-reference-architecture.md), [ADR-007](007-agent-skills-standard-and-nvidia-skill-governance.md), [models.manifest.json](../../benchmarks/models.manifest.json), [challengers.json](../../benchmarks/challengers.json)

## Context

An external "Zero-Submission 8-Vendor MVP Stack" proposal evaluated free-tier infrastructure, local multimodal models, CPU offload engines, vector stores, edge hosting, cloud overflow, and telemetry for AI-OS v3.0. Fact-checking every layer against live 2026 specifications, licenses, and AI-OS v3.0 hardware laws (RTX 3060 Laptop 6,144 MB GDDR6, `5,300 MB` internal / `4,800 MB` external VRAM caps, `13,500 MB` host RAM ceiling, `<2s` gaming yield to `0 MB` AI VRAM) caught six critical mismatches:

1. **Gemma 4 E4B (Q4_K_M) OOMs a 6 GB GPU:** Despite Apache 2.0 licensing and native text/vision/audio support, Per-Layer Embeddings (PLE) push `Gemma 4 E4B-it (Q4_K_M)` to `~5.0–5.34 GB` on disk (`~6.3–8.0 GB` VRAM with 8K context and multimodal projectors), violating both `4,800 MB` and `5,300 MB` caps. Only `Gemma 4 E2B-it (Q4_K_M)` (`~3.1–3.4 GB` disk) fits full-GPU multimodal; `E4B` requires PLE offloaded to CPU RAM.
2. **Red Hat RamaLama (`MIT`, not Apache 2.0) duplicates our audited runtime:** Wrapping `llama.cpp` in a multi-GB Python/CUDA container adds bloat and disrupts `ai-hw-probe`, `ExecCondition=`, `ai-core.slice`, `ai-os-airgap.nft`, and the verified `<2s` gaming VRAM yield path.
3. **Intel OpenVINO GenAI (`Apache 2.0`) adds `~50–150 MB+` redundant footprint:** The reference i7-11800H has no NPU; keeping `llama-server` CPU (`nomic-embed-text-v1.5`) + `sherpa-onnx` (`0 MB` GPU VRAM) preserves full AMD/Intel portability with a smaller footprint.
4. **Cloudflare Workers + R2 cannot host multi-GB `bootc` OCI images cleanly:** Workers cap request uploads (`100–500 MiB`) and custom R2 registries break keyless Cosign OCI referrers. Keep `ghcr.io` + keyless Cosign OIDC (`$0` public) for OS images; restrict R2 Free (`10 GB`, zero egress) to signed model/adapter manifests, auth, and overflow routing.
5. **GroqCloud Free limits are organization-wide (`100 RPD` / `200K TPD`):** Sufficient for solo development and closed alpha (1–3 users), not multi-user public beta. Pair with unlimited BYOK immediately, then Azure AI Foundry credits (`$1K–$150K`) when scaling.
6. **Helicone Free is `10,000 req/mo`, not `100K req/mo`:** PostHog Cloud Free already includes `100,000` free AI Observability events/month alongside `1M` analytics, `1M` feature flags, and `100K` errors. Dropping Helicone removes a proxy hop and yields 10x more free LLM telemetry.

## Decision

Lock the reconciled **6-Vendor Zero-Submission MVP Stack** without modifying `os/Containerfile`, `os/Containerfile.llama`, or `benchmarks/models.manifest.json`:

| Layer | Reconciled Choice | Free Tier / License | Role & Guardrail |
| :--- | :--- | :--- | :--- |
| **1. OS Runtime** | Static CUDA `llama-server` (`sm_86`) + `ai-osd` / `ai-hw-probe` | `$0` (MIT / Apache 2.0) | Preserves `ExecCondition=`, `ai-core.slice`, `ai-os-airgap.nft`, and `<2s` gaming yield. Rejects RamaLama container bloat. |
| **2. Local GPU Models** | `Qwen3.5-4B-Q4_K_M` / `9B-UD-IQ3_XXS` baseline + opt-in challengers (`Gemma 4 E2B-it`, `Gemma 4 E4B-it` **PLE-CPU only**, `Nemotron-3-Nano-4B`) | `$0` (Apache 2.0 / NVIDIA Open Model License) | Strictly 1 resident GPU model under `5,300`/`4,800 MB` VRAM caps. Full-GPU `E4B` is prohibited. |
| **3. CPU Offload** | `llama-server` CPU (`nomic-embed-text-v1.5`, `350 MB` RAM) + `sherpa-onnx` (`moonshine-v2` + optional NVIDIA `parakeet-tdt-0.6b-v3-int8`) | `$0` (MIT / Apache 2.0 / CC-BY-4.0) | `0 MB` GPU VRAM, AMD+Intel portable. Rejects OpenVINO GenAI. |
| **4. Local Vector DB** | `sqlite-vec + FTS5` in lean Rust `ai-osd`; optional `@lancedb/lancedb` (+ optional `nemo-retriever` `26.8.1` local ingestion) exclusively in **Product B (`studio/`)** | `$0` (Apache 2.0) | Keeps Rust daemon minimal while enabling zero-copy disk-backed RAG for large Studio knowledge packs. `nemo-retriever[local]` runs CPU-only or post-GPU-yield. |
| **5. OCI & Edge Control Plane** | `ghcr.io` + keyless Cosign OIDC (`bootc` OS images) + **Cloudflare Workers + R2 Free** (`100K req/day`, `10 GB` R2) | `$0` (upgradeable to CF Startups credits later) | OS images stay on `ghcr.io`. `cloud/worker/` hosts manifests, auth, and overflow routing; excluded from `bootc` OS image via `.dockerignore`/`.containerignore`. |
| **6. Cloud Overflow** | Single opt-in OpenAI-compatible client: **GroqCloud Free** (`gpt-oss-120b` / `qwen3.8-27b`) + **BYOK** -> future **Azure AI Foundry credits** | `$0` (`100 RPD` alpha; BYOK unlimited; `$1K–$150K` credits later) | Default **OFF** (`AIOS_CLOUD_OVERFLOW_OPT_IN=0`). Fail-closed when `ai-os-airgap.service` is active or `IntentGate` reports `TAINT_SECRET_READ`. |
| **7. Telemetry & Analytics** | **PostHog Cloud Free ONLY** (`1M` analytics + `1M` flags + `100K` AI obs + `100K` errors/mo) | `$0` (MIT / Free Cloud) | Consolidates Helicone into PostHog. Default **OFF** (`AIOS_TELEMETRY_OPT_IN=0`). Airgap-blocked. Zero prompts, responses, file paths, or PII. |

### Sovereign Security & Privacy Invariants

- **Opt-in by default:** Both `AIOS_CLOUD_OVERFLOW_OPT_IN` and `AIOS_TELEMETRY_OPT_IN` default to `0` (OFF).
- **Airgap fail-closed:** When `ai-os-airgap.service` is active, outbound cloud overflow and telemetry calls must fail before initiating any network socket.
- **Taint gating:** When `IntentGate` carries `TAINT_SECRET_READ`, outbound cloud overflow requests must fail closed to prevent secret exfiltration.
- **Data minimization:** PostHog payloads are restricted to coarse operational metrics (`oom_event`, `vram_yield_ms`, token counts, latency histograms, error codes, feature flags) — never prompts, completions, file contents, absolute paths, or user PII.

### Challenger Tracking

All unpinned challenger models live in [benchmarks/challengers.json](../../benchmarks/challengers.json) with `"replaces_production_manifest": false` and `"sha256": "PENDING_STAGE1_LOCAL_PIN"`. Production hashes and scenario definitions in [benchmarks/models.manifest.json](../../benchmarks/models.manifest.json) remain untouched until live RTX 3060 Stage 1 benchmarks pass.

## Phase 2 Scope (Locked for Next Review)

1. **`cloud/worker/`** (excluded from `bootc` OS image): Cloudflare Worker + `wrangler.toml` exposing `GET /v1/manifests/models.json` (R2, zero egress) and `POST /v1/overflow/chat/completions` (Groq / Azure / BYOK passthrough, anonymized PostHog AI Observability metrics, `429` backoff).
2. **`studio/` opt-in controls & fail-closed tests:** Overflow toggle (`off` default), airgap + `TAINT_SECRET_READ` enforcement, PostHog payload scrubbing verification in `studio/tests/studio.test.mjs`, and optional `@lancedb/lancedb` Studio RAG adapter (optionally fed by offline `nemo-retriever` `26.8.1` CLI local LanceDB ingestion, `Apache-2.0`, CPU-only or post-GPU-yield to preserve the 1-resident-GPU-model / `5,300`/`4,800 MB` VRAM caps; see [ADR-007](007-agent-skills-standard-and-nvidia-skill-governance.md)).
3. **Stage 1 live RTX 3060 comparison:** Benchmark `Qwen3.5-4B` vs `Gemma 4 E2B-it` vs `Gemma 4 E4B-it (PLE-CPU)` vs `Nemotron-3-Nano-4B` under `5,300`/`4,800 MB` caps and pin verified SHA-256 hashes before any promotion into `models.manifest.json`.

## Consequences

- Keeps PR #5 (`feat/unify-ai-os-v3`) completely clean and unbloatable for final audit and Real Product Test #1.
- Consolidates 8 proposed vendors down to 6 while preserving 10x more free LLM telemetry and zero container/yield regressions.
- Establishes clear security, privacy, and benchmark promotion gates before writing any cloud or telemetry code in Phase 2.

### Local egress controls

- Studio overflow, PostHog, discovery, and online model search, and Forge discovery and research polling, consult `org.aios.Engine.GetEgressPolicy` on the local daemon socket for each outbound request. Clients generate a new nonce and accept its matching response for at most one second. Missing context, taint, and airgap all block the request.
- Consent is an explicit boolean per purpose in `/var/lib/ai-os/security/egress_policy.json`, a private regular file (mode `0600`) in the daemon's private state directory. Schema v1 accepts `version: 1`, `airgap_active`, `overflow_opt_in`, `telemetry_opt_in`, `discovery_opt_in`, and `huggingface_opt_in`. Missing flags default off; missing or invalid policy defaults to airgapped. Studio's existing environment opt-ins are additional switches.
- `airgap_active: false` in the policy requires a known inactive airgap service and no `/run/ai-os/airgap.state` marker. The loader's marker persists until reboot because stopping the service does not remove its nftables rules.
- Studio forwards an overflow request only with an `X-AIOS-Consent` credential. The Worker verifies its signature, scope, expiry, replay and quota. Studio can suppress Worker telemetry even when that credential permits it.
