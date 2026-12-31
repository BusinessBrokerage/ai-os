# ADR-007: Agent Skills Standard & NVIDIA Verified Skill Governance

- **Status:** Accepted (Phase 1 & 2 Contract + Deterministic Verifier implemented on `feat/skill-governance-nvidia`; OS image wiring deferred until post-PR #5)
- **Date:** 2026-12-28
- **Baseline:** branch `feat/mvp-stack-phase1` at `de66dc7` (stacked on `feat/unify-ai-os-v3` at `2920050`)
- **Related:** [ADR-002](002-hardware-and-model-matrix.md), [ADR-003](003-taint-security-and-sandbox.md), [ADR-005](005-enterprise-os-reference-architecture.md), [ADR-006](006-zero-submission-cloud-overflow-and-telemetry.md), [skill-manifest.schema.json](../../os/presets/skill-manifest.schema.json), [verify_skill_candidate.py](../../scripts/verify_skill_candidate.py)

## Context

Live inspection of the official NVIDIA Agentic Tools catalog (`build.nvidia.com/agentic-tools/skills?filters=domain%3Adomain_ai_and_machine_learning`) and backing repository (`https://github.com/NVIDIA/skills`, `4,644` stars, dual-licensed `Apache-2.0` for code and `CC-BY-4.0` for documentation/skills) found:

- **Catalog scale:** `270` AI & Machine Learning skills out of `551` total skills, plus `5` NVIDIA Verified Plugins.
- **Portable standard:** Every skill adheres to the `agentskills.io` layout (`SKILL.md` with YAML frontmatter plus optional `references/`, `scripts/`, `evals/evals.json`, and `BENCHMARK.md`), and plugins follow `agent-plugins.org`.
- **Cryptographic provenance:** Every published skill ships with `skill-card.md` (governance metadata), a Tier-3 evaluation dataset, and a detached Open Model Signing signature (`skill.oms.sig`) verifiable against `nv-agent-root-cert.pem` via `model_signing verify certificate`.
- **Supply-chain caveat:** `NVIDIA/skills` carries an *External Materials* notice and roughly 85% of the AI/ML catalog targets datacenter clusters (Slurm/Kubernetes/multi-GPU) or unrelated verticals (BioNeMo, MONAI, TAO, Megatron-Core, DOCA).

AI-OS v3.0 already defines `/var/lib/ai-os/skills/`, `/var/lib/ai-os/skills/candidates/<slug>`, and `IntentVerb::PromoteSkill` gated by `PeerAttestation` ([ADR-003](003-taint-security-and-sandbox.md)). Standardizing that pipeline on `agentskills.io` plus dual-gate OMS verification strengthens supply-chain trust without adding bloat to the immutable `bootc` OS image.

## Decision

### 1. Standardize `/var/lib/ai-os/skills/` on `agentskills.io` + `skill-card.md`

Every candidate skill under `/var/lib/ai-os/skills/candidates/<slug>` and promoted entry registered in `/var/lib/ai-os/skills/registry.json` (validated against [skill-manifest.schema.json](../../os/presets/skill-manifest.schema.json)) must provide:

- `SKILL.md` with valid YAML frontmatter containing `name` (exact match to directory slug matching `^[a-z0-9][a-z0-9_-]{0,63}$`) and non-empty `description`.
- `skill-card.md` documenting at minimum `Description`, `Owner`, `License`, and `Requirements`.
- Optional `references/`, `scripts/`, and `evals/evals.json` (zero symlinks escaping the skill directory).

### 2. Defense-in-Depth Dual-Gate Promotion Trust Policy

All external and local skills are treated as **untrusted data** until verified. Promotion via `IntentVerb::PromoteSkill` enforces **zero auto-promotion**, even for cryptographically signed upstream skills:

1. **Deterministic static & security gate (`scripts/verify_skill_candidate.py`):** Validates `SKILL.md` frontmatter and slug match, `skill-card.md` required governance sections, symlink-escape prevention, hardcoded secret scanning, airgap network prohibition (`requires_network == false` when `ai-os-airgap.service` is active), and optional offline `skillevaluator` Tier-1 linting.
2. **Source-specific cryptographic & sandbox gate:**
   - `source_origin == "nvidia_verified"`: **MUST** pass detached OMS signature verification (`skill.oms.sig` verified against a pinned `nv-agent-root-cert.pem` via `model_signing verify certificate ... --ignore_unsigned_files`), **PLUS** an unsigned-executable/importable completeness check verifying that every script, library, or executable file (`.py`, `.sh`, `.bash`, `.ps1`, `.js`, `.mjs`, `.cjs`, `.ts`, `.exe`, `.bat`, `.cmd`, `.so`, `.dll`, `.dylib`, or POSIX executable bit) appears in the signed Sigstore/DSSE OMS bundle (`subject` or `predicate.resources`; opaque/non-JSON bundles fail closed if any executable/importable file is present), **AND** explicit local human approval (`PeerAttestation`, rejecting bots, models, `auto`, and self-approval) **AND** deterministic 64-hex `sha256_tree` digest pinning.
   - `source_origin == "local_custom"`: **MUST** pass the static gate, isolated OverlayFS + Landlock V5 dry-run evidence, explicit local human approval, and deterministic `sha256_tree` digest pinning.

### 3. Curated NVIDIA Skill Allowlist & Exclusions

| Tier | Skills | Runtime / Hardware Constraint |
| :--- | :--- | :--- |
| **Tier 1 — Governance & Dev/QA** | `skillevaluator`, `skill-card-generator`, `ethos-*`, `data-designer`, `nemotron-policy-generator` | Offline/dev-host tooling; `Apache-2.0` / `CC-BY-4.0`. Never bundled inside `bootc` OS image. |
| **Tier 2 — Product B Local RAG / Stage-2 Lab** | `nemo-retriever` (`26.8.1` local LanceDB mode), `edge-llm-*` (`TensorRT Edge-LLM`), `modelopt-quant-recipe-search`, `nim-benchmark` (`aiperf`), `compute-sanitizer-diagnose-cuda-bugs`, `nsight-port-cpu-to-gpu` | `nemo-retriever[local]` runs **CPU-only or post-GPU-yield** feeding Product B (`studio/`) LanceDB indexes. `edge-llm-*` is lab-only until `<2s` gaming yield and `5,300`/`4,800 MB` VRAM caps are proven against static `llama-server`. |
| **Reference / Windows Dev-Host Only** | `nemo-relay-*`, `nemoclaw-user-guide`, `nvidia-app`, `g-assist-mcp-skill` | Do **not** replace pure-`std` `ai-osd`, Landlock V5, or OverlayFS on Bazzite Linux. |
| **Explicitly Excluded (~85% of catalog)** | `TAO Toolkit`, `NeMo MBridge`, `BioNeMo`, `MONAI`/Medical AI, `Megatron-Core`, `DOCA`, `NVSHMEM`, `Run:ai`, `Earth2Studio`, `PhysicsNeMo`, `DeepStream`, `VSS` | Multi-GPU, Slurm/K8s, hosted NIM, or unrelated vertical workloads outside the 6 GB RTX 3060 MVP envelope. |

### 4. Hardware & Image Boundary

- `os/Containerfile` and `benchmarks/models.manifest.json` remain completely untouched in Phase 1 and Phase 2.
- `nemo-retriever[local]` and `TensorRT Edge-LLM` must **never** run concurrently on GPU with `ai-gpu-router.service` (`llama-server`).

## Consequences

- Upgrades AI-OS's `/var/lib/ai-os/skills/` governance pipeline to the industry `agentskills.io` + OMS cryptographic verification standard while preserving local human sovereignty (`IntentVerb::PromoteSkill`).
- Eliminates datacenter bloat and keeps the `bootc` OS image minimal.
- Provides a pure-stdlib, CI-verifiable candidate gate ([verify_skill_candidate.py](../../scripts/verify_skill_candidate.py)) ready to wire into `ai-osd` and Studio after PR #5 merges.
