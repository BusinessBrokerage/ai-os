# System Map Context — Walking, Shards & External Consumers

This map describes `BusinessBrokerage/ai-os` as of commit `88c1fbc` (`feat/unify-ai-os-v3` baseline). Source files remain the single source of truth; cards cite them and never duplicate specs.

## How to Walk (Cold Agent, <= 2 Hops)

1. Open [AGENTS.md](AGENTS.md) to pick the domain cluster and check Keep-Out exclusions.
2. Open the cluster `_index.md` or [effects/CONTEXT.md](effects/CONTEXT.md), then at most one object card.
3. Follow the card's `See` path straight to source code.

## Audit Shard Mapping (`scripts/audit_pack.py`)

Shards are **strictly pairwise disjoint** (zero file overlap across workers) and share an identical static prompt-cache prefix:

| Shard | Domain | Map Cluster |
| :--- | :--- | :--- |
| `00_MASTER_SKELETON.md` | Shared prefix + RPC/unit/COPY/workflow skeleton + active lessons + `effects/CONTEXT.md` | All |
| `01_shard_os_boot_delivery.md` | `os/**`, `tools/ai_forge/layers.py`, `layers.manifest.json`, `build-{iso,llama-artifact}.yml` | `objects/boot/` |
| `02_shard_rust_daemon_security.md` | `crates/ai-osd/src/*.rs` + core security/RPC/intent/sandbox/hardware (`#[cfg(test)]` stripped) | `objects/engine/` |
| `03_shard_hw_cli_sdk_hud.md` | `crates/{ai-hw-probe,ai-ctl,ai-osd-pilot,libaios}/src/*.rs`, `sdk/`, `benchmarks/`, `hud/` shell | `objects/engine/` |
| `04_shard_ci_supplychain_plan.md` | `ci-bootc.yml`, `code-quality.yml`, `scripts/*`, `Dockerfile.builder`, `Justfile`, `docs/ROADMAP.md`, `ARCHITECTURE.md`, ADRs | `objects/ci-security/` |
| `05_shard_studio_forge_control.md` | `studio/{server,bridge-contract,github-oauth}.js`, `tools/studio_mcp.py`, core `tools/ai_forge/` policy/backends/ledger | `objects/studio/` |

## External Consumers Pointing INTO This Repo

- **GitHub Actions & Cosign OIDC:** `.github/workflows/ci-bootc.yml` verifies `build-llama-artifact.yml` digests via exact OIDC identity regex (`refs/(heads/(main|master)|tags/v)`).
- **GHCR Registry:** `ghcr.io/businessbrokerage/ai-os:buildcache`, `:canary`, and `-llama:<sha12>-sm86`.
- **DeepSource:** `.deepsource.toml` scans `Docker`, `JavaScript`, `Python`, `Rust`, `Shell`.
- **Git Pre-Push Hook:** `.githooks/pre-push` invokes `scripts/local-ci.ps1` / `scripts/local-ci.sh` before any push.
- **Local Workstation Hub:** `G:\GameDevAI` and `tools/studio_mcp.py` target Studio `:3000` (loopback allowlist `:3000`/`:8795`).
