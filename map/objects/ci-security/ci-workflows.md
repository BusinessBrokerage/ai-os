# CI & Verification Workflows

- **Identity:** Multi-OS deterministic CI, offline container smoke tests, CodeQL, DeepSource, and Cosign-signed `bootc` OCI publishing.
- **Why this shape:** Keeps PRs fast and read-only on GHCR `:buildcache` (`--target verify`, `outputs: type=cacheonly`), verifies signed `ai-os-llama` digests before reuse, and prevents unverified code from reaching `master`.
- **Shape:**
  - `.github/workflows/ci-bootc.yml`: `test-engine` (Ubuntu), `test-windows` (PowerShell `pre-push.ps1`), PR `verify-bootc` (offline `systemd-analyze verify` + `scripts/smoke-linux.sh`), `master` `build-bootc` (keyless OIDC Cosign sign + `:buildcache` write).
  - `.github/workflows/code-quality.yml`: Clippy (`--features ai-osd/linux-baremetal`), Ruff, ShellCheck, and 5-language CodeQL.
  - `scripts/local-ci.ps1` / `scripts/local-ci.sh`: local parity checks invoked by `.githooks/pre-push`.
- **Connected to:** `llama-artifact.md`, `bootc-image.md`, `disk-builder-bib.md`.
- **If you change this:**
  - **Hits:** Required PR checks, Cosign identity regex alignment with `build-llama-artifact.yml`.
  - **Does not hit:** Runtime binaries unless Dockerfile flags change.
- **Surfaces:** GitHub Actions + DeepSource (`.deepsource.toml`).
- **See:** `.github/workflows/ci-bootc.yml`, `scripts/smoke-linux.sh`.
