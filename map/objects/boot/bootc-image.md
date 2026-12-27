# Bootc Image (`tools/ai_forge/layers.py` -> `os/Containerfile`)

- **Identity:** Immutable `bootc` OCI image definition based on `ghcr.io/ublue-os/bazzite-nvidia-open:stable`, rendered from `tools/ai_forge/layers.py`.
- **Why this shape:** Single Python generator prevents manual Containerfile drift and enforces Product B (`studio/`, `tools/`) exclusion at build validation time.
- **Shape:**
  - `tools/ai_forge/layers.py:119` (`render_containerfile`) generates 4 stages: `rust-builder` (`os/Containerfile:6`), `llama-builder` (`os/Containerfile:19`), `os-final` (`os/Containerfile:43`), offline `verify` (`os/Containerfile:131`).
  - `tmpfiles.d` written at `tools/ai_forge/layers.py:262` / `os/Containerfile:116` (includes `0700` `memory`/`kv-cache`, `0750` `skills/candidates`/`snapshots`, `0755` `projects`, `/run/ai-os`).
  - `systemctl enable` at `os/Containerfile:118` enables AI-OS units + `greenboot-healthcheck.service` + condition-gated `sshd.service`.
  - Full `systemd-analyze verify` covers all 11 shipped units (`os/Containerfile:135`).
- **Connected to:** `llama-artifact.md` (stage override), `first-boot-and-greenboot.md`, `scripts/validate.py`.
- **If you change this:**
  - **Hits:** Regenerate `os/Containerfile` via `python scripts/validate.py --render` (LF-only), `tools/ai_forge/tests/test_layers.py`, `tools/ai_forge/tests/test_preboot_gates.py`, `benchmarks/test_bench_matrix.py`.
  - **Does not hit:** `studio/` (Product B excluded by `.dockerignore`).
- **Surfaces:** Read by `ci-bootc.yml`, `scripts/validate.py`, `studio/os-readiness.js`.
- **See:** `tools/ai_forge/layers.py`, `os/Containerfile`.
