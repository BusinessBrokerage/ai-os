---
name: aios-containerfile
description: >-
  Use this skill when modifying os/Containerfile, tools/ai_forge/layers.py,
  .containerignore, .dockerignore, systemd/tmpfiles definitions, or
  scripts/smoke-linux.sh for AI-OS bootc image builds.
---

# AI-OS Containerfile & bootc Smoke Verification

## Canonical Source & Rendering
- Never hand-edit `os/Containerfile` directly. Update `tools/ai_forge/layers.py`, then render LF-only output:
  ```bash
  python3 scripts/validate.py --render > os/Containerfile
  ```
- Verify drift and COPY rules:
  ```bash
  python3 -B scripts/validate.py --preflight
  ```
- Keep slowest build layers first and preserve GHCR `:buildcache` and workflow caching intact in `.github/workflows/ci-bootc.yml`.

## Build Context Exclusions
- Never allow Product B or workspace-only directories (`studio/`, `tools/`, `cloud/`, `.agents/`) inside `os/Containerfile` or the container build context.
- Keep `.containerignore` and `.dockerignore` byte-identical (`diff -u .containerignore .dockerignore` must be empty).

## Pre-Boot Smoke Checks (`scripts/smoke-linux.sh`)
- `ai-osd` requires mode `0700` on `breaker_state_dir(runtime_dir)`. Any temporary `--runtime-dir` fixture in `scripts/smoke-linux.sh` must use `install -d -m 0700` and `chmod 0700` (see L158/L159; avoid `mkdir -p -m`, which triggers ShellCheck `SC2174`).
- Verify shell edits with:
  ```bash
  bash -n scripts/smoke-linux.sh
  shellcheck scripts/smoke-linux.sh
  python3 -m unittest tools/ai_forge/tests/test_preboot_gates.py -v
  ```
- Confirm `test-windows` and `test-engine` both pass before expecting `Build and smoke-test unpublished bootc image` to run in `ci-bootc.yml`.
