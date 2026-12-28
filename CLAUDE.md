# CLAUDE.md — AI-OS v3.0 Agent Entry Point

Read the single source of truth before making edits or running reviews:
- [AGENTS.md](AGENTS.md) — 4-tier local-first ladder, verification rules, and monorepo guardrails.
- [llms.txt](llms.txt) — hard hardware, VRAM/RAM, taint, signing, and surface invariants plus `KEY_PATHS`.
- [docs/ERROR_LEDGER.md](docs/ERROR_LEDGER.md) — known failures; do not repeat solved bugs.

Zero-token CLI onboarding:
- Builders: `python tools/ai-forge.py cto brief "<your task>"` and `python tools/ai-forge.py cto resume`
- History: `python tools/ai-forge.py cto history --limit 10`
- Reviewers: `python tools/ai-forge.py cto review-pack --base <ref> --head HEAD`

Before committing: run `powershell -ExecutionPolicy Bypass -File .\scripts\local-ci.ps1` (Windows) or `./scripts/local-ci.sh` (Linux).
Never hand-edit `os/Containerfile` (render via `python scripts/validate.py --render`), never commit `.cto/` or `_audit_packs/`, and never merge/promote without named human approval.
