# GitHub Copilot Instructions — AI-OS v3.0

Read the repository's canonical onboarding files before suggesting edits or reviewing PRs:
- `AGENTS.md` — 4-tier local-first ladder, verification rules, and monorepo guardrails.
- `llms.txt` — hard hardware, VRAM/RAM, taint, signing, and surface invariants plus `KEY_PATHS`.
- `docs/ERROR_LEDGER.md` — known failures and required regression checks.

Zero-token CLI onboarding:
- Builders: `python tools/ai-forge.py cto brief "<your task>"` and `python tools/ai-forge.py cto resume`
- History: `python tools/ai-forge.py cto history --limit 10`
- Reviewers: `python tools/ai-forge.py cto review-pack --base <ref> --head HEAD`

Verify changes locally with `scripts/local-ci.ps1` (Windows) or `scripts/local-ci.sh` (Linux).
Preserve 1 resident GPU model, 5,300/4,800 MB VRAM caps, 13,500 MB RAM ceiling, pure-`std` Rust defaults, LF line endings, zero lint suppressions, and named human approval gates.
Never hand-edit `os/Containerfile` or commit `.cto/` or `_audit_packs/`.
