---
name: aios-independent-review
description: >-
  Use this skill when preparing diffs for independent security review, checking
  tools/ai_forge Python inventory constraints, validating review patches, or
  finalizing commits on AI-OS feature branches.
---

# AI-OS Independent Review & Inventory Checklist

## 1. Deterministic Review Pack
Generate a compact, line-verified, token-counted diff pack instead of reading whole files:
```bash
python3 tools/ai-forge.py cto review-pack --base <base-ref> --head HEAD
```
- Before applying any external text review patch, run `python3 -B scripts/validate.py --byte-preflight --patch <exact-patch-path>` and verify its SHA-256. Never normalize suspect CRLF/BOM bytes silently.

## 2. Structural Inventory Gate
- Before adding any Python file under `tools/ai_forge/`, check the exact allowlist in `TestAiForge.test_repo_structural_constraints` (`tools/ai_forge/tests/test_ai_forge.py`).
- Transient review helpers belong outside the repo in temp storage (`python3 -B scripts/validate.py --byte-preflight --helper-path <abs-path>` checks placement only).
- Tracked automation/tests outside Forge belong in `scripts/` or `.agents/hooks/`, never ignored `tools/ai_forge/` state.

## 3. Read-Only Independent Review
- Ask a separate read-only reviewer subagent to inspect the exact resulting files (staged or committed delta) for security invariants, fail-closed paths, assertion strength, and ledger accuracy.
- Always report honestly any reviewer environment limits (e.g., if the reviewer lacks shell access and could not recompute SHA-256 hashes or run commands itself).
- Never represent an unverified check or self-review as independent approval.

## 4. Final Staged Byte Gate
Before committing and pushing to a feature branch (never `main`/`master`):
```bash
python3 -B scripts/validate.py --byte-preflight
```
