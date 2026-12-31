---
name: aios-ci-and-ledger
description: >-
  Use this skill when running AI-OS Tier 0 local verification, fixing CI or test
  failures, updating docs/ERROR_LEDGER.md and knowledge/lessons.jsonl, or
  dispatching and monitoring GitHub Actions ci-bootc.yml (including test-windows
  and verify-bootc).
---

# AI-OS CI, Byte Gate, and Ledger Runbook

## Tier 0 Local Verification
- **Windows fast loop:** `powershell -ExecutionPolicy Bypass -File .\scripts\local-ci.ps1 --fast`
- **Windows full CI (required before commit/escalation):** `powershell -ExecutionPolicy Bypass -File .\scripts\local-ci.ps1`
- **Linux full CI:** `./scripts/local-ci.sh`
- **Standalone LF/BOM byte gate:** `python3 -B scripts/validate.py --byte-preflight` (use `python` on Windows)
- **Advisory changed-file impact plan:** `python3 -B scripts/validate.py --impact-plan`
- Every governed text file must be UTF-8 without BOM and LF-only (never CRLF). Run the byte gate on staged files before committing and on exact review patches with `--patch <path>` before applying.

## Bug-Fix Ledger Contract
Every bug fix requires all three items together:
1. A focused regression test covering the failure mode.
2. A new 5-column row appended to `docs/ERROR_LEDGER.md`.
3. A matching single-line JSON entry appended to `knowledge/lessons.jsonl` with non-empty string keys: `id`, `phase`, `signature`, `root_cause`, `verified_fix`, `regression_check`.

Validate JSONL before staging:
```bash
python3 -c 'import json; [json.loads(line) for line in open("knowledge/lessons.jsonl", encoding="utf-8") if line.strip()]; print("jsonl ok")'
```

## GitHub Actions `ci-bootc.yml`
- Dispatch on a feature branch: `gh workflow run ci-bootc.yml --ref <branch>`
- Inspect failures from real logs only: `gh run view <run_id> --log-failed`
- Watch in bounded intervals (avoid long blocking commands that exceed shell timeouts).
- After `test-windows` completes, confirm in its log (`gh api --allow-escape-sequences repos/BusinessBrokerage/ai-os/actions/jobs/<job_id>/logs`) that native targets such as `test_scoped_observation_compile_and_link_only` actually ran (`... ok`) rather than being skipped, and verify the Node `cloud/worker` TAP summary shows zero failures and zero cancellations.

## Known Windows Runner Pitfalls (Never Weaken Production Gates)
- **L155 / L156 (`RUNNER~1` 8.3 `%TEMP%` paths):** Call `Path(tmp.name).resolve()` in test fixtures instead of weakening canonical-path validators in `scripts/validate.py` or governor checks.
- **L156 (`runneradmin` RID-500 SDDL `LA`):** Compare ACLs against Windows-canonicalized encodings of `api.user_sid()` (`_canonical_dacl`) rather than weakening ACL matching.
- **L157 (Node 22 unref'd deadline timer):** Keep production `timer.unref()` intact; simulated hung upstream mocks must hold a ref'd handle until `abort`.
- **L158 (`ai-osd` `0700` breaker dir):** Test fixtures passed as `--runtime-dir` must be created with mode `0700`; never relax `ensure_breaker_state_dir`.
