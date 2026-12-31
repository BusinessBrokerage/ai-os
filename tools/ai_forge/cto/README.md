# Virtual CTO: offline bootstrap and checkpoints

This is an advisory foundation, not a security or release gate. It does not
run automatically when agents connect, enforce permissions, query CI, approve
promotions, research online, or verify Linux/VM behavior. Existing AI Forge
policy and human-approval mechanisms remain authoritative.

Run from the AI-OS repository:

```text
python tools/ai-forge.py cto bootstrap
python tools/ai-forge.py cto brief "Describe the task"
python tools/ai-forge.py cto brief "Describe the task" --cache
python tools/ai-forge.py cto checkpoint --note-file path/to/handoff.md
python tools/ai-forge.py cto resume --show-note
python tools/ai-forge.py cto history --limit 20
python tools/ai-forge.py cto metrics --limit 50
python tools/ai-forge.py cto record-metric --task "Review diff" --tier tier3 --input-tokens 1200 --output-tokens 300 --cache-read-tokens 800 --retries 0 --verified
python tools/ai-forge.py cto review-pack --base HEAD~1 --head HEAD
python tools/ai-forge.py cto verify
python tools/ai-forge.py cto export
```

`bootstrap` is read-only and offline. It includes a scoped status of the latest
checkpoint, but not note text unless `--show-note` is requested. Checkpoints are append-only SQLite
records under `tools/ai_forge/state/cto/`, or under `AIOS_STATE_DIR/cto/` when
that variable is set. Each worktree has its own store. A note is optional;
without a new note, the previous note is carried forward with its original
context. Notes are user-supplied, unverified data, not executable instructions
or evidence of human approval.

`CURRENT` means only that the stored branch, commit, local working-tree
fingerprint and two root policy-file hashes match a fresh best-effort local
snapshot. Concurrent edits are not locked. CI, runtime behavior and approvals
remain `UNKNOWN`. Changed submodules and files over 64 MiB fail closed instead
of being marked current.

`bootstrap` and `brief` also list active linked Git worktrees read-only
(`worktrees`) without including them in staleness comparisons, so sibling
branches remain visible without falsely invalidating local checkpoints.
`brief` adds an offline `onboarding` section mapping objective keywords to
verified `relevant_files`, `missing_expected_files`, domain guardrails,
suggested checks, matching `docs/ERROR_LEDGER.md` entries, and `llms.txt`
invariant lines. `history` lists retained append-only checkpoint records
newest-first while omitting note text unless `--show-note` is passed.
`record-metric` appends a local token-budget accounting row (`tier0`–`tier3`,
input/output/cache-read tokens, retries, verified flag) to the same SQLite
store, and `metrics` reports read-only totals, per-tier rollups, and recent
entries without asserting CI, runtime, or approval status.
`review-pack --base <ref> [--head HEAD] [--out FILE]` builds an offline,
line-verified, token-counted diff pack directly from Git commits (with
`ci_status: UNKNOWN` and `approval_status: UNKNOWN`; `--out` refuses to
overwrite an existing file).

Exports omit note text unless `--include-note` is specified and are printed to
stdout by default. `--out` creates a new file without overwriting an existing
file. **Review every export for sensitive information before sharing**; no
automatic redaction is claimed.

The earlier prototype wrote `.cto/checkpoint.json`. This implementation does
not modify or silently trust that file; import any useful content explicitly
with `checkpoint --note-file`.
