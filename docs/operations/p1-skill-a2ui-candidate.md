# P1-3 / P1-4 local candidate boundaries

These are development-host checks, not release approvals or deployed services.

## Skill candidate snapshot

The verifier compares the exact tree digest before and after its checks. Links,
reparse/junction directories and nonregular files are rejected. The separate
`stage_skill_snapshot` helper requires a previously reviewed digest and an
operator-owned private, nonconcurrently writable source and destination. The
copy is content addressed; `verify_snapshot_digest` checks it before any future
consumer uses it. File permissions alone do not provide immutable storage,
particularly on Windows. Do not execute staged skills. A future Linux service
must use fd-bound no-follow access, immutable/read-only mounts, named human
attestation, Landlock/seccomp and a network-disabled sandbox. No skill is
promoted by these helpers. Existing deterministic local-worker retry and
escalation checks remain; actual model routing/latency and scout sanitation
qualification are not established by this change.

## A2UI function RPC and canonical storage

`scripts/a2ui_wire_gate.py` is a deliberately constrained validation subset of
[A2UI v1.0 functions](https://a2ui.org/concepts/messages/): only explicit
read-only catalog registrations, strict scalar arguments, established host
session, message direction and known surfaces, one-shot call IDs, bounded frame
size, correlated tainted responses. No dynamic bindings, side effects, UI
activation or full catalog schema support. JSON cannot grant permissions.
Rust denies unauthenticated renderer gestures even when numeric fields match.
Independent live compositor/daemon authentication remains necessary.

`scripts/a2ui_event_store.py` keeps canonical source, trust and content in SQLite
WAL with FULL synchronous durability; FTS5 rebuilds from canonical data and
excludes secret-tainted rows. This is a separate candidate database, not the
production Forge ledger, and not a vector index. Tests abruptly exit a child
process after a committed row plus an uncommitted transaction, reopen the WAL,
and rebuild the search index without losing provenance. `sqlite-vec` 0.1.9 is
not installed on this host; vector deletion/recovery and end-to-end wire
integration are still unverified. No extension was downloaded or executed.
