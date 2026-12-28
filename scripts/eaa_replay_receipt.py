"""Offline R4 readiness receipt, never creates episodes or executes a task."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from tools.ai_forge.bench_combinations import LEDGER_PATH, plan_replay
from tools.ai_forge.cto.core import CTO

ROOT = Path(__file__).resolve().parents[1]
STATE = Path("tools/ai_forge/state")
MANIFEST = STATE / "r4-fixtures.json"
RECEIPT = STATE / "eaa10-replay-readiness.json"


def audit(root: Path) -> dict:
    before = CTO(root).bootstrap()
    revision = before.commit
    manifest = root / MANIFEST
    entries = {}
    manifest_ok = False
    try:
        # Only the canonical state file; no inferred provenance or ledger writes.
        if manifest.is_file() and manifest.resolve() == manifest and manifest.stat().st_size <= 1024 * 1024:
            entries = json.loads(manifest.read_text(encoding="utf-8"))
            manifest_ok = isinstance(entries, dict)
    except (OSError, ValueError):
        pass
    try:
        result = plan_replay(root / LEDGER_PATH, root, entries if manifest_ok else {})
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        result = {"status": "HOLD", "reason": "invalid fixture data"}
        manifest_ok = False
    after = CTO(root).bootstrap()
    if (before.commit, before.worktree_fingerprint, before.policy_hashes) != (
            after.commit, after.worktree_fingerprint, after.policy_hashes):
        result = {"status": "HOLD", "reason": "snapshot changed"}
        manifest_ok = False
    if result["reason"] == "snapshot changed":
        code = "SNAPSHOT_CHANGED"
    elif result["reason"].startswith("ledger unavailable"):
        code = "LEDGER_UNAVAILABLE"
    elif not manifest_ok:
        code = "MANIFEST_UNAVAILABLE"
    elif result["status"] == "PLAN_ONLY":
        code = "FIXTURE_GRID_ONLY"
    else:
        code = "INSUFFICIENT_EPISODES"
    return {
        "scope": "offline R4 replay readiness only",
        "revision": revision,
        "source_worktree_clean": before.working_tree_clean and after.working_tree_clean,
        "status": result["status"],
        "reason_code": code,
        "available_episodes": result.get("available_episodes"),
        "eligible_episodes": result.get("eligible_episodes"),
        "expected_total_runs": result.get("expected_total_runs", 0),
        "actual_runs": 0,
        "dispatch_authorized": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", action="store_true", help="Save a new ignored state receipt (never overwrite)")
    args = parser.parse_args()
    result = audit(ROOT)
    data = json.dumps(result, indent=2, allow_nan=False)
    if args.receipt:
        with (ROOT / RECEIPT).open("x", encoding="utf-8", newline="\n") as out:
            out.write(data + "\n")
    print(data)


if __name__ == "__main__":
    main()
