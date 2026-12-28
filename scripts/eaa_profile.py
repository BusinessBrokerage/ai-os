"""Offline EAA baseline/Forge test profile. No inference or dispatch authority."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import sys
import time
import unittest
from contextlib import redirect_stdout
from dataclasses import asdict
from pathlib import Path

from tools.ai_forge.bench_combinations import LEDGER_PATH, plan_replay
from tools.ai_forge.cto.core import CTO
from tools.ai_forge.governor import RAM_CAP_MIB, VRAM_CAPS_MIB, live_snapshot

ROOT = Path(__file__).resolve().parents[1]
SUITE = "tools/ai_forge/tests"
STATE = Path("tools/ai_forge/state")
COMMAND = "python -B -m scripts.eaa_profile --run-forge"
RECEIPT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,120}\.json")


def baseline(root: Path) -> dict:
    """Pin the source tree and record actual replay coverage separately."""
    cto = CTO(root)
    state = cto.bootstrap()
    tree = cto._git("--no-replace-objects", "ls-tree", "-r", "-z", state.commit, "--", SUITE, "scripts",
                    "tools/ai_forge", "AGENTS.md", "llms.txt")
    replay = plan_replay(root / LEDGER_PATH, root)
    observation = asdict(live_snapshot())
    return {
        "commit": state.commit,
        "branch": state.branch,
        "working_tree_clean": state.working_tree_clean,
        "worktree_fingerprint": state.worktree_fingerprint,
        "policy_hashes": state.policy_hashes,
        "pinned_tree_manifest_sha256": hashlib.sha256(tree).hexdigest(),
        "pinned_tree_entry_count": len([entry for entry in tree.split(b"\0") if entry]),
        "python": platform.python_version(),
        "platform": platform.system(),
        "git_version": cto._git("--version").decode("ascii").strip(),
        "observed_at": state.observed_at,
        "host_observation": observation,
        "peak_resources": None,  # This is not a continuous model benchmark.
        "test_command": COMMAND,
        "model_id": None,
        "model_context_tokens": None,
        "model_residency": None,
        "replay": {key: replay[key] for key in
                   ("status", "reason", "available_episodes", "eligible_episodes", "expected_total_runs")
                   if key in replay},
        "scope": "Offline local evidence only; no model inference, runtime authorization or release evidence.",
    }


def summarize(result: unittest.TestResult, elapsed: float, spawn_count: int,
              before: dict, after: dict) -> dict:
    stable = all(before[key] == after[key] for key in
                 ("commit", "worktree_fingerprint", "policy_hashes"))
    if not stable or result.testsRun <= len(result.skipped):
        status = "INVALIDATED"
    else:
        status = "PASSED" if result.wasSuccessful() else "FAILED"
    return {
        "status": status, "stable_snapshot": stable,
        "wall_seconds": elapsed, "tests_run": result.testsRun,
        "failures": len(result.failures), "errors": len(result.errors),
        "skipped": len(result.skipped),
        "expected_failures": len(result.expectedFailures),
        "unexpected_successes": len(result.unexpectedSuccesses),
        "failed_test_ids": [str(test) for test, _ in result.failures + result.errors],
        "skipped_tests": [{"test": str(test), "reason": reason} for test, reason in result.skipped],
        "slowest_tests": [
            {"test": str(test), "seconds": seconds}
            for test, seconds in sorted(getattr(result, "collectedDurations", []),
                                        key=lambda item: item[1], reverse=True)[:12]
        ],
        "subprocess_spawns_in_test_process": spawn_count,
        "subprocess_scope": "Counts only audit events in this Python process, not descendants.",
        "before": before, "after": after,
        "scope": "Forge unittest suite only, not full CI or runtime approval.",
    }


def _headroom_ok(snapshot: dict) -> bool:
    ram, vram = snapshot.get("ram_used_mib"), snapshot.get("vram_used_mib")
    return (type(ram) in (int, float) and 0 <= ram <= RAM_CAP_MIB - 1500
            and type(vram) in (int, float) and 0 <= vram <= VRAM_CAPS_MIB["external"])


def profile(root: Path) -> dict:
    before = baseline(root)
    if not _headroom_ok(before["host_observation"]):
        return {"status": "HOLD", "reason": "insufficient measured test headroom", "before": before}
    spawns = 0
    active = True

    def audit(event, _args):
        nonlocal spawns
        if active and event == "subprocess.Popen":
            spawns += 1

    sys.addaudithook(audit)
    start = time.perf_counter()
    try:
        # Discovery and fixture setup both count toward wall time.
        with redirect_stdout(sys.stderr):
            suite = unittest.defaultTestLoader.discover(str(root / SUITE))
            result = unittest.TextTestRunner(stream=sys.stderr, verbosity=1, durations=12).run(suite)
    finally:
        active = False
    elapsed = time.perf_counter() - start
    after = baseline(root)
    receipt = summarize(result, elapsed, spawns, before, after)
    observation = after["host_observation"]
    ram, vram = observation["ram_used_mib"], observation["vram_used_mib"]
    if not (type(ram) in (int, float) and 0 <= ram <= RAM_CAP_MIB
            and type(vram) in (int, float) and 0 <= vram <= VRAM_CAPS_MIB["external"]):
        receipt["status"] = "INVALIDATED"
        receipt["resource_note"] = "post-run telemetry missing or over ceiling"
    return receipt


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-forge", action="store_true", help="Run the real local Forge unittest suite")
    parser.add_argument("--receipt", help="New filename (JSON) in ignored Forge state directory")
    args = parser.parse_args(argv)
    path = None
    if args.receipt:
        if not RECEIPT_NAME.fullmatch(args.receipt):
            parser.error("receipt must be a plain .json filename")
        path = ROOT / STATE / args.receipt
        if path.exists():
            parser.error("receipt already exists")
    result = profile(ROOT) if args.run_forge else baseline(ROOT)
    text = json.dumps(result, indent=2, allow_nan=False)
    if path:
        with path.open("x", encoding="utf-8", newline="\n") as out:
            out.write(text + "\n")
    print(text)
    return 0 if not args.run_forge or result["status"] == "PASSED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
