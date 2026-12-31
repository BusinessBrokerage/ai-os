"""Offline explicit scope manifests. Never an execution or approval interface."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

from scripts.eaa_context import CTO, ROOT, PinnedSnapshot, TaskTicket, compare_capsule
from tools.ai_forge.policy import is_protected_path

MAX_MANIFEST_BYTES = 64 * 1024
ID = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127}")
DEVICE = re.compile(r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9])", re.I)


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _json(text):
    return json.loads(text, object_pairs_hook=_unique_pairs)


def _fields(value, expected):
    if not isinstance(value, dict) or set(value) != set(expected):
        raise ValueError("unexpected or missing manifest fields")


def _ids(values, limit, *, nonempty=False):
    if (not isinstance(values, list) or not int(nonempty) <= len(values) <= limit
            or any(not isinstance(v, str) or not ID.fullmatch(v) for v in values)
            or len(values) != len(set(values))):
        raise ValueError("invalid or duplicate identifiers")
    return values


def _target(row):
    paths = row.get("target_files")
    if not isinstance(paths, list) or len(paths) != 1 or not isinstance(paths[0], str):
        raise ValueError("one explicit Python target required")
    path = paths[0]
    if (not re.fullmatch(r"[a-zA-Z0-9_./-]+", path)
            or any(part in ("", ".", "..") or part.endswith(".")
                   or DEVICE.fullmatch(part.split(".")[0]) for part in path.split("/"))
            or is_protected_path(path.casefold())):
        raise ValueError("unsafe or protected path")
    return path


def _order(entries):
    """Stable topological order; dependencies are declarations, not proof."""
    pending = {entry["ticket_id"]: set(entry["depends_on"]) for entry in entries}
    original = set(pending)
    if any(not deps <= original for deps in pending.values()):
        raise ValueError("unknown dependency")
    order = []
    while pending:
        ready = sorted(key for key, deps in pending.items() if not deps)
        if not ready:
            raise ValueError("cyclic dependency")
        for key in ready:
            order.append(key)
            del pending[key]
        for deps in pending.values():
            deps.difference_update(ready)
    return order


def _inspect_manifest(cto, manifest, *, historical=False):
    """Return the report and this invocation's validated immutable snapshot."""
    _fields(manifest, ("schema_version", "revision", "tasks"))
    if type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1:
        raise ValueError("unsupported schema version")
    revision = manifest["revision"]
    head = cto._git("rev-parse", "HEAD").decode("ascii").strip()
    if not isinstance(revision, str) or (not historical and revision != head):
        raise ValueError("stale manifest revision")
    entries = manifest["tasks"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= 8:
        raise ValueError("require 1-8 explicit tasks")
    for entry in entries:
        _fields(entry, ("ticket_id", "required_symbols", "depends_on", "evidence_ids"))
        _ids([entry["ticket_id"]], 1, nonempty=True)
        _ids(entry["required_symbols"], 16, nonempty=True)
        _ids(entry["depends_on"], 8)
        _ids(entry["evidence_ids"], 16)
    _ids([entry["ticket_id"] for entry in entries], 8, nonempty=True)
    order = _order(entries)
    snapshot = PinnedSnapshot(cto, revision)
    queue = snapshot.read("tasks/queue.json")
    rows = _json(queue["text"])["tickets"]
    by_id = {}
    for row in rows:
        key = row["id"]
        if key in by_id:
            raise ValueError("ambiguous pinned ticket")
        by_id[key] = row
    paths = set()
    reports = []
    for entry in entries:
        key = entry["ticket_id"]
        if key not in by_id:
            raise ValueError("unknown pinned ticket")
        row = by_id[key]
        path = _target(row)
        if path.casefold() in paths:
            raise ValueError("overlapping target ownership")
        paths.add(path.casefold())
        if (row.get("tier") != "tier2_builder"
                or any(not isinstance(row.get(k), str) or not row[k].strip()
                       for k in ("title", "goal", "verify_cmd"))
                or not isinstance(row.get("constraints"), list)
                or any(not isinstance(c, str) for c in row["constraints"])):
            raise ValueError("incomplete or ineligible ticket")
        ticket = TaskTicket.from_dict(row)
        symbols = entry["required_symbols"]
        result = compare_capsule(cto, revision, ticket, symbols, snapshot=snapshot)
        if result["retrieved_symbols"] != sorted(symbols):
            raise ValueError("declared symbols not retrieved")
        oversized = result["compact_estimated_tokens"] > result["input_budget_estimate"]
        split = []
        if oversized:
            for symbol in symbols:
                small = compare_capsule(cto, revision, ticket, [symbol], snapshot=snapshot)
                split.append({"symbol": symbol, "estimated_tokens": small["compact_estimated_tokens"],
                              "fits_estimate": small["compact_estimated_tokens"] <= small["input_budget_estimate"]})
        report = {k: v for k, v in result.items() if k != "compact_capsule"}
        report.update({"capsule_sha256": hashlib.sha256(result["compact_capsule"].encode()).hexdigest(),
                       "allowed_files": [path], "verify_cmd": ticket.verify_cmd,
                       "depends_on": entry["depends_on"], "evidence_ids": entry["evidence_ids"],
                       "evidence_verified": False, "model_provider_policy": "OFFLINE_ONLY_NO_DISPATCH",
                       "decision": "HOLD", "split_required": oversized,
                       "split_diagnostics": split,
                       "split_note": "Per-symbol estimates are not independent tasks; require narrower objectives and independent dependency review." if oversized else None})
        reports.append(report)
    if not historical and cto._git("rev-parse", "HEAD").decode("ascii").strip() != head:
        raise ValueError("revision changed during inspection")
    return {"scope": "offline_manifest_only", "revision": revision, "historical": historical,
            "queue_sha256": queue["sha256"], "task_order": order, "tasks": reports,
            "decision": "HOLD", "dependency_completeness": "UNKNOWN",
            "dispatch_allowed": False, "release_evidence": False}, snapshot


def inspect_manifest(cto, manifest, *, historical=False):
    """All inputs pinned to a single Git commit; no working-tree fallback."""
    report, _ = _inspect_manifest(cto, manifest, historical=historical)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--historical", action="store_true", help="Explicit historical replay; never live eligibility")
    args = parser.parse_args(argv)
    try:
        with args.manifest.open("rb") as stream:
            raw = stream.read(MAX_MANIFEST_BYTES + 1)
        if len(raw) > MAX_MANIFEST_BYTES:
            raise ValueError("manifest exceeds size limit")
        result = inspect_manifest(CTO(ROOT), _json(raw.decode("utf-8")), historical=args.historical)
    except (ValueError, KeyError, TypeError, OSError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, allow_nan=False))
    return 2  # HOLD, even when estimated input fits.


if __name__ == "__main__":
    raise SystemExit(main())
