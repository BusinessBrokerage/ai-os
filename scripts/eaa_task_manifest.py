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
SHA256 = re.compile(r"[0-9a-f]{64}")
V1_TASK_FIELDS = ("ticket_id", "required_symbols", "depends_on", "evidence_ids")
V2_TASK_FIELDS = (*V1_TASK_FIELDS, "read_dependencies", "contracts")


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
    path = _scope_path(paths[0])
    if is_protected_path(path.casefold()):
        raise ValueError("unsafe or protected path")
    return path


def _scope_path(path):
    if (not isinstance(path, str) or not 1 <= len(path) <= 1024
            or not re.fullmatch(r"[a-zA-Z0-9_./-]+", path)
            or any(part in ("", ".", "..") or part.endswith(".")
                   or DEVICE.fullmatch(part.split(".")[0]) for part in path.split("/"))):
        raise ValueError("unsafe reservation path")
    return path


def _intersects(left, right):
    """Case-insensitive exact or segment-ancestor relationship, not stem prefix."""
    left, right = left.casefold(), right.casefold()
    return left == right or left.startswith(right + "/") or right.startswith(left + "/")


def _reservation(entry, path, version):
    """Declared access only. No actual lease, authorization, or dependency coverage claim."""
    reads, contracts = [], []
    if version == 2:
        for field in ("read_dependencies", "contracts"):
            if not isinstance(entry[field], list) or len(entry[field]) > 16:
                raise ValueError("invalid reservation list")
        seen = set()
        for row in entry["read_dependencies"]:
            _fields(row, ("path", "sha256"))
            dependency = _scope_path(row["path"])
            digest = row["sha256"]
            if (not isinstance(digest, str) or not SHA256.fullmatch(digest)
                    or dependency.casefold() in seen or _intersects(dependency, path)):
                raise ValueError("invalid, duplicate or redundant read dependency")
            seen.add(dependency.casefold())
            reads.append({"path": dependency, "sha256": digest})
        seen = set()
        for row in entry["contracts"]:
            _fields(row, ("id", "access"))
            key = row["id"]
            _ids([key], 1, nonempty=True)
            key = key.casefold()
            if key in seen or row["access"] not in ("read", "write"):
                raise ValueError("invalid or duplicate contract reservation")
            seen.add(key)
            contracts.append({"id": key, "access": row["access"]})
    return {"write_target": path,
            "read_dependencies": sorted(reads, key=lambda x: x["path"].casefold()),
            "contracts": sorted(contracts, key=lambda x: x["id"])}


def _reservation_conflict(left, right):
    # Every explicit target is a write. Read/read is deliberately compatible.
    a, b = left["write_target"], right["write_target"]
    if (_intersects(a, b)
            or any(_intersects(a, item["path"]) for item in right["read_dependencies"])
            or any(_intersects(b, item["path"]) for item in left["read_dependencies"])):
        return "overlapping path reservation"
    rights = {item["id"]: item["access"] for item in right["contracts"]}
    if any(item["id"] in rights and "write" in (item["access"], rights[item["id"]])
           for item in left["contracts"]):
        return "overlapping contract reservation"
    return None


def _prepare_reservations(entries, by_id, snapshot, version):
    """Reject conflicts before capsule work; resolve declared read pins at exact commit."""
    result = {}
    for entry in entries:
        key = entry["ticket_id"]
        if key not in by_id:
            raise ValueError("unknown pinned ticket")
        result[key] = _reservation(entry, _target(by_id[key]), version)
    ordered = sorted(result)
    for i, key in enumerate(ordered):
        for other in ordered[i + 1:]:
            conflict = _reservation_conflict(result[key], result[other])
            if conflict:
                raise ValueError(f"{conflict}: {key}, {other}")
    for key in ordered:
        for dependency in result[key]["read_dependencies"]:
            if snapshot.read(dependency["path"])["sha256"] != dependency["sha256"]:
                raise ValueError(f"stale dependency digest: {key}")
    return result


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
    version = manifest["schema_version"]
    if type(version) is not int or version not in (1, 2):
        raise ValueError("unsupported schema version")
    revision = manifest["revision"]
    head = cto._git("rev-parse", "HEAD").decode("ascii").strip()
    if not isinstance(revision, str) or (not historical and revision != head):
        raise ValueError("stale manifest revision")
    entries = manifest["tasks"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= 8:
        raise ValueError("require 1-8 explicit tasks")
    for entry in entries:
        _fields(entry, V1_TASK_FIELDS if version == 1 else V2_TASK_FIELDS)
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
    reservations = _prepare_reservations(entries, by_id, snapshot, version)
    reports = []
    for entry in entries:
        key = entry["ticket_id"]
        row = by_id[key]
        reservation = reservations[key]
        path = reservation["write_target"]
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
                       "declared_reservation": reservation,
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
            "reservation_status": "DECLARED_CONFLICT_FREE" if version == 2 else "LEGACY_TARGETS_ONLY",
            "reservation_acquired": False, "dispatch_allowed": False, "release_evidence": False}, snapshot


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
