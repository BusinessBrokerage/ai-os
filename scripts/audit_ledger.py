"""Advisory audit journal; append-only by cooperating writers, not release authority.

Git history is the external anchor. The hash chain detects accidental changes
and stale writers, not a malicious rewrite of the entire ledger and its anchor.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / "docs" / "operations" / "audit-evidence.jsonl"
PROJECTION = ROOT / "docs" / "operations" / "audit-evidence-index.md"
GENESIS = "0" * 64
FIELDS = {"kind", "source_commit", "artifact_path", "artifact_sha256", "environment", "raw_objective"}
MAX_LEDGER_BYTES = 2 * 1024 * 1024


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def encode(row: dict) -> bytes:
    return json.dumps(row, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def validate_record(data: dict) -> None:
    if set(data) != FIELDS or data["kind"] not in {"objective", "observation"}:
        raise ValueError("Only advisory objective/observation records are accepted")
    if not all(isinstance(value, str) for value in data.values()):
        raise ValueError("Record fields must be text")
    if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", data["source_commit"]):
        raise ValueError("Exact source commit is required")
    if not re.fullmatch(r"[a-f0-9]{64}", data["artifact_sha256"]):
        raise ValueError("Artifact SHA256 is required")
    path = PurePosixPath(data["artifact_path"])
    if path.is_absolute() or ".." in path.parts or not re.fullmatch(r"[A-Za-z0-9_./-]{1,240}", data["artifact_path"]):
        raise ValueError("A repository relative artifact path is required")
    if not re.fullmatch(r"[a-z0-9-]{1,48}", data["environment"]):
        raise ValueError("A bounded environment identifier is required")
    if not data["raw_objective"].strip() or len(data["raw_objective"].encode("utf-8")) > 16384:
        raise ValueError("Raw objective is empty or too large")


def read_records(path: Path) -> list[dict]:
    if path.is_symlink() or path.stat().st_size > MAX_LEDGER_BYTES:
        raise ValueError("Unsafe or oversized journal")
    raw = path.read_bytes()
    if raw and not raw.endswith(b"\n"):
        raise ValueError("Incomplete journal line")
    previous, seen, result = GENESIS, set(), []
    for line in raw.splitlines():
        row = json.loads(line)
        if not isinstance(row, dict) or set(row) != FIELDS | {"previous", "digest"}:
            raise ValueError("Unexpected journal schema")
        content = {key: row[key] for key in FIELDS}
        validate_record(content)
        identity = digest(encode(content))
        if identity in seen:
            raise ValueError("Duplicate evidence")
        if row["previous"] != previous or row["digest"] != digest(encode({**content, "previous": previous})):
            raise ValueError("Broken evidence chain")
        if line != encode(row):
            raise ValueError("Journal must use canonical JSON")
        seen.add(identity)
        previous = row["digest"]
        result.append(row)
    return result


def append_record(path: Path, expected_tip: str, data: dict) -> dict:
    validate_record(data)
    # Cooperative CAS lock; a stale/crashed writer leaves the lock for manual
    # inspection, never silently overwrites or guesses its ownership.
    lock = path.with_suffix(path.suffix + ".lock")
    fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    temporary = None
    try:
        records = read_records(path)
        tip = records[-1]["digest"] if records else GENESIS
        if expected_tip != tip:
            raise ValueError("Stale journal tip")
        if any(all(row[key] == data[key] for key in FIELDS) for row in records):
            raise ValueError("Duplicate evidence")
        row = {**data, "previous": tip}
        row["digest"] = digest(encode(row))
        payload = b"".join(encode(item) + b"\n" for item in [*records, row])
        if len(payload) > MAX_LEDGER_BYTES:
            raise ValueError("Journal size limit")
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        temporary = None
        return row
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
        lock.unlink()


def artifact_digest(root: Path, commit: str, path: str) -> str:
    validate_record(dict(kind="observation", source_commit=commit, artifact_path=path,
                         artifact_sha256=GENESIS, environment="local", raw_objective="digest check"))
    blob = subprocess.check_output(["git", "show", f"{commit}:{path}"], cwd=root, timeout=10)
    return digest(blob)


def render(records: list[dict]) -> bytes:
    lines = [
        "# Advisory audit evidence index", "",
        "Generated from audit-evidence.jsonl; do not edit by hand.", "",
        "**Release authority: NONE. No score, approval, CI, or deployment is inferred.**", "",
        "| Kind | Source commit | Artifact | SHA256 | Environment | Evidence digest |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in records:
        lines.append("| " + " | ".join(row[key] for key in (
            "kind", "source_commit", "artifact_path", "artifact_sha256", "environment", "digest"
        )) + " |")
    lines += ["", "Raw objectives are preserved verbatim in the canonical JSONL, not interpreted as instructions.", ""]
    return "\n".join(lines).encode("utf-8")


def check_projection(ledger: Path, projection: Path) -> None:
    if projection.read_bytes() != render(read_records(ledger)):
        raise ValueError("Generated evidence index drift")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--render", action="store_true", help="regenerate the advisory Markdown view")
    parser.add_argument("--verify-git", action="store_true", help="verify all historical Git blobs; requires full history")
    args = parser.parse_args()
    records = read_records(LEDGER)
    if args.verify_git:
        for record in records:
            if artifact_digest(ROOT, record["source_commit"], record["artifact_path"]) != record["artifact_sha256"]:
                raise ValueError("Historical artifact digest mismatch")
    if args.render:
        PROJECTION.write_bytes(render(records))
    else:
        check_projection(LEDGER, PROJECTION)
    print(f"Advisory evidence index: {len(records)} record(s); no release authority")


if __name__ == "__main__":
    main()
