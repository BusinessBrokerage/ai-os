#!/usr/bin/env python3
"""Zero-token deterministic verifier, deduplicator, and judge-pack builder for audit findings."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SEVERITY_RANK = {"P0": 0, "P1": 1, "P2": 2}
FENCE_RE = re.compile(r"```(?:jsonl?|ndjson)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
TITLE_CLEAN_RE = re.compile(r"[^a-z0-9]+")


def _extract_json_objects(raw_text: str, source_name: str) -> list[dict[str, Any]]:
    """Parse JSONL, JSON arrays, or fenced JSON blocks from raw LLM/swarm replies."""
    blocks = FENCE_RE.findall(raw_text)
    candidates = blocks if blocks else [raw_text]
    found: list[dict[str, Any]] = []

    for block in candidates:
        stripped = block.strip()
        if not stripped or stripped == "NO_FINDINGS":
            continue
        if stripped.startswith("["):
            try:
                arr = json.loads(stripped)
            except json.JSONDecodeError:
                arr = None
            if isinstance(arr, list):
                for item in arr:
                    if isinstance(item, dict) and "file" in item and "title" in item:
                        item.setdefault("shard", source_name)
                        found.append(item)
                continue
        for line in stripped.splitlines():
            ln = line.strip()
            if not ln or ln == "NO_FINDINGS" or not ln.startswith("{"):
                continue
            try:
                obj = json.loads(ln)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and "file" in obj and "title" in obj:
                obj.setdefault("shard", source_name)
                found.append(obj)
    return found


def _safe_rel_path(raw_path: str) -> str | None:
    norm = raw_path.strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    if not norm or norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        return None
    parts = pathlib.PurePosixPath(norm).parts
    if ".." in parts:
        return None
    return "/".join(parts)


def verify_citation(repo_root: pathlib.Path, finding: dict[str, Any]) -> dict[str, Any]:
    """Verify cited file exists and line number is within bounds; attach 3-line excerpt."""
    record = dict(finding)
    sev = str(record.get("severity", "P2")).upper().strip()
    record["severity"] = sev if sev in SEVERITY_RANK else "P2"
    rel = _safe_rel_path(str(record.get("file", "")))
    try:
        line_no = int(record.get("line", 0))
    except (TypeError, ValueError):
        line_no = 0

    record["file"] = rel or str(record.get("file", ""))
    record["line"] = line_no
    if not rel or line_no < 1:
        record["citation_verified"] = False
        record["excerpt"] = "UNVERIFIED_CITATION (invalid path or line)"
        return record

    target = (repo_root / rel).resolve()
    root_resolved = repo_root.resolve()
    if root_resolved not in target.parents and target != root_resolved:
        record["citation_verified"] = False
        record["excerpt"] = "UNVERIFIED_CITATION (path escapes repo)"
        return record
    if not target.is_file():
        record["citation_verified"] = False
        record["excerpt"] = "UNVERIFIED_CITATION (file missing)"
        return record

    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    if line_no > len(lines):
        record["citation_verified"] = False
        record["excerpt"] = f"UNVERIFIED_CITATION (line {line_no} > {len(lines)})"
        return record

    lo = max(1, line_no - 1)
    hi = min(len(lines), line_no + 1)
    excerpt = "\n".join(f"{n:4d}| {lines[n - 1]}" for n in range(lo, hi + 1))
    record["citation_verified"] = True
    record["excerpt"] = excerpt
    return record


def _title_key(title: str) -> str:
    tokens = [t for t in TITLE_CLEAN_RE.split(title.lower()) if len(t) > 2]
    return " ".join(sorted(set(tokens))[:6])


def deduplicate_findings(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge duplicate findings on the same file/line-bucket/title, keeping highest severity."""
    merged: dict[tuple[str, int, str], dict[str, Any]] = {}
    for item in items:
        key = (str(item["file"]), int(item["line"]) // 5, _title_key(str(item["title"])))
        existing = merged.get(key)
        shard = str(item.get("shard", "unknown"))
        if existing is None:
            copy = dict(item)
            copy["shards"] = [shard]
            merged[key] = copy
            continue
        if shard not in existing["shards"]:
            existing["shards"].append(shard)
        if SEVERITY_RANK[item["severity"]] < SEVERITY_RANK[existing["severity"]]:
            existing["severity"] = item["severity"]
        if len(str(item.get("proof", ""))) > len(str(existing.get("proof", ""))):
            existing["proof"] = item.get("proof", "")
        if len(str(item.get("minimal_diff", ""))) > len(str(existing.get("minimal_diff", ""))):
            existing["minimal_diff"] = item.get("minimal_diff", "")
        hits = set(existing.get("hits") or []) | set(item.get("hits") or [])
        existing["hits"] = sorted(hits)

    ranked = list(merged.values())
    ranked.sort(
        key=lambda r: (
            SEVERITY_RANK[r["severity"]],
            0 if r["citation_verified"] else 1,
            str(r["file"]),
            int(r["line"]),
        )
    )
    return ranked


def merge_results(
    results_dir: pathlib.Path,
    out_dir: pathlib.Path,
    repo_root: pathlib.Path = REPO_ROOT,
) -> dict[str, Any]:
    """Ingest, verify, deduplicate, and write merged_findings.md, 06_CROSS_SHARD_JUDGE.md, check.md."""
    raw_items: list[dict[str, Any]] = []
    input_files = sorted(
        p for p in results_dir.iterdir() if p.is_file() and p.suffix.lower() in (".json", ".jsonl", ".md")
    )
    for path in input_files:
        text = path.read_text(encoding="utf-8", errors="replace")
        raw_items.extend(_extract_json_objects(text, path.stem))

    verified = [verify_citation(repo_root, item) for item in raw_items]
    deduped = deduplicate_findings(verified)
    real_findings = [f for f in deduped if f["citation_verified"]]
    unverified = [f for f in deduped if not f["citation_verified"]]
    verified_p0 = [f for f in real_findings if f["severity"] == "P0"]

    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. merged_findings.md
    lines = [
        "# Merged & Citation-Verified Audit Findings",
        "",
        f"- **Inputs scanned:** {len(input_files)} file(s)",
        f"- **Raw findings:** {len(raw_items)} -> **Deduplicated:** {len(deduped)} ({len(real_findings)} verified, {len(unverified)} unverified)",
        f"- **Verified P0 blockers:** {len(verified_p0)}",
        "",
        "## Verified Findings",
    ]
    if not real_findings:
        lines.append("_None._")
    for idx, f in enumerate(real_findings, start=1):
        lines.extend(
            [
                f"### {idx}. [{f['severity']}] {f['title']} (`{f['file']}:{f['line']}`)",
                f"- **Shards:** {', '.join(f['shards'])}",
                f"- **Proof:** {f.get('proof', '')}",
                f"- **Minimal Fix:** `{f.get('minimal_diff', '')}`",
                "```text",
                f["excerpt"],
                "```",
                "",
            ]
        )
    if unverified:
        lines.append("## Unverified / Potentially Hallucinated Citations")
        for f in unverified:
            lines.append(
                f"- [{f['severity']}] {f['title']} (`{f['file']}:{f['line']}`) — {f['excerpt']} (shards: {', '.join(f['shards'])})"
            )
    (out_dir / "merged_findings.md").write_bytes(("\n".join(lines) + "\n").encode("utf-8"))

    # 2. 06_CROSS_SHARD_JUDGE.md (~2K-4K tok)
    effects_path = repo_root / "map" / "effects" / "CONTEXT.md"
    effects_block = effects_path.read_text(encoding="utf-8").strip() if effects_path.is_file() else ""
    compact_rows = [
        json.dumps(
            {
                "severity": f["severity"],
                "file": f["file"],
                "line": f["line"],
                "title": f["title"],
                "proof": f.get("proof", ""),
                "minimal_diff": f.get("minimal_diff", ""),
                "shards": f["shards"],
            },
            ensure_ascii=True,
        )
        for f in real_findings
    ]
    judge_lines = [
        "# 06 Cross-Shard Judge Prompt",
        "",
        "Review ONLY these citation-verified, deduplicated findings from all 5 shards.",
        "Task: (1) flag any cross-shard contradictions, (2) drop false positives, (3) output final `MERGE` or `HOLD` verdict plus the minimal patch order (<= 400 tokens).",
        "",
        "## Deduplicated Verified Findings (JSONL)",
        "```jsonl",
        *(compact_rows if compact_rows else ["NO_FINDINGS"]),
        "```",
        "",
        effects_block,
        "",
    ]
    (out_dir / "06_CROSS_SHARD_JUDGE.md").write_bytes(
        "\n".join(judge_lines).replace("\r\n", "\n").encode("utf-8")
    )

    # 3. check.md (ICM invariant #6)
    verdict = "pass" if not verified_p0 else f"fail: {len(verified_p0)} verified P0 finding(s)"
    check_lines = [
        verdict,
        "",
        f"verified_total={len(real_findings)}",
        f"verified_p0={len(verified_p0)}",
        f"unverified_citations={len(unverified)}",
        f"deduplicated_total={len(deduped)}",
    ]
    (out_dir / "check.md").write_bytes(("\n".join(check_lines) + "\n").encode("utf-8"))

    return {
        "verdict": verdict,
        "raw_count": len(raw_items),
        "deduplicated_count": len(deduped),
        "verified_count": len(real_findings),
        "verified_p0_count": len(verified_p0),
        "unverified_count": len(unverified),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results-dir", type=pathlib.Path, required=True)
    parser.add_argument("--out-dir", type=pathlib.Path, required=True)
    parser.add_argument("--repo-root", type=pathlib.Path, default=REPO_ROOT)
    args = parser.parse_args(argv)

    if not args.results_dir.is_dir():
        print(f"[FAIL] results dir not found: {args.results_dir}", file=sys.stderr)
        return 1

    summary = merge_results(args.results_dir.resolve(), args.out_dir.resolve(), args.repo_root.resolve())
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
