"""Offline line-verified Git diff review pack generator for the Virtual CTO."""

from __future__ import annotations

import pathlib
import re
from typing import Any

from .core import CTO, CTOError

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _validate_ref(ref: str, label: str) -> str:
    cleaned = ref.strip()
    if not cleaned or cleaned.startswith("-"):
        raise CTOError(f"Invalid Git {label} ref: {ref!r}")
    return cleaned


def _estimate_tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4) if text else 0


def _extract_invariants(repo_root: pathlib.Path) -> list[str]:
    llms_path = repo_root / "llms.txt"
    if not llms_path.is_file():
        return []
    out: list[str] = []
    in_section = False
    for line in llms_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("HARD_INVARIANTS:"):
            in_section = True
            continue
        if in_section and line and not line.startswith("- "):
            break
        if in_section and line.startswith("- "):
            out.append(line)
    return out


def _parse_numstat(raw: bytes) -> dict[str, tuple[str, str]]:
    stats: dict[str, tuple[str, str]] = {}
    for line in raw.decode("utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        parts = line.split("\t", 2)
        if len(parts) == 3:
            stats[parts[2].replace("\\", "/")] = (parts[0], parts[1])
    return stats


def _read_revision_lines(cto: CTO, commit: str, rel: str) -> list[str] | None:
    try:
        raw = cto._git("show", f"{commit}:{rel}")
    except CTOError:
        return None
    return raw.decode("utf-8", errors="replace").splitlines()


def _annotate_diff_line(
    line: str,
    rel: str,
    new_ln: int,
    file_lines: list[str] | None,
) -> tuple[str, int, int]:
    """Annotate one hunk body line and verify against the target revision when present."""
    if line.startswith("\\ "):
        return line, new_ln, 0
    if line.startswith("-"):
        return f"    |-{line[1:]}", new_ln, 0
    if line.startswith(("+", " ")):
        marker = "+" if line.startswith("+") else " "
        body = line[1:]
        if file_lines is not None:
            if new_ln < 1 or new_ln > len(file_lines):
                raise CTOError(f"Line out of range in {rel}:{new_ln}")
            actual = file_lines[new_ln - 1]
            if actual != body:
                raise CTOError(f"Line mismatch in {rel}:{new_ln} ({marker}): diff != commit")
            return f"{new_ln:4d}|{marker}{body}", new_ln + 1, 1
        return f"{new_ln:4d}|{marker}{body}", new_ln + 1, 0
    raise CTOError(f"Unexpected diff hunk line in {rel}: {line!r}")


def _annotate_file_diff(
    cto: CTO,
    base_commit: str,
    head_commit: str,
    rel: str,
    stat_pair: tuple[str, str],
) -> tuple[str, int]:
    added, deleted = stat_pair
    if added == "-" or deleted == "-":
        return "[binary diff omitted]", 0
    raw_diff = cto._git("diff", "-U3", "--no-renames", f"{base_commit}..{head_commit}", "--", rel)
    diff_text = raw_diff.decode("utf-8", errors="replace")
    if not diff_text.strip():
        return "[empty diff]", 0
    file_lines = _read_revision_lines(cto, head_commit, rel)
    out_lines: list[str] = []
    in_hunk = False
    new_ln = 0
    verified = 0
    for line in diff_text.splitlines():
        hunk_match = HUNK_RE.match(line)
        if hunk_match:
            in_hunk = True
            new_ln = int(hunk_match.group(1))
            out_lines.append(line)
            continue
        if not in_hunk:
            out_lines.append(line)
            continue
        rendered, new_ln, count = _annotate_diff_line(line, rel, new_ln, file_lines)
        out_lines.append(rendered)
        verified += count
    return "\n".join(out_lines), verified


def build_review_pack(cto: CTO, *, base: str, head: str = "HEAD") -> dict[str, Any]:
    """Build a deterministic, line-verified, token-counted review pack offline."""
    base_ref = _validate_ref(base, "base")
    head_ref = _validate_ref(head, "head")
    base_commit = cto._git("rev-parse", "--verify", f"{base_ref}^{{commit}}").decode("ascii").strip()
    head_commit = cto._git("rev-parse", "--verify", f"{head_ref}^{{commit}}").decode("ascii").strip()
    names_raw = cto._git("diff", "--name-only", "--no-renames", f"{base_commit}..{head_commit}")
    changed = [
        ln.strip().replace("\\", "/")
        for ln in names_raw.decode("utf-8", errors="replace").splitlines()
        if ln.strip()
    ]
    numstat = _parse_numstat(
        cto._git("diff", "--numstat", "--no-renames", f"{base_commit}..{head_commit}")
    )
    invariants = _extract_invariants(cto.repo_root)
    sections: list[str] = [
        "<!-- STATIC_CACHE_PREFIX_START -->",
        f"# Review Pack (`{base_commit[:7]}..{head_commit[:7]}`)",
        "",
        f"- **Base:** `{base_commit}` (`{base_ref}`)",
        f"- **Head:** `{head_commit}` (`{head_ref}`)",
        f"- **Files changed:** {len(changed)}",
        "- **CI status:** `UNKNOWN`",
        "- **Approval status:** `UNKNOWN`",
        "- **Scope:** Offline Git diff pack only; line numbers verified against target commit.",
        "",
        "## Hard Invariants (`llms.txt`)",
        *(invariants or ["- (llms.txt HARD_INVARIANTS not found)"]),
        "<!-- STATIC_CACHE_PREFIX_END -->",
        "",
        "## Annotated Unified Diff",
    ]
    total_verified = 0
    for rel in changed:
        pair = numstat.get(rel, ("?", "?"))
        annotated, verified = _annotate_file_diff(cto, base_commit, head_commit, rel, pair)
        total_verified += verified
        sections.extend([f"### DIFF: `{rel}` (`+{pair[0]}/-{pair[1]}`)", "```diff", annotated, "```", ""])
    markdown = "\n".join(sections).rstrip("\n") + "\n"
    return {
        "base": base_commit,
        "head": head_commit,
        "files_changed": len(changed),
        "verified_lines": total_verified,
        "estimated_tokens": _estimate_tokens(markdown),
        "ci_status": "UNKNOWN",
        "approval_status": "UNKNOWN",
        "markdown": markdown,
    }
