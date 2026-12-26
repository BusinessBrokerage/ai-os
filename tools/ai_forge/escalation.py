"""Generates <= 1,500-token Cloud Escalation Packs on policy block or 2 local failures."""

from __future__ import annotations

import pathlib

from .policy import ESCALATION_MAX_CHARS, estimate_tokens
from .queue import TaskTicket


def _dedup_lines(lines: list[str]) -> list[str]:
    """Collapse consecutive identical lines into a single entry with a count suffix.

    OPT-097: deduplicate repetitive compiler error lines so the escalation pack
    preserves root-cause diagnostics within the 1,500-token cap.
    """
    if not lines:
        return []
    result: list[str] = []
    prev: str | None = None
    count = 0
    for line in lines:
        if line == prev:
            count += 1
        else:
            if prev is not None:
                result.append(prev if count == 1 else f"{prev}  [x{count}]")
            prev = line
            count = 1
    if prev is not None:
        result.append(prev if count == 1 else f"{prev}  [x{count}]")
    return result


def _tail_lines(text: str, max_lines: int = 40) -> str:
    lines = text.strip().splitlines()
    lines = _dedup_lines(lines)
    if len(lines) <= max_lines:
        return "\n".join(lines)
    return "\n".join(lines[-max_lines:])


def build_escalation_pack(
    repo_root: pathlib.Path,
    ticket: TaskTicket,
    attempted_diffs: str,
    error_output: str,
    out_dir: pathlib.Path,
    reason: str = "max_local_attempts_exhausted",
) -> pathlib.Path:
    """Writes a compact markdown escalation pack strictly capped at <= 1,500 tokens."""
    out_dir.mkdir(parents=True, exist_ok=True)
    llms_path = repo_root / "llms.txt"
    invariants = ""
    if llms_path.exists():
        lines = llms_path.read_text(encoding="utf-8").splitlines()[:18]
        invariants = "\n".join(lines)

    filtered_error = _tail_lines(error_output, 40)
    targets = ", ".join(ticket.target_files)

    sections = [
        f"# Cloud Escalation Pack — {ticket.id}",
        f"- **Title:** {ticket.title}",
        f"- **Reason:** {reason}",
        f"- **Target Files:** `{targets}`",
        f"- **Verify Command:** `{ticket.verify_cmd}`",
        f"- **Local Attempts Used:** {ticket.attempts}/{ticket.max_attempts}",
        "",
        "## Goal",
        ticket.goal.strip(),
        "",
        "## Relevant Repo Invariants (`llms.txt`)",
        "```text",
        invariants or "(llms.txt not found)",
        "```",
        "",
        "## Filtered Tier 0 Error (Last 40 Lines)",
        "```text",
        filtered_error or "(no error output)",
        "```",
        "",
        "## Minimal Attempted Diff",
        "```diff",
        attempted_diffs.strip() or "(no diff produced)",
        "```",
        "",
        "## Request",
        "Review the minimal diff and error above. Provide the smallest safe patch only.",
    ]

    content = "\n".join(sections) + "\n"
    if len(content) > ESCALATION_MAX_CHARS:
        marker = "\n... [truncated to stay <= 1,500-token escalation cap] ...\n"
        keep = max(0, ESCALATION_MAX_CHARS - len(marker))
        content = content[:keep] + marker

    assert estimate_tokens(content) <= 1_500 or len(content) <= ESCALATION_MAX_CHARS

    out_path = out_dir / f"{ticket.id}.md"
    out_path.write_text(content, encoding="utf-8")
    return out_path
