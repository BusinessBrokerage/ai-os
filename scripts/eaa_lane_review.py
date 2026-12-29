"""Offline pinned lane candidate review, no checkout, apply, merge or execution."""
from __future__ import annotations

import ast
from dataclasses import dataclass

from scripts.eaa_context import EXACT_REVISION, pinned_text
from scripts.eaa_edit import _body, _skeleton, _lf_lines, MAX_LINES, MAX_TEXT_BYTES
from scripts.eaa_task_manifest import inspect_manifest


@dataclass(frozen=True)
class LaneEdit:
    ticket_id: str
    commit: str
    edit_symbol: str


def _check_body(before, after, symbol):
    """Preserve exact surrounding bytes, AST signature and all other definitions."""
    old_tree, new_tree = ast.parse(before), ast.parse(after)
    old_node, new_node = _body(old_tree, symbol), _body(new_tree, symbol)
    if not before.endswith('\n') or not after.endswith('\n'):
        raise ValueError("candidate must preserve LF ending")
    old, new = _lf_lines(before), _lf_lines(after)
    old_start, new_start = old_node.body[0].lineno - 1, new_node.body[0].lineno - 1
    if (old[:old_start] != new[:new_start] or old[old_node.end_lineno:] != new[new_node.end_lineno:]
            or _skeleton(old_tree, symbol) != _skeleton(new_tree, symbol)):
        raise ValueError("candidate changes outside declared function body")
    # Conservative bounded contiguous change envelope, never discard edits.
    a, b = old[old_start:old_node.end_lineno], new[new_start:new_node.end_lineno]
    prefix = 0
    while prefix < min(len(a), len(b)) and a[prefix] == b[prefix]:
        prefix += 1
    suffix = 0
    while suffix < min(len(a), len(b)) - prefix and a[-1-suffix] == b[-1-suffix]:
        suffix += 1
    a, b = a[prefix:len(a)-suffix], b[prefix:len(b)-suffix]
    if (a == b or max(len(a), len(b)) > MAX_LINES
            or max(len("".join(a).encode()), len("".join(b).encode())) > MAX_TEXT_BYTES):
        raise ValueError("candidate edit empty or exceeds bounded envelope")
    compile(after, "<candidate>", "exec")  # syntax check, not execution
    return len(a), len(b)


def review_lane_commits(cto, manifest, edits):
    """Verify one-parent candidates against exact same current base.

    Independent fixture review only. Actual process, worktree ownership,
    credential and authorization evidence is deliberately not inferred from Git.
    """
    inspected = inspect_manifest(cto, manifest)
    base = inspected["revision"]
    tasks = {r["ticket_id"]: r for r in inspected["tasks"]}
    if (not isinstance(edits, tuple) or not 1 <= len(edits) <= 2
            or not all(isinstance(e, LaneEdit) and isinstance(e.ticket_id, str)
                       and isinstance(e.commit, str) and EXACT_REVISION.fullmatch(e.commit)
                       and isinstance(e.edit_symbol, str) for e in edits)
            or len({e.ticket_id for e in edits}) != len(edits)
            or len({e.commit for e in edits}) != len(edits)):
        raise ValueError("require 1-2 distinct exact candidate commits")
    results = []
    for edit in edits:
        task = tasks.get(edit.ticket_id)
        if (task is None or task["depends_on"] or task["status"] != "SHADOW_CANDIDATE"
                or edit.edit_symbol not in task["required_symbols"]):
            raise ValueError("candidate ticket or editable symbol not eligible")
        if cto._git("--no-replace-objects", "cat-file", "-t", edit.commit) != b"commit\n":
            raise ValueError("candidate is not commit")
        parents = cto._git("--no-replace-objects", "rev-list", "--parents", "-n", "1",
                           edit.commit).decode("ascii").split()
        if parents != [edit.commit, base]:
            raise ValueError("candidate must have exact sole base parent")
        path = task["allowed_files"][0]
        raw = cto._git("--no-replace-objects", "diff", "--raw", "-z", "--no-renames",
                       "--no-ext-diff", "--no-textconv", base, edit.commit)
        parts = raw.split(b"\0")
        if len(parts) != 3 or parts[1] != path.encode() or parts[2]:
            raise ValueError("candidate changes outside sole owned path")
        meta = parts[0].decode("ascii").split()
        if (len(meta) != 5 or meta[0] not in (":100644", ":100755")
                or meta[1] != meta[0][1:] or meta[4] != "M"):
            raise ValueError("candidate changes file type or mode")
        before, after = pinned_text(cto, base, path), pinned_text(cto, edit.commit, path)
        removed, inserted = _check_body(before["text"], after["text"], edit.edit_symbol)
        results.append({"ticket_id": edit.ticket_id, "commit": edit.commit, "path": path,
                        "edit_symbol": edit.edit_symbol, "base_sha256": before["sha256"],
                        "candidate_sha256": after["sha256"], "capsule_sha256": task["capsule_sha256"],
                        "removed_lines": removed, "inserted_lines": inserted,
                        "status": "SCOPE_CANDIDATE", "verified_success": None})
    if cto._git("rev-parse", "HEAD").decode("ascii").strip() != base:
        raise ValueError("base changed during review")
    return {"scope": "offline_commit_scope_review", "revision": base, "candidates": results,
            "decision": "HOLD", "dispatch_allowed": False, "merge_allowed": False,
            "worktree_identity_verified": False, "release_evidence": False}
