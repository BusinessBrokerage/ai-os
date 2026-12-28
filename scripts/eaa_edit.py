"""Offline exact-edit candidate validator: no repository writes, model calls or dispatch."""
from __future__ import annotations

import argparse
import ast
import difflib
import hashlib
import json
import sys

from scripts.eaa_context import ROOT, POLICIES, _resolve_symbol, pinned_text
from tools.ai_forge.cto.core import CTO, CTOError
from tools.ai_forge.policy import validate_ticket_for_local
from tools.ai_forge.queue import TaskTicket

MAX_LINES = 40
MAX_TEXT_BYTES = 4096
MAX_REQUEST_BYTES = 16384
FIELDS = {"commit", "path", "base_sha256", "first_line", "last_line", "old", "new"}
# Explicit narrow candidate allowlist. Security, policies, tests, state and
# verifier infrastructure are outside this first experiment.
ALLOWED_TARGETS = frozenset({"tools/ai_forge/layers.py", "tools/ai_forge/model_manager.py",
                             "tools/ai_forge/r4_shadow.py"})


def _eligible(ticket: TaskTicket) -> str:
    if (ticket.tier != "tier2_builder" or validate_ticket_for_local(ticket.to_dict())
            or len(ticket.target_files) != 1 or ticket.target_files[0] not in ALLOWED_TARGETS):
        raise ValueError("ticket is not an allowed single-file builder candidate")
    return ticket.target_files[0]


def _lf_lines(value: str) -> list[str]:
    parts = value.split("\n")
    return [line + "\n" for line in parts[:-1]] + ([parts[-1]] if parts[-1] else [])


def _text(value: object, *, allow_empty: bool = False) -> list[str]:
    if not isinstance(value, str) or (not value and not allow_empty):
        raise ValueError("replacement requires exact text")
    if (len(value.encode("utf-8")) > MAX_TEXT_BYTES or "\r" in value or "\0" in value
            or value.startswith("\ufeff") or (value and not value.endswith("\n"))):
        raise ValueError("replacement must be bounded UTF-8 LF complete lines")
    lines = _lf_lines(value)
    if len(lines) > MAX_LINES or any(not line.endswith("\n") for line in lines):
        raise ValueError("replacement line limit or invalid separator")
    return lines


def _body(tree: ast.Module, symbol: str):
    node = _resolve_symbol(tree.body, symbol)
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or not node.body:
        raise ValueError("approved scope must be a function or method body")
    if node.body[0].lineno <= node.lineno:
        raise ValueError("inline function bodies are not supported")
    return node


def _skeleton(tree: ast.Module, symbol: str) -> str:
    node = _body(tree, symbol)
    node.body = [ast.Pass()]
    return ast.dump(tree, include_attributes=False)


def validate_candidate(cto: CTO, revision: str, ticket: TaskTicket, symbol: str, request: dict) -> dict:
    """Return a proposed exact diff, not approval; never apply or run the verifier."""
    path = _eligible(ticket)
    if not isinstance(request, dict) or set(request) != FIELDS:
        raise ValueError("unexpected or missing candidate fields")
    source = pinned_text(cto, revision, path)
    if (request["commit"] != revision or request["path"] != path
            or request["base_sha256"] != source["sha256"]):
        raise ValueError("candidate base or target mismatch")
    first, last = request["first_line"], request["last_line"]
    if type(first) is not int or type(last) is not int or not 1 <= first <= last:
        raise ValueError("invalid exact line range")
    old, new = _text(request["old"]), _text(request["new"], allow_empty=True)
    before = source["text"]
    if not before.endswith("\n"):
        raise ValueError("source must end in LF")
    lines = _lf_lines(before)
    tree = ast.parse(before)
    node = _body(tree, symbol)
    if not node.body[0].lineno <= first <= last <= node.end_lineno:
        raise ValueError("edit exceeds independently selected function body")
    if len(old) != last - first + 1 or lines[first - 1:last] != old or old == new:
        raise ValueError("exact base text mismatch or no-op")
    after = "".join(lines[:first - 1] + new + lines[last:])
    try:
        after_tree = ast.parse(after)
        compile(after, path, "exec")  # Syntax/scope check only; never execute.
    except SyntaxError as exc:
        raise ValueError("candidate Python syntax invalid") from exc
    if _skeleton(tree, symbol) != _skeleton(after_tree, symbol):
        raise ValueError("candidate changes source outside approved body or changes signature")
    policies = {name: pinned_text(cto, revision, name)["sha256"] for name in POLICIES}
    diff = "".join(difflib.unified_diff(lines, _lf_lines(after),
                                        fromfile=f"a/{path}", tofile=f"b/{path}"))
    return {"status": "SHADOW_CANDIDATE", "scope": "offline_not_authorization", "ticket_id": ticket.id,
            "revision": revision, "path": path, "symbol": symbol,
            "base_sha256": source["sha256"], "candidate_sha256": hashlib.sha256(after.encode()).hexdigest(),
            "policy_hashes": policies, "verify_cmd_sha256": hashlib.sha256(ticket.verify_cmd.encode()).hexdigest(),
            "removed_lines": len(old), "inserted_lines": len(new), "diff": diff,
            "verified_success": None, "execution_authorized": False, "applied": False}


def deterministic_replacement(cto: CTO, revision: str, ticket: TaskTicket, symbol: str,
                              old: str, new: str) -> dict:
    """Find one exact complete-line rule in a selected body; ambiguity is HOLD."""
    path = _eligible(ticket)
    source = pinned_text(cto, revision, path)
    lines = _lf_lines(source["text"])
    old_lines = _text(old)
    _text(new, allow_empty=True)
    node = _body(ast.parse(source["text"]), symbol)
    matches = [i for i in range(node.body[0].lineno - 1, node.end_lineno - len(old_lines) + 1)
               if lines[i:i + len(old_lines)] == old_lines]
    if len(matches) != 1:
        raise ValueError("exact transformation absent or ambiguous")
    first = matches[0] + 1
    request = {"commit": revision, "path": path, "base_sha256": source["sha256"],
               "first_line": first, "last_line": first + len(old_lines) - 1, "old": old, "new": new}
    result = validate_candidate(cto, revision, ticket, symbol, request)
    result["method"] = "deterministic_exact_replacement"
    return result


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--ticket-id", required=True)
    parser.add_argument("--symbol", required=True)
    parser.add_argument("--deterministic", action="store_true", help="stdin contains exact old/new lines")
    args = parser.parse_args(argv)
    try:
        raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
        if len(raw) > MAX_REQUEST_BYTES:
            raise ValueError("request exceeds byte limit")
        request = json.loads(raw, object_pairs_hook=_unique_pairs)
        cto = CTO(ROOT)
        queue = json.loads(pinned_text(cto, args.revision, "tasks/queue.json")["text"])
        matches = [row for row in queue["tickets"] if row["id"] == args.ticket_id]
        if len(matches) != 1:
            raise ValueError("ticket missing or ambiguous at pinned revision")
        ticket = TaskTicket.from_dict(matches[0])
        if args.deterministic:
            if not isinstance(request, dict) or set(request) != {"old", "new"}:
                raise ValueError("deterministic rule must contain old and new only")
            result = deterministic_replacement(cto, args.revision, ticket, args.symbol, request["old"], request["new"])
        else:
            result = validate_candidate(cto, args.revision, ticket, args.symbol, request)
    except (ValueError, KeyError, TypeError, SyntaxError, UnicodeError, CTOError) as exc:
        print(json.dumps({"status": "HOLD", "reason": str(exc), "execution_authorized": False}))
        return 2
    print(json.dumps(result, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
