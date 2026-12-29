"""Git-pinned, offline symbol retrieval and compact capsule comparison.

Experimental fixture tool; never calls an LLM, verifies code, or authorizes work.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
import re
import tokenize
from pathlib import Path

from tools.ai_forge.cto.core import CTO
from tools.ai_forge.policy import estimate_tokens, prompt_limit_for_tier, validate_ticket_for_local
from tools.ai_forge.queue import TaskTicket

ROOT = Path(__file__).resolve().parents[1]
MAX_SOURCE_BYTES = 2 * 1024 * 1024
EXACT_REVISION = re.compile(r"[0-9a-f]{40}")
SAFE_PATH = re.compile(r"[a-zA-Z0-9_.\-/]+")
POLICIES = ("AGENTS.md", "llms.txt")
TRUST = "REPO_PINNED_UNVERIFIED"
SYMBOL_TYPES = (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)


def _pinned_text(cto: CTO, revision: str, path: str, *, checked_commit: bool = False) -> dict:
    """Read only one regular Git blob; no working-tree fallback."""
    if not EXACT_REVISION.fullmatch(revision):
        raise ValueError("exact commit required")
    if (not SAFE_PATH.fullmatch(path) or
            any(part in ("", ".", "..") for part in path.split("/"))):
        raise ValueError("unsafe source path")
    if not checked_commit and cto._git("--no-replace-objects", "cat-file", "-t", revision) != b"commit\n":
        raise ValueError("revision is not a commit")
    entry = cto._git("--no-replace-objects", "ls-tree", "-z", revision, "--", path)
    if entry.count(b"\0") != 1 or not entry.endswith(b"\0"):
        raise ValueError("source is missing or ambiguous")
    meta, name = entry[:-1].split(b"\t", 1)
    mode, kind, object_id = meta.decode("ascii").split()
    if name.decode("utf-8") != path or mode not in ("100644", "100755") or kind != "blob":
        raise ValueError("source must be an exact regular Git blob")
    size = int(cto._git("--no-replace-objects", "cat-file", "-s", object_id))
    if not 0 <= size <= MAX_SOURCE_BYTES:
        raise ValueError("source size exceeds offline limit")
    raw = cto._git("--no-replace-objects", "cat-file", "blob", object_id)
    if hashlib.sha1(f"blob {size}\0".encode("ascii") + raw, usedforsecurity=False).hexdigest() != object_id:
        raise ValueError("Git blob identity mismatch")
    if len(raw) != size or b"\r" in raw or b"\0" in raw or raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError("source is not exact UTF-8 LF text")
    return {"path": path, "commit": revision, "blob": object_id,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "trust": TRUST, "text": raw.decode("utf-8")}


def pinned_text(cto: CTO, revision: str, path: str) -> dict:
    return _pinned_text(cto, revision, path)


class PinnedSnapshot:
    """Bounded per-comparison cache of exact immutable Git blobs, never live state.

    Each instance is bound to a single CTO and full commit. Callers create a
    fresh instance for another revision; returned dicts cannot mutate cache.
    """
    MAX_FILES = 32
    MAX_BYTES = 8 * 1024 * 1024

    def __init__(self, cto: CTO, revision: str):
        if (not EXACT_REVISION.fullmatch(revision) or
                cto._git("--no-replace-objects", "cat-file", "-t", revision) != b"commit\n"):
            raise ValueError("exact commit required")
        self._cto, self._revision = cto, revision
        self._root = cto.repo_root
        self._cache = {}
        self._bytes = 0

    @property
    def cto(self):
        return self._cto

    @property
    def revision(self):
        return self._revision

    def read(self, path: str) -> dict:
        if self.cto.repo_root != self._root:
            raise ValueError("snapshot repository changed")
        if path not in self._cache:
            if len(self._cache) >= self.MAX_FILES:
                raise ValueError("snapshot file limit exceeded")
            value = _pinned_text(self.cto, self.revision, path, checked_commit=True)
            size = len(value["text"].encode("utf-8"))
            if self._bytes + size > self.MAX_BYTES:
                raise ValueError("snapshot byte limit exceeded")
            self._cache[path] = value
            self._bytes += size
        return dict(self._cache[path])


def _resolve_symbol(body: list[ast.stmt], symbol: str) -> ast.AST:
    parts = symbol.split(".")
    if not all(part.isidentifier() for part in parts):
        raise ValueError("invalid qualified symbol")
    for part in parts:
        matches = [node for node in body if isinstance(node, SYMBOL_TYPES) and node.name == part]
        if len(matches) != 1:
            raise ValueError(f"missing or ambiguous symbol: {symbol}")
        node = matches[0]
        body = node.body
    return node


def _nominate_symbols(tree: ast.Module, seeds: list[str]) -> list[str]:
    """Bounded lexical candidates, NOT Python binding or dependency resolution.

    Consider loaded names matching top-level definitions, transitively. Imports,
    assignments, attributes, dynamic calls and shadowing remain unresolved.
    Ambiguous definitions or an oversized candidate set fail rather than trim.
    """
    definitions = {}
    for node in tree.body:
        if isinstance(node, SYMBOL_TYPES):
            definitions.setdefault(node.name, []).append(node)
    selected = set(seeds)
    pending = list(seeds)
    while pending:
        symbol = pending.pop()
        node = _resolve_symbol(tree.body, symbol)
        names = {item.id for item in ast.walk(node)
                 if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load)}
        for name in sorted(names & definitions.keys()):
            if len(definitions[name]) != 1:
                raise ValueError(f"ambiguous nominated definition: {name}")
            if name in selected:
                continue
            if len(selected) >= 16:
                raise ValueError("dependency candidate symbol limit exceeded")
            selected.add(name)
            pending.append(name)
    return sorted(selected)


def symbol_spans(source: dict, symbols: list[str]) -> list[dict]:
    """Parse once, retrieve complete explicit definitions and exact decorator spans."""
    return _symbol_spans(source, symbols, ast.parse(source["text"], filename=source["path"]))


def _symbol_spans(source: dict, symbols: list[str], tree: ast.Module) -> list[dict]:
    lines = source["text"].split("\n")
    tokens = None
    spans = []
    for symbol in symbols:
        node = _resolve_symbol(tree.body, symbol)
        first = node.lineno
        if node.decorator_list:
            # AST decorator expressions can begin on a later line than their @.
            if tokens is None:
                tokens = list(tokenize.generate_tokens(io.StringIO(source["text"]).readline))
            first_expression = node.decorator_list[0]
            candidates = [token.start[0] for token in tokens
                          if token.type == tokenize.OP and token.string == "@"
                          and token.start[1] == node.col_offset
                          and token.start <= (first_expression.lineno, first_expression.col_offset)]
            if not candidates:
                raise ValueError("decorator source cannot be established")
            first = max(candidates)
        last = node.end_lineno
        content = "\n".join(lines[first - 1:last]) + ("\n" if last < len(lines) else "")
        spans.append({**{key: source[key] for key in ("path", "commit", "blob", "sha256", "trust")},
                      "symbol": symbol, "first_line": first, "last_line": last, "text": content})
    return spans


def symbol_span(source: dict, symbol: str) -> dict:
    return symbol_spans(source, [symbol])[0]

def _encode(data: dict) -> str:
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def compare_capsule(cto: CTO, revision: str, ticket: TaskTicket, symbols: list[str], *,
                    context_limit: int = 8192, completion_reserve: int = 2048,
                    harness_reserve: int = 512, snapshot: PinnedSnapshot | None = None,
                    expand_candidates: bool = False) -> dict:
    """Compare full-file vs exact selected-symbol representations of the same task.

    The caller supplies required symbols; optional lexical nominations are not
    dependency completeness or proof of model success. All policy/tool inputs remain
    present in both variants. The verifier command is data, never executed here.
    """
    if (ticket.tier != "tier2_builder" or validate_ticket_for_local(ticket.to_dict())
            or len(ticket.target_files) != 1):
        raise ValueError("only a policy-eligible single-file builder fixture is supported")
    path = ticket.target_files[0]
    if not path.endswith(".py") or not path.startswith(("tools/ai_forge/", "scripts/")):
        raise ValueError("only explicitly scoped Python source is supported")
    if not symbols or len(symbols) > 16 or len(set(symbols)) != len(symbols):
        raise ValueError("provide 1-16 distinct required symbols")
    if (type(context_limit) is not int or type(completion_reserve) is not int
            or type(harness_reserve) is not int or not 1 <= context_limit <= 8192
            or completion_reserve < 1 or harness_reserve < 1
            or completion_reserve + harness_reserve >= context_limit):
        raise ValueError("invalid context and reserves")
    if snapshot is not None and (snapshot.cto is not cto or snapshot.revision != revision):
        raise ValueError("snapshot revision or repository mismatch")
    read = snapshot.read if snapshot is not None else lambda name: pinned_text(cto, revision, name)
    source = read(path)
    if type(expand_candidates) is not bool:
        raise ValueError("invalid candidate expansion flag")
    tree = ast.parse(source["text"], filename=source["path"])
    selected = _nominate_symbols(tree, symbols) if expand_candidates else symbols
    spans = sorted(_symbol_spans(source, selected, tree),
                   key=lambda span: (span["first_line"], span["last_line"]))
    # Reject overlapping selections instead of counting the same source twice.
    if any(left["last_line"] >= right["first_line"] for left, right in zip(spans, spans[1:])):
        raise ValueError("overlapping required symbol spans")
    policies = [read(name) for name in POLICIES]
    metadata = {
        "scope": "shadow_only_not_authorization",
        "task": {key: ticket.to_dict()[key] for key in
                 ("id", "title", "tier", "target_files", "goal", "constraints", "verify_cmd")},
        "policies": policies,
        "required_symbols": sorted(symbols),
        "output_contract": "Candidate only. Never change verifier or protected paths. No execution authorization.",
    }
    if expand_candidates:
        metadata["dependency_navigation"] = {
            "mode": "lexical_same_file_candidates_only",
            "nominated_symbols": sorted(set(selected) - set(symbols)),
            "dependency_completeness": "UNKNOWN",
        }
    full = _encode({**metadata, "source": [source]})
    # One exact provenance record per source, not per symbol. Span offsets
    # still refer to that pinned blob, with verbatim source text.
    provenance = {key: source[key] for key in ("path", "commit", "blob", "sha256", "trust")}
    compact = _encode({**metadata, "source_provenance": provenance,
                       "source": [{key: span[key] for key in ("symbol", "first_line", "last_line", "text")}
                                  for span in spans]})
    full_tokens, compact_tokens = estimate_tokens(full), estimate_tokens(compact)
    limit = min(prompt_limit_for_tier(ticket.tier), context_limit - completion_reserve - harness_reserve)
    return {
        "scope": "offline_fixture_only",
        "status": "HOLD" if compact_tokens > limit or compact_tokens >= full_tokens else "SHADOW_CANDIDATE",
        "reason": ("estimated input exceeds budget" if compact_tokens > limit else
                   "no estimated input reduction" if compact_tokens >= full_tokens else
                   "estimated smaller representation; correctness unverified"),
        "commit": revision, "ticket_id": ticket.id,
        "source_sha256": source["sha256"],
        "policy_hashes": {item["path"]: item["sha256"] for item in policies},
        "required_symbols": sorted(symbols),
        "retrieved_symbols": sorted(span["symbol"] for span in spans),
        "spans": [{key: value for key, value in span.items() if key != "text"} for span in spans],
        "full_estimated_tokens": full_tokens, "compact_estimated_tokens": compact_tokens,
        "estimated_input_reduction": 1 - compact_tokens / full_tokens,
        "input_budget_estimate": limit,
        "context_limit": context_limit, "completion_reserve": completion_reserve,
        "harness_reserve": harness_reserve,
        "token_estimator": "Existing Forge character heuristic; actual tokenizer usage unmeasured",
        "verified_success": None, "dependency_completeness": "UNKNOWN",
        "compact_capsule": compact,
        **({"dependency_navigation": metadata["dependency_navigation"]} if expand_candidates else {}),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--ticket-id", required=True)
    parser.add_argument("--symbol", action="append", required=True)
    parser.add_argument("--emit-capsule", action="store_true", help="Print source in local output only")
    parser.add_argument("--expand-candidates", action="store_true",
                        help="Include bounded same-file lexical nominations; completeness remains unknown")
    args = parser.parse_args(argv)
    cto = CTO(ROOT)
    snapshot = PinnedSnapshot(cto, args.revision)
    queue = json.loads(snapshot.read("tasks/queue.json")["text"])
    matches = [row for row in queue["tickets"] if row["id"] == args.ticket_id]
    if len(matches) != 1:
        parser.error("ticket missing or ambiguous at pinned revision")
    result = compare_capsule(cto, args.revision, TaskTicket.from_dict(matches[0]), args.symbol,
                             snapshot=snapshot, expand_candidates=args.expand_candidates)
    if not args.emit_capsule:
        result.pop("compact_capsule")
    print(json.dumps(result, indent=2, allow_nan=False))
    return 0 if result["status"] == "SHADOW_CANDIDATE" else 2


if __name__ == "__main__":
    raise SystemExit(main())
