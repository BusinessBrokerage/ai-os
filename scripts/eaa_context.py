"""Git-pinned, offline symbol retrieval and compact capsule comparison.

Experimental fixture tool; never calls an LLM, verifies code, or authorizes work.
"""

from __future__ import annotations

import argparse
import ast
from collections import Counter
import hashlib
import io
import json
import re
import sys
import tokenize
import tomllib
from pathlib import Path

from tools.ai_forge.cto.core import CTO, CTOError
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
    # Long tree metadata includes the immutable blob size. Bound it before
    # reading content, without a second cat-file metadata subprocess.
    entry = cto._git("--no-replace-objects", "ls-tree", "-l", "-z", revision, "--", path)
    if entry.count(b"\0") != 1 or not entry.endswith(b"\0"):
        raise ValueError("source is missing or ambiguous")
    meta, name = entry[:-1].split(b"\t", 1)
    fields = meta.decode("ascii").split()
    if len(fields) != 4:
        raise ValueError("invalid tree blob metadata")
    mode, kind, object_id, size_text = fields
    if (name.decode("utf-8") != path or mode not in ("100644", "100755")
            or kind != "blob" or not EXACT_REVISION.fullmatch(object_id)):
        raise ValueError("source must be an exact regular Git blob")
    if not re.fullmatch(r"0|[1-9][0-9]*", size_text):
        raise ValueError("invalid tree blob size")
    # Reject long integers before conversion, including malicious metadata.
    if len(size_text) > len(str(MAX_SOURCE_BYTES)):
        raise ValueError("source size exceeds offline limit")
    size = int(size_text)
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


# Stable, reviewed common engineering pipeline. This is classification of a
# fixed candidate source set, not a workflow graph or a task scheduler.
STUDIO_PIPELINE = (
    ("01", "Discover", "Find existing code, requirements and prior lessons",
     ("scripts/eaa_context.py", "tools/ai_forge/cto/core.py")),
    ("02", "Plan", "Define a bounded task and acceptance evidence",
     ("scripts/eaa_task_manifest.py", "tools/ai_forge/policy.py")),
    ("03", "Check", "Check inputs, permissions, quotas and host capacity",
     ("tools/ai_forge/governor.py", "tools/ai_forge/provider_advice.py")),
    ("04", "Assign", "Select a qualified tool or model",
     ("tools/ai_forge/router.py", "tools/ai_forge/engine.py")),
    ("05", "Execute", "Use only an authorized bounded execution route",
     ("tools/ai_forge/cli.py", "tools/ai_forge/backends.py")),
    ("06", "Verify", "Run deterministic checks and independent evidence validation",
     ("scripts/validate.py", "tools/ai_forge/judge.py")),
    ("07", "Review", "Review the exact candidate and reconcile changes",
     ("scripts/eaa_lane_review.py", "scripts/eaa_studio_proposal.py")),
    ("08", "Learn", "Record outcomes, failures and measured improvements",
     ("tools/ai_forge/ledger.py", "tools/ai_forge/bench_db.py", "scripts/eaa_profile.py")),
)
# Non-Python families are reviewed manifest/text-anchor inventories, not AST
# parsers. Never infer a call graph, execute a package script, or run Cargo to
# collect them. Each family has a separate bounded pinned snapshot.
RUST_TARGETS = {
    "crates/ai-osd-core": (("lib", "src/lib.rs"),),
    "crates/ai-hw-probe": (("bin", "src/main.rs"),),
    "crates/ai-osd": (("bin", "src/main.rs"),),
    "crates/ai-osd-pilot": (("lib", "src/lib.rs"), ("bin", "src/main.rs")),
    "crates/ai-ctl": (("bin", "src/main.rs"),),
    "crates/libaios": (("lib", "src/lib.rs"),),
}
# stage, exact path, source kind, reviewed (stable ID, exact complete line)
CROSS_MAP_CATALOG = {
    "studio-js": (
        ("02", "studio/package.json", "js_manifest", ()),
        ("03", "studio/collector.js", "text", (
            ("studio-frame", "export function studioFrame(request, state) {"),
            ("collector", "export function serveCollector(server, snapshot) {"),
            ("dashboard-collector", "export function serveDashboardCollector(server, snapshot) {"))),
        ("03", "studio/egress-policy.js", "text", (("egress", "export async function authorizeEgress(purpose, { contextProvider, hints = {} } = {}) {"),)),
        ("04", "studio/cloud-edge.js", "text", (("cloud-overflow", "export async function dispatchCloudOverflow("),)),
        ("05", "studio/server.js", "text", (
            ("acceleration-route", "app.get('/api/engineering-acceleration', (_req, res) => {"),
            ("performance-route", "app.get('/api/performance-registry', (req, res) => {"))),
        ("05", "studio/local-assistance.js", "text", (("assistance", "export function localAssistanceHandler(executeTurn) {"),)),
        ("05", "studio/public/app.js", "text", ()),
        ("06", "studio/tests/studio.test.mjs", "text", ()),
        ("06", "studio/tests/performance-statistics.test.mjs", "text", ()),
        ("07", "studio/eaa-evidence.js", "text", (("evidence-read", "export function readEaaEvidence(root) {"),)),
        ("08", "studio/performance-registry.js", "text", (
            ("registry", "export function performanceRegistry(eaa) {"),
            ("navigation", "export function performanceNavigation(registry, operationId = null) {"))),
        ("08", "studio/performance-statistics.js", "text", ()),
    ),
    "rust": (
        ("02", "Cargo.toml", "rust_workspace", ()),
        *(("02", member + "/Cargo.toml", "rust_package", ()) for member in RUST_TARGETS),
        ("03", "crates/ai-osd-core/src/hardware.rs", "text", (("compute-profile", "pub fn compute_profile(input: &HardwareProbeInput) -> HardwareProfile {"),)),
        ("03", "crates/ai-osd-core/src/intent.rs", "text", ()),
        ("03", "crates/ai-osd-core/src/sandbox.rs", "text", ()),
        ("03", "crates/ai-osd/src/egress.rs", "text", (("egress-respond", "pub fn respond("),)),
        ("04", "crates/ai-osd-core/src/lib.rs", "text", (
            ("hardware-module", "pub mod hardware;"), ("intent-module", "pub mod intent;"), ("sandbox-module", "pub mod sandbox;"))),
        ("05", "crates/ai-osd/src/main.rs", "text", (("daemon-main", "fn main() {"),)),
        ("05", "crates/ai-osd/src/worker.rs", "text", (("worker", "pub fn run_confined_worker("),)),
        ("05", "crates/ai-osd-core/src/protocol.rs", "text", ()),
        ("05", "crates/ai-ctl/src/main.rs", "text", (("cli-main", "fn main() -> Result<(), Box<dyn std::error::Error>> {"),)),
        ("05", "crates/ai-hw-probe/src/main.rs", "text", (("probe-main", "fn main() {"),)),
        ("05", "crates/ai-osd-pilot/src/main.rs", "text", (("pilot-main", "fn main() {"),)),
        ("05", "crates/ai-osd-pilot/src/lib.rs", "text", ()),
        ("05", "crates/libaios/src/lib.rs", "text", ()),
    ),
    "shell-native": (
        ("03", "scripts/qemu-preflight.sh", "text", (("bash-shebang", "#!/usr/bin/env bash"),)),
        ("03", "tools/ai_forge/fixtures/windows_service_preflight.ps1", "text", ()),
        ("05", "tools/ai_forge/fixtures/windows_service_w3b_native_sampling_parent_candidate.cpp", "text", (("sampling-wmain", "int wmain(int argc,wchar_t**argv){"),)),
        ("05", "tools/ai_forge/fixtures/windows_egress_inert_candidate.cpp", "text", (("inert-wmain", "int wmain(int argc,wchar_t**argv){"),)),
        ("05", "tools/ai_forge/fixtures/windows_service_w3b_native_boundary.cs", "text", (("boundary-class", "internal sealed partial class W3BProtectedBoundaryDraft : E.Boundary, IDisposable {"),)),
        ("05", "tools/ai_forge/fixtures/windows_service_w3c_native_journal_boundary.cs", "text", (("journal-boundary-class", "internal sealed partial class W3BProtectedBoundaryDraft {"),)),
        ("06", "scripts/local-ci.ps1", "text", (("stop-on-error", "$ErrorActionPreference = 'Stop'"),)),
        ("06", "scripts/local-ci.sh", "text", (("sh-shebang", "#!/bin/sh"),)),
        ("06", "os/scripts/ai-os-boot-verify.sh", "text", (("bash-shebang", "#!/usr/bin/env bash"),)),
        ("06", "os/greenboot/20-ai-os-health.sh", "text", (("bash-shebang", "#!/usr/bin/env bash"),)),
        ("07", "tools/ai_forge/w3b_lifecycle_build.py", "text", (("extract-helper", "def extract_precompiled_helper(script: bytes) -> bytes:"),)),
    ),
}
MAP_FAMILIES = ("python", *CROSS_MAP_CATALOG)

MAX_MAP_AST_NODES = 250_000
MAX_MAP_DEFINITIONS = 2_000
MAX_MAP_CALLS = 10_000
MAX_MAP_SCOPE_DEPTH = 64
MAX_MAP_SUMMARY_BYTES = 64 * 1024
MAX_MAP_DETAIL_BYTES = 512 * 1024
MAX_MAP_CENSUS_BYTES = 512 * 1024
MAX_MAP_CENSUS_PATHS = 2048


def _call_hint(node: ast.AST) -> tuple[str, str | None]:
    """Lexical name/attribute spelling only: never infer a destination."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        if len(parts) > 8:
            return "dynamic", None
        node = node.value
    if not isinstance(node, ast.Name):
        return "dynamic", None
    parts.append(node.id)
    hint = ".".join(reversed(parts))
    if len(hint.encode("utf-8")) > 256:
        return "dynamic", None
    return ("attribute" if len(parts) > 1 else "name"), hint


def _map_location(node: ast.AST) -> dict:
    # Python AST column offsets are UTF-8 bytes, not character positions.
    return {"first_line": node.lineno, "first_column_byte": node.col_offset,
            "last_line": node.end_lineno, "last_column_byte": node.end_col_offset}


def _map_identity(domain: str, *parts) -> str:
    """Versioned lexical identity, not a resolved runtime symbol."""
    return hashlib.sha256(json.dumps([domain, *parts], ensure_ascii=True,
                                     separators=(",", ":")).encode("ascii")).hexdigest()


def _map_file(source: dict, stage: str, budget: dict, *, detail: bool,
              symbol: str | None = None, functions_only: bool = False) -> dict:
    """Inventory every syntax call once, under a nearest lexical declaration.

    This is not a bound Python call graph. Decorators/defaults/class bodies
    and lambdas may execute in a different context from lexical containment.
    Function/class spans start at the actual def/class statement, not decorators.
    """
    tree = ast.parse(source["text"], filename=source["path"])
    lines = source["text"].split("\n")
    definitions, calls = [], []
    symbol_counts = Counter()
    functions = classes = expressions = 0
    selected_names = tuple(symbol.split(".")) if symbol is not None else None
    stack = [(tree, (), None)]
    while stack:
        node, names, owner = stack.pop()
        budget["nodes"] += 1
        if budget["nodes"] > MAX_MAP_AST_NODES:
            raise ValueError("system-map AST node limit exceeded")
        if isinstance(node, SYMBOL_TYPES):
            budget["definitions"] += 1
            if budget["definitions"] > MAX_MAP_DEFINITIONS or len(names) >= MAX_MAP_SCOPE_DEPTH:
                raise ValueError("system-map definition or lexical depth limit exceeded")
            names = (*names, node.name)
            qualified = ".".join(names)
            symbol_counts[names] += 1
            if len(qualified.encode("utf-8")) > 512:
                raise ValueError("system-map qualified symbol limit exceeded")
            owner = f"{node.lineno}:{node.col_offset}"
            if isinstance(node, ast.ClassDef):
                classes += 1
                kind = "class"
            else:
                functions += 1
                kind = "async_function" if isinstance(node, ast.AsyncFunctionDef) else "function"
            if (detail and (selected_names is None or names == selected_names)
                    and (not functions_only or kind != "class")):
                location = _map_location(node)
                first, last = node.lineno, node.end_lineno
                text = "\n".join(lines[first - 1:last]) + ("\n" if last < len(lines) else "")
                statement_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
                definitions.append({"location_id": owner, "symbol": qualified, "kind": kind,
                                    **location, "statement_line_sha256": statement_sha,
                                    "definition_instance_id": _map_identity("python-declaration-instance-v1",
                                        source["path"], source["commit"], source["blob"], source["sha256"],
                                        qualified, kind, owner, node.end_lineno, node.end_col_offset, statement_sha),
                                    "relationship": "DECLARED_IN_PINNED_FILE",
                                    "wiring": "UNVERIFIED", "test_linkage": "UNVERIFIED", "runtime": "UNVERIFIED"})
        if isinstance(node, ast.Call):
            budget["calls"] += 1
            if budget["calls"] > MAX_MAP_CALLS:
                raise ValueError("system-map call expression limit exceeded")
            expressions += 1
            if detail and not functions_only and (selected_names is None or names == selected_names):
                kind, hint = _call_hint(node.func)
                calls.append({"edge_kind": "LEXICAL_CALL_HINT", "lexical_owner_location_id": owner,
                              **_map_location(node), "callee_kind": kind, "callee_hint": hint,
                              "target": None, "resolution": "UNRESOLVED"})
        children = list(ast.iter_child_nodes(node))
        if budget["nodes"] + len(stack) + len(children) > MAX_MAP_AST_NODES:
            raise ValueError("system-map AST node limit exceeded")
        stack.extend((child, names, owner) for child in reversed(children))
    row = {**{key: source[key] for key in ("path", "commit", "blob", "sha256", "trust")},
           "stage": stage, "function_count": functions, "class_count": classes,
           "unresolved_call_count": expressions, "evidence": "SOURCE_PRESENT_NOT_WIRING_PROOF"}
    if detail:
        for definition in definitions:
            names = tuple(definition["symbol"].split("."))
            # A unique method declaration in duplicated class scopes is still
            # ambiguous. Do not select or reuse a logical identity for it.
            unique = all(symbol_counts[names[:i]] == 1 for i in range(1, len(names)+1))
            definition["symbol_id"] = (_map_identity("python-lexical-symbol-v1", source["path"],
                                                        definition["symbol"], definition["kind"]) if unique else None)
            definition["identity_status"] = "UNIQUE_LEXICAL_DECLARATION" if unique else "AMBIGUOUS_LEXICAL_DECLARATION"
        if symbol is not None and (len(definitions) != 1 or definitions[0]["symbol_id"] is None):
            raise ValueError("missing or ambiguous exact map symbol")
        key = lambda item: (item["first_line"], item["first_column_byte"], item["last_line"], item["last_column_byte"])
        row["definitions"] = sorted(definitions, key=key)
        if not functions_only:
            row["unresolved_edges"] = sorted(calls, key=key)
    return row


def _lexical_nodes(body):
    """Yield the current lexical scope, not nested function/comprehension bodies."""
    stack = list(reversed(body))
    boundaries = (*SYMBOL_TYPES, ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, boundaries):
            stack.extend(reversed(list(ast.iter_child_nodes(node))))


def _lexical_bindings(nodes):
    """Conservative names bound/deleted in this scope (not a binding resolver)."""
    names = []
    for node in nodes:
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            names.append(node.id)
        elif isinstance(node, SYMBOL_TYPES):
            names.append(node.name)
        elif isinstance(node, ast.Import):
            names.extend(alias.asname or alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.extend(alias.asname or alias.name for alias in node.names)
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            names.append(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            names.append(node.rest)
    return names


def _lexical_test_methods(text, module, class_name, method_name):
    """Nominate direct test methods; no import execution or resolved call graph."""
    tree = ast.parse(text)
    for count, _ in enumerate(ast.walk(tree), 1):
        if count > MAX_MAP_AST_NODES:
            raise ValueError("lexical test AST limit exceeded")
    module_nodes = list(_lexical_nodes(tree.body))
    imports = [alias.asname or alias.name for node in tree.body
               if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == module
               for alias in node.names if alias.name == class_name]
    module_bindings = Counter(_lexical_bindings(module_nodes))
    if len(imports) != 1 or module_bindings[imports[0]] != 1 or "*" in module_bindings:
        return [], []
    imported = imports[0]
    functions = []
    class_counts = {node.name: module_bindings[node.name] for node in tree.body
                    if isinstance(node, ast.ClassDef)}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.append((node.name, node, module_bindings[node.name] != 1))
        elif isinstance(node, ast.ClassDef):
            class_bindings = Counter(_lexical_bindings(_lexical_nodes(node.body)))
            for child in node.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    functions.append((f"{node.name}.{child.name}", child,
                                      class_counts[node.name] != 1 or class_bindings[child.name] != 1))
    if len(functions) > MAX_MAP_DEFINITIONS:
        raise ValueError("lexical test definition limit exceeded")
    results, ambiguous = set(), set()
    for qualified, function, ambiguous_owner in functions:
        if not function.name.startswith("test_"):
            continue
        if len(qualified.encode("utf-8")) > 512:
            raise ValueError("lexical test symbol limit exceeded")
        nodes = list(_lexical_nodes(function.body))
        bindings = Counter(_lexical_bindings(nodes))
        bindings.update(node.arg for node in ast.walk(function.args) if isinstance(node, ast.arg))
        if imported in bindings or "*" in bindings or any(isinstance(n, (ast.Global, ast.Nonlocal)) for n in nodes):
            continue
        # Index later lexical method call lines once; avoid rescanning the
        # remaining function for every candidate constructor assignment.
        last_call_line = {}
        overwritten = set()
        for node in nodes:
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name) and node.func.attr == method_name):
                receiver = node.func.value.id
                last_call_line[receiver] = max(last_call_line.get(receiver, 0), node.lineno)
            elif (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                    and node.attr == method_name and isinstance(node.ctx, (ast.Store, ast.Del))):
                overwritten.add(node.value.id)
        for stmt in function.body:
            if (not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1
                    or not isinstance(stmt.targets[0], ast.Name) or not isinstance(stmt.value, ast.Call)
                    or not isinstance(stmt.value.func, ast.Name) or stmt.value.func.id != imported):
                continue
            receiver = stmt.targets[0].id
            if bindings[receiver] != 1 or receiver in overwritten:
                continue
            if last_call_line.get(receiver, 0) > stmt.end_lineno:
                (ambiguous if ambiguous_owner else results).add(qualified)
    if len(results) + len(ambiguous) > 256:
        raise ValueError("lexical test candidate limit exceeded")
    return sorted(results), sorted(ambiguous)


def nominate_lexical_tests(snapshot, path, symbol):
    """One pinned conventional test path; candidate names, never reviewed links."""
    catalog = {name for _, _, _, paths in STUDIO_PIPELINE for name in paths}
    parts = symbol.split(".")
    if path not in catalog or len(parts) != 2 or not all(p.isidentifier() for p in parts):
        return [], []
    match = re.fullmatch(r"(scripts|tools/ai_forge)/([A-Za-z_][A-Za-z0-9_]*)[.]py", path)
    if match is None:
        return [], []
    directory, stem = match.groups()
    test_dir = directory if directory == "scripts" else directory + "/tests"
    test_path = f"{test_dir}/test_{stem}.py"
    module = directory.replace("/", ".") + "." + stem
    try:
        source = snapshot.read(test_path)
    except ValueError as exc:
        # Fixed convention may be absent. Do not mask malformed/oversize blobs.
        if str(exc) != "source is missing or ambiguous":
            raise
        return [], []
    hits, ambiguous = _lexical_test_methods(source["text"], module, *parts)
    return [(test_path, name) for name in hits], [(test_path, name) for name in ambiguous]


def _system_map(cto: CTO, revision: str, stage_paths: tuple, *, detail: bool,
                symbol: str | None = None, functions_only: bool = False) -> dict:
    """Private fixed-scope helper; no user-controlled filesystem scan."""
    known = {stage: (title, purpose) for stage, title, purpose, _ in STUDIO_PIPELINE}
    if (type(detail) is not bool or type(functions_only) is not bool
            or (functions_only and (not detail or symbol is not None))
            or not 1 <= len(stage_paths) <= PinnedSnapshot.MAX_FILES):
        raise ValueError("system-map scope limit")
    if symbol is not None and (not detail or len(stage_paths) != 1 or type(symbol) is not str
            or len(symbol) > 512 or len(symbol.encode("utf-8")) > 512 or not all(part.isidentifier() for part in symbol.split("."))):
        raise ValueError("exact qualified map symbol requires one Python path")
    paths = [path for _, path in stage_paths]
    if len(set(p.casefold() for p in paths)) != len(paths):
        raise ValueError("duplicate or ambiguous map path")
    if any(stage not in known or not path.endswith(".py") or not path.startswith(("scripts/", "tools/ai_forge/"))
           for stage, path in stage_paths):
        raise ValueError("unsupported system-map source")
    snapshot = PinnedSnapshot(cto, revision)
    budget = {"nodes": 0, "definitions": 0, "calls": 0}
    files = [_map_file(snapshot.read(path), stage, budget, detail=detail, symbol=symbol,
                       functions_only=functions_only) for stage, path in stage_paths]
    stages = []
    for id_, (title, purpose) in known.items():
        rows = [row for row in files if row["stage"] == id_]
        if rows:
            stages.append({"id": id_, "title": title, "purpose": purpose,
                           "candidate_sources": [row["path"] for row in rows],
                           "function_count": sum(row["function_count"] for row in rows),
                           "unresolved_call_count": sum(row["unresolved_call_count"] for row in rows),
                           "evidence": "SOURCE_PRESENT_NOT_WIRING_PROOF"})
    result = {"schema_version": 1, "scope": "PINNED_PYTHON_SOURCE_INVENTORY_ONLY", "revision": revision,
              "detail": detail, "stages": stages, "files": files,
              "counts": {"files": len(files), "functions": sum(row["function_count"] for row in files),
                         "classes": sum(row["class_count"] for row in files), "unresolved_call_expressions": budget["calls"]},
              "dependency_completeness": "UNKNOWN", "wiring_verified": False, "test_linkage_verified": False,
              "runtime_verified": False, "authorizes_dispatch": False, "release_evidence": False}
    named_count = sum(d["kind"] != "class" for row in files for d in row.get("definitions", ()))
    expected_paths = {path for _, _, _, paths in STUDIO_PIPELINE for path in paths}
    result["function_registry"] = {
        "scope": "NAMED_PYTHON_AST_FUNCTION_DECLARATIONS_ONLY",
        "catalog_paths": len(expected_paths), "selected_paths": len(files),
        "catalog_selection": "ALL_FIXED_CATALOG" if set(paths) == expected_paths else "PARTIAL_SELECTION",
        "declarations": ("EXACT_SYMBOL_ONLY" if symbol is not None else
                         "ALL_SELECTED_NAMED_FUNCTIONS" if detail else "COUNTS_ONLY"),
        "function_records_emitted": named_count,
        "repository_pipeline_completeness": "UNKNOWN_FIXED_CATALOG_ONLY",
        "dynamic_generated_functions": "UNKNOWN",
        "identity_scheme": "PATH_QUALIFIED_KIND_LEXICAL_V1; INSTANCE_REVISION_BLOB_SPAN_V1",
        "typed_edges": "OMITTED_FUNCTION_ONLY" if functions_only else
                       "LEXICAL_CALL_HINTS_UNRESOLVED" if detail else "COUNTS_ONLY",
    }
    if detail and symbol is None and named_count != result["counts"]["functions"]:
        raise ValueError("incomplete function registration for selected pinned sources")
    if functions_only:
        result["scope"] = "PINNED_PYTHON_FUNCTION_REGISTRY_ONLY"
    if symbol is not None:
        result.update(scope="PINNED_PYTHON_EXACT_SYMBOL_ONLY", symbol=symbol,
                      counts_scope="FILE_TOTALS", edges_scope="NEAREST_LEXICAL_DECLARATION_ONLY")
    if len(_encode(result).encode("utf-8")) + 1 > (MAX_MAP_DETAIL_BYTES if detail and symbol is None else MAX_MAP_SUMMARY_BYTES):
        raise ValueError("system-map output limit exceeded; no partial inventory returned")
    return result


def _strict_map_json(text: str) -> dict:
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate key in map manifest")
            result[key] = value
        return result
    def reject_constant(_):
        raise ValueError("nonfinite value in map manifest")
    value = json.loads(text, object_pairs_hook=pairs, parse_constant=reject_constant)
    if type(value) is not dict:
        raise ValueError("map manifest must be an object")
    return value


def _js_map_declarations(text: str) -> list[dict]:
    manifest = _strict_map_json(text)
    scripts = manifest.get("scripts")
    if type(scripts) is not dict:
        raise ValueError("missing Studio scripts table")
    expected = (("dev", "node server.js", ("studio/server.js",)),
                ("start", "node server.js", ("studio/server.js",)),
                ("test", "node --test tests/studio.test.mjs tests/performance-statistics.test.mjs",
                 ("studio/tests/studio.test.mjs", "studio/tests/performance-statistics.test.mjs")))
    declarations = []
    for id_, exact, paths in expected:
        recognized = manifest.get("name") == "ai-os-studio" and scripts.get(id_) == exact
        declarations.append({"id": id_, "status": "DECLARED_ENTRYPOINT" if recognized else "MISSING_OR_UNREVIEWED_DECLARATION",
                             "target_candidates": list(paths) if recognized else [], "target_resolution": "UNVERIFIED"})
    return declarations


def _rust_map_declarations(path: str, text: str) -> list[dict]:
    manifest = tomllib.loads(text)
    if path == "Cargo.toml":
        workspace = manifest.get("workspace")
        members = workspace.get("members") if type(workspace) is dict else None
        recognized = (type(members) is list and all(type(member) is str for member in members)
                      and len(members) == len(RUST_TARGETS) and set(members) == set(RUST_TARGETS))
        # Never pass declared member paths to the reader; use the fixed catalog.
        return [{"id": "workspace-members", "status": "DECLARED_MEMBER_SET" if recognized else "STALE_OR_UNREVIEWED_MEMBER_SET",
                 "target_candidates": [member + "/Cargo.toml" for member in RUST_TARGETS] if recognized else [],
                 "target_resolution": "UNVERIFIED"}]
    member = path.removesuffix("/Cargo.toml")
    if member not in RUST_TARGETS:
        raise ValueError("unknown reviewed Cargo member")
    package = manifest.get("package")
    recognized = (type(package) is dict and package.get("name") == member.rsplit("/", 1)[-1]
                  and package.get("autobins", True) is True and package.get("autolib", True) is True
                  and "bin" not in manifest)
    # Cargo's full target inference is deliberately out of scope. An explicit
    # [lib] without a path is only a convention candidate; changed overrides HOLD.
    lib = manifest.get("lib", {})
    if type(lib) is not dict or ("lib" in manifest and not any(kind == "lib" for kind, _ in RUST_TARGETS[member])):
        recognized = False
    elif "path" in lib or "name" in lib:
        recognized = recognized and lib.get("path", "src/lib.rs") == "src/lib.rs" and lib.get("name", member.rsplit("/", 1)[-1].replace("-", "_")) == member.rsplit("/", 1)[-1].replace("-", "_")
    return [{"id": kind, "status": "REVIEWED_CONVENTION_CANDIDATE" if recognized else "MISSING_OR_UNREVIEWED_DECLARATION",
             "target_candidates": [member + "/" + rel] if recognized else [], "target_resolution": "UNVERIFIED"}
            for kind, rel in RUST_TARGETS[member]]


def _text_map_anchors(text: str, anchors: tuple) -> list[dict]:
    lines = text.split("\n")
    result = []
    for id_, exact in anchors:
        matches = [i for i, line in enumerate(lines, 1) if line == exact]
        one = len(matches) == 1
        result.append({"id": id_, "status": "TEXT_ANCHOR_PRESENT" if one else ("ANCHOR_MISSING" if not matches else "ANCHOR_AMBIGUOUS"),
                       "line": matches[0] if one else None,
                       "line_sha256": hashlib.sha256(exact.encode("utf-8")).hexdigest() if one else None,
                       "resolution": "UNVERIFIED"})
    return result


def _cross_system_map(cto: CTO, revision: str, family: str, *, stage: str | None, path: str | None, detail: bool) -> dict:
    known = {id_: (title, purpose) for id_, title, purpose, _ in STUDIO_PIPELINE}
    selected = tuple(row for row in CROSS_MAP_CATALOG[family]
                     if (stage is None or row[0] == stage) and (path is None or row[1] == path))
    if not selected:
        raise ValueError("unknown exact system-map path or stage mismatch")
    if len(selected) > PinnedSnapshot.MAX_FILES or len({row[1].casefold() for row in selected}) != len(selected):
        raise ValueError("system-map scope limit or duplicate path")
    snapshot = PinnedSnapshot(cto, revision)
    files = []
    for id_, name, kind, expected_anchors in selected:
        source = snapshot.read(name)
        try:
            if kind == "js_manifest":
                records = _js_map_declarations(source["text"])
            elif kind in ("rust_workspace", "rust_package"):
                records = _rust_map_declarations(name, source["text"])
            else:
                records = _text_map_anchors(source["text"], expected_anchors)
        except ValueError:
            raise ValueError("invalid pinned map manifest or source") from None
        accepted = {"TEXT_ANCHOR_PRESENT", "DECLARED_ENTRYPOINT", "DECLARED_MEMBER_SET", "REVIEWED_CONVENTION_CANDIDATE"}
        matched = sum(record["status"] in accepted for record in records)
        row = {**{key: source[key] for key in ("path", "commit", "blob", "sha256", "trust")}, "stage": id_,
               "source_kind": kind, "record_count": len(records), "matched_record_count": matched,
               "evidence": ("SOURCE_PRESENT_ONLY" if not records else "REVIEWED_TEXT_OR_MANIFEST_PRESENT" if matched == len(records)
                            else "MISSING_AMBIGUOUS_OR_UNREVIEWED_RECORD"), "function_count": None, "unresolved_call_count": None}
        if detail:
            row["records"] = records
        files.append(row)
    stages = []
    for id_, (title, purpose) in known.items():
        rows = [row for row in files if row["stage"] == id_]
        if rows:
            stages.append({"id": id_, "title": title, "purpose": purpose, "candidate_sources": [row["path"] for row in rows],
                           "record_count": sum(row["record_count"] for row in rows),
                           "matched_record_count": sum(row["matched_record_count"] for row in rows),
                           "evidence": "MANIFEST_OR_TEXT_ANCHORS_ONLY"})
    result = {"schema_version": 1, "scope": "PINNED_MANIFEST_AND_TEXT_INVENTORY_ONLY", "family": family, "revision": revision,
              "detail": detail, "stages": stages, "files": files,
              "counts": {"files": len(files), "records": sum(row["record_count"] for row in files),
                         "matched_records": sum(row["matched_record_count"] for row in files), "functions": None,
                         "classes": None, "unresolved_call_expressions": None},
              "typescript_coverage": "NOT_IN_REVIEWED_CATALOG" if family == "studio-js" else None,
              "function_registry": {"scope": "MANIFEST_AND_TEXT_ANCHORS_ONLY",
                                    "catalog_paths": len(CROSS_MAP_CATALOG[family]), "selected_paths": len(files),
                                    "declarations": "UNKNOWN_LANGUAGE_UNPARSED", "function_records_emitted": None,
                                    "repository_pipeline_completeness": "UNKNOWN_FIXED_CATALOG_ONLY"},
              "dependency_completeness": "UNKNOWN", "syntax_verified": False, "wiring_verified": False,
              "test_linkage_verified": False, "runtime_verified": False, "authorizes_dispatch": False, "release_evidence": False}
    if len(_encode(result).encode("utf-8")) + 1 > (MAX_MAP_DETAIL_BYTES if detail else MAX_MAP_SUMMARY_BYTES):
        raise ValueError("system-map output limit exceeded; no partial inventory returned")
    return result


def studio_map_coverage(cto: CTO, revision: str) -> dict:
    """One fixed Git tree metadata census; unknown files never auto-classify."""
    snapshot = PinnedSnapshot(cto, revision)
    raw = cto._git("--no-replace-objects", "ls-tree", "-r", "-z", snapshot.revision,
                   "--", "scripts", "tools/ai_forge")
    if len(raw) > MAX_MAP_CENSUS_BYTES or (raw and not raw.endswith(b"\0")):
        raise ValueError("map coverage tree limit or invalid terminator")
    entries = raw[:-1].split(b"\0") if raw else []
    if len(entries) > MAX_MAP_CENSUS_PATHS:
        raise ValueError("map coverage tree path limit")
    catalog = {path: stage for stage, _, _, paths in STUDIO_PIPELINE for path in paths}
    seen, seen_catalog, rows = set(), set(), []
    for entry in entries:
        try:
            meta, name = entry.split(b"\t", 1)
            mode, kind, oid = meta.decode("ascii").split()
            path = name.decode("utf-8")
        except (ValueError, UnicodeError):
            raise ValueError("invalid map coverage tree entry") from None
        if (not SAFE_PATH.fullmatch(path) or not path.startswith(("scripts/", "tools/ai_forge/"))
                or any(part in ("", ".", "..") for part in path.split("/"))
                or not EXACT_REVISION.fullmatch(oid) or path.casefold() in seen):
            raise ValueError("invalid or duplicate map coverage path")
        seen.add(path.casefold())
        if not path.casefold().endswith(".py"):
            continue
        regular = mode in ("100644", "100755") and kind == "blob" and path.endswith(".py")
        stage = catalog.get(path) if regular else None
        if stage is not None:
            seen_catalog.add(path)
        rows.append({"path": path, "blob": oid, "stage": stage,
                     "status": ("REVIEWED_CATALOG_PATH" if stage is not None else
                                "UNCLASSIFIED_TRACKED_PYTHON" if regular else "UNSUPPORTED_TRACKED_PYTHON")})
    counts = dict(catalog_paths=len(catalog), reviewed_catalog_present=len(seen_catalog),
                  tracked_python_paths=len(rows),
                  unclassified_paths=sum(r["status"] == "UNCLASSIFIED_TRACKED_PYTHON" for r in rows),
                  unsupported_paths=sum(r["status"] == "UNSUPPORTED_TRACKED_PYTHON" for r in rows))
    result = {"schema_version": 1, "scope": "PINNED_TRACKED_PYTHON_PATH_CENSUS_ONLY",
              "revision": revision, "roots": ["scripts", "tools/ai_forge"], "counts": counts,
              "missing_catalog_paths": sorted(set(catalog) - seen_catalog),
              "paths": sorted(rows, key=lambda row: row["path"]),
              "pipeline_membership": "UNKNOWN_FOR_UNCLASSIFIED_PATHS", "function_completeness": "UNKNOWN",
              "dependency_completeness": "UNKNOWN", "runtime_verified": False,
              "authorizes_dispatch": False, "release_evidence": False}
    if len(_encode(result).encode("utf-8")) + 1 > MAX_MAP_CENSUS_BYTES:
        raise ValueError("map coverage output limit")
    return result


def studio_system_map(cto: CTO, revision: str, *, stage: str | None = None,
                      path: str | None = None, detail: bool = False, family: str = "python",
                      symbol: str | None = None, functions_only: bool = False) -> dict:
    """Bounded summary; exact stage or fixed path detail on request."""
    if (type(detail) is not bool or type(functions_only) is not bool
            or (stage is not None and stage not in {row[0] for row in STUDIO_PIPELINE})):
        raise ValueError("unknown system-map stage")
    if functions_only and (family != "python" or detail or symbol is not None):
        raise ValueError("function registry requires Python without detail or symbol selector")
    if family not in MAP_FAMILIES:
        raise ValueError("unknown system-map family")
    if symbol is not None and (family != "python" or path is None or detail):
        raise ValueError("map symbol requires one exact Python path, without --map-detail")
    if family != "python":
        if detail and stage is None and path is None:
            raise ValueError("system-map detail requires one exact stage or path")
        return _cross_system_map(cto, revision, family, stage=stage, path=path, detail=detail)
    selected = tuple((id_, candidate) for id_, _, _, paths in STUDIO_PIPELINE
                     if stage is None or id_ == stage for candidate in paths
                     if path is None or path == candidate)
    if not selected:
        raise ValueError("unknown exact system-map path or stage mismatch")
    if detail and stage is None and path is None:
        raise ValueError("system-map detail requires one exact stage or path")
    if symbol is not None:
        return _system_map(cto, revision, selected, detail=True, symbol=symbol)
    if functions_only:
        return _system_map(cto, revision, selected, detail=True, functions_only=True)
    return _system_map(cto, revision, selected, detail=detail)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--ticket-id")
    parser.add_argument("--symbol", action="append")
    parser.add_argument("--system-map", action="store_true", help="Pinned Studio source inventory, not runtime proof")
    parser.add_argument("--map-family", choices=MAP_FAMILIES, help="Python AST or reviewed manifest/text family (default Python)")
    parser.add_argument("--map-stage", choices=[row[0] for row in STUDIO_PIPELINE])
    parser.add_argument("--map-path", help="One exact path from the fixed source catalog")
    parser.add_argument("--map-detail", action="store_true", help="One exact stage or path, definition/unknown-call details")
    parser.add_argument("--map-functions", action="store_true", help="Bounded Python named-function registry; no call or runtime claims")
    parser.add_argument("--map-coverage", action="store_true", help="Fixed pinned Python path census; report unclassified files")
    parser.add_argument("--map-symbol", help="One exact qualified Python definition with --map-path; nearest lexical call hints only")
    parser.add_argument("--emit-capsule", action="store_true", help="Print source in local output only")
    parser.add_argument("--expand-candidates", action="store_true",
                        help="Include bounded same-file lexical nominations; completeness remains unknown")
    args = parser.parse_args(argv)
    if args.system_map:
        if args.ticket_id is not None or args.symbol or args.emit_capsule or args.expand_candidates:
            parser.error("--system-map is separate from task retrieval")
        try:
            if args.map_coverage:
                if (args.map_family is not None or args.map_stage is not None or args.map_path is not None
                        or args.map_detail or args.map_functions or args.map_symbol is not None):
                    parser.error("--map-coverage is a standalone fixed Python path census")
                result = studio_map_coverage(CTO(ROOT), args.revision)
            else:
                result = studio_system_map(CTO(ROOT), args.revision, stage=args.map_stage, path=args.map_path,
                                           detail=args.map_detail, family=args.map_family or "python",
                                           symbol=args.map_symbol, functions_only=args.map_functions)
        except (OSError, ValueError, SyntaxError, RecursionError, CTOError) as error:
            parser.error(str(error))
        sys.stdout.buffer.write((_encode(result) + "\n").encode("utf-8"))
        return 0  # Successful source inventory only, never dispatch or release.
    if args.map_family is not None or args.map_stage is not None or args.map_path is not None or args.map_detail or args.map_functions or args.map_coverage or args.map_symbol is not None or args.ticket_id is None or not args.symbol:
        parser.error("require --ticket-id and --symbol for task retrieval, or --system-map")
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
