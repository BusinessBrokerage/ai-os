"""Paired exact-retrieval microbenchmark; no inference, editing or release evidence."""
from __future__ import annotations

import argparse
from collections import Counter
import json
import statistics
import time

from scripts.eaa_context import (CTO, ROOT, STUDIO_PIPELINE, PinnedSnapshot,
                                 TaskTicket, _map_file, compare_capsule, nominate_lexical_tests, pinned_text,
                                 symbol_span)
from scripts.eaa_source_links import project_reviewed_links
from tools.ai_forge.policy import estimate_tokens

CASES = {
    'L-15': ['render_containerfile'],
    'L-109': ['shadow_metrics', 'shadow_route', '_eligible'],
    'L-112': ['WindowsResourceMonitor', 'probe_inference_ready', '_MemoryStatus', '_NoRedirect'],
    'L-114': ['SandboxUnavailableError', 'detect_sandbox_backend', '_safe_rel', 'run_isolated_verify', 'evaluate_gatekeeper'],
    'L-124': ['main'],
    'L-129': ['RouterExpert', '_get_gateway_pair'],
}


class CountingCTO(CTO):
    def __init__(self, root):
        super().__init__(root)
        self.calls = 0

    def _git(self, *args):
        self.calls += 1
        return super()._git(*args)


def run_batch(revision, cached):
    cto = CountingCTO(ROOT)
    start = time.perf_counter()
    snapshot = PinnedSnapshot(cto, revision) if cached else None
    queue = json.loads((snapshot.read('tasks/queue.json') if cached else
                        pinned_text(cto, revision, 'tasks/queue.json'))['text'])
    tickets = {t['id']: t for t in queue['tickets']}
    result = [compare_capsule(cto, revision, TaskTicket.from_dict(tickets[tid]), syms, snapshot=snapshot)
              for tid, syms in CASES.items()]
    return result, {'seconds': time.perf_counter() - start, 'git_calls': cto.calls}


def bench(revision, trials):
    if type(trials) is not int or not 2 <= trials <= 10:
        raise ValueError('trials must be 2-10')
    pairs = []
    for i in range(trials):
        rows = {}
        modes = (False, True) if i % 2 == 0 else (True, False)
        for mode in modes:
            rows[mode] = run_batch(revision, mode)
        if rows[False][0] != rows[True][0]:
            raise ValueError('cached retrieval changed exact output')
        pairs.append({'trial': i + 1, 'order': ['cached' if m else 'uncached' for m in modes],
                      'uncached': rows[False][1], 'cached': rows[True][1]})
    before = statistics.median(p['uncached']['seconds'] for p in pairs)
    after = statistics.median(p['cached']['seconds'] for p in pairs)
    return {'scope': 'offline pinned retrieval only', 'revision': revision, 'cases': list(CASES),
            'identical_outputs': True, 'trials': pairs, 'median_uncached_s': before,
            'median_cached_s': after, 'median_reduction': 1 - after / before,
            'verified_model_quality': None, 'release_evidence': False}


def dependency_bench(revision):
    """Compare a seed-only nomination against predeclared reference symbols.

    References are historical manual selections, not exhaustive ground truth.
    No model evaluation or production eligibility is implied.
    """
    cto = CountingCTO(ROOT)
    snapshot = PinnedSnapshot(cto, revision)
    queue = json.loads(snapshot.read('tasks/queue.json')['text'])
    tickets = {t['id']: t for t in queue['tickets']}
    rows = []
    for tid, reference in CASES.items():
        ticket = TaskTicket.from_dict(tickets[tid])
        manual = compare_capsule(cto, revision, ticket, reference, snapshot=snapshot)
        seeds = reference[:1]
        start = time.perf_counter()
        try:
            candidate = compare_capsule(cto, revision, ticket, seeds, snapshot=snapshot,
                                        expand_candidates=True)
        except ValueError as exc:
            rows.append({'ticket': tid, 'reference_symbols': reference, 'seed_symbols': seeds,
                         'status': 'HOLD', 'reason': str(exc),
                         'manual_estimated_tokens': manual['compact_estimated_tokens'],
                         'candidate_estimated_tokens': None,
                         'seconds': time.perf_counter() - start})
            continue
        retrieved = set(candidate['retrieved_symbols'])
        missing = sorted(set(reference) - retrieved)
        rows.append({'ticket': tid, 'reference_symbols': reference, 'seed_symbols': seeds,
                     'retrieved_symbols': sorted(retrieved), 'missing_reference_symbols': missing,
                     'extra_symbols': sorted(retrieved - set(reference)),
                     'status': 'HOLD' if missing or candidate['status'] != 'SHADOW_CANDIDATE'
                     else 'SHADOW_CANDIDATE',
                     'compact_status': candidate['status'],
                     'manual_status': manual['status'],
                     'manual_estimated_tokens': manual['compact_estimated_tokens'],
                     'candidate_estimated_tokens': candidate['compact_estimated_tokens'],
                     'input_budget_estimate': candidate['input_budget_estimate'],
                     'seconds': time.perf_counter() - start})
    return {'scope': 'offline lexical nomination vs historical manual selection',
            'revision': revision, 'cases': rows, 'git_calls': cto.calls,
            'dependency_completeness': 'UNKNOWN', 'verified_model_quality': None,
            'release_evidence': False, 'dispatch_allowed': False}



# Independent, manually reviewed reference labels, never passed to candidate retrieval.
# This immutable source snapshot is separate from the six historical CASES above.
HELDOUT_REVISION = "1d16684e0d32f75af340d521075a69000e51a0e9"
HELDOUT_QUERIES = (
    ("code_to_test", {"path": "scripts/eaa_context.py", "symbol": "PinnedSnapshot.read"}),
    ("trace_to_code", {"path": "scripts/eaa_context.py", "diagnostic": "snapshot byte limit exceeded"}),
    ("edit_ripple", {"path": "tools/ai_forge/policy.py", "symbol": "estimate_tokens"}),
    ("no_context", {"path": "scripts/eaa_context.py", "symbol": "__aios_heldout_missing_2026__"}),
)
HELDOUT_LABELS = {
    "code_to_test": (("scripts/test_eaa_context.py",
                     "EaaContextTest.test_snapshot_matches_uncached_and_never_reuses_new_revision",
                     'snapshot.read("llms.txt")'),),
    "trace_to_code": (("scripts/eaa_context.py", "PinnedSnapshot.read",
                       'raise ValueError("snapshot byte limit exceeded")'),),
    "edit_ripple": (
        ("scripts/eaa_context.py", "compare_capsule", "estimate_tokens("),
        ("tools/ai_forge/policy.py", "score_task_complexity", "estimate_tokens("),
        ("tools/ai_forge/engine.py", "max_output_tokens_for_target", "estimate_tokens("),
        ("tools/ai_forge/engine.py", "ForgeEngine.build_prompt", "estimate_tokens("),
        ("tools/ai_forge/engine.py", "ForgeEngine.plan_ticket", "estimate_tokens("),
        ("tools/ai_forge/engine.py", "ForgeEngine._execute_with_backend", "estimate_tokens("),
        ("tools/ai_forge/backends.py", "DryRunBackend.generate", "estimate_tokens("),
        ("tools/ai_forge/backends.py", "LocalGatewayBackend._do_generate", "estimate_tokens("),
    ),
    "no_context": (),
}
HELDOUT_K = 10


def _unique_owners(definitions):
    counts = Counter(d["symbol"] for d in definitions)
    return {d["location_id"]: d["symbol"] for d in definitions if counts[d["symbol"]] == 1}


def _heldout_candidates(snapshot, kind, query):
    """Existing bounded source map and reviewed links; lexical hints only."""
    catalog = {path: stage for stage, _, _, paths in STUDIO_PIPELINE for path in paths}
    budget = {"nodes": 0, "definitions": 0, "calls": 0}
    maps = {}
    ambiguous = set()

    def mapped(path):
        if path not in maps:
            maps[path] = _map_file(snapshot.read(path), catalog.get(path, "06"), budget, detail=True)
        return maps[path]

    def enclosing(path, line):
        rows = [d for d in mapped(path)["definitions"] if d["first_line"] <= line <= d["last_line"]]
        if not rows:
            return None
        nearest = min(rows, key=lambda d: (d["last_line"] - d["first_line"],
                                          -d["first_column_byte"]))
        owner = _unique_owners(mapped(path)["definitions"]).get(nearest["location_id"])
        if owner is None:
            ambiguous.add((path, nearest["symbol"]))
        return owner

    if query["path"] not in catalog:
        raise ValueError("unknown query path")
    path = query["path"]
    if kind == "trace_to_code":
        # Synthetic diagnostic text is query input, not fabricated runtime evidence.
        lines = snapshot.read(path)["text"].splitlines()
        hits = [i for i, line in enumerate(lines, 1) if query["diagnostic"] in line]
        if len(hits) != 1:
            return [], "HOLD", sorted(ambiguous)
        owner = enclosing(path, hits[0])
        return ([(path, owner)] if owner else []), ("CANDIDATES" if owner else "HOLD"), sorted(ambiguous)
    defs = [d for d in mapped(path)["definitions"] if d["symbol"] == query["symbol"]]
    if len(defs) != 1:
        if len(defs) > 1:
            ambiguous.add((path, query["symbol"]))
        return [], "HOLD", sorted(ambiguous)
    if kind == "no_context":
        return [(path, query["symbol"])], "UNEXPECTED_MATCH", sorted(ambiguous)
    if kind == "code_to_test":
        results = set()
        for edge in project_reviewed_links(snapshot, target_path=path)["edges"]:
            if edge["test_linkage"] != "TEST_LINK_PRESENT_NOT_RUN":
                continue
            target, test = edge["anchors"]["target"], edge["anchors"]["test"]
            if target["path"] != path or not any(
                defs[0]["first_line"] <= s["first_line"] <= defs[0]["last_line"]
                for s in target["spans"]
            ):
                continue
            if test["path"].endswith(".py"):
                for span in test["spans"]:
                    owner = enclosing(test["path"], span["first_line"])
                    if owner:
                        results.add((test["path"], owner))
        if results:
            return sorted(results), "REVIEWED_TEST_LINK_CANDIDATES", sorted(ambiguous)
        lexical, uncertain = nominate_lexical_tests(snapshot, path, query["symbol"])
        ambiguous.update(uncertain)
        return lexical, ("LEXICAL_TEST_CANDIDATES" if lexical else "HOLD"), sorted(ambiguous)
    if kind != "edit_ripple":
        raise ValueError("unknown held-out query kind")
    # Inverse lexical name hints across the existing fixed catalog. No binding
    # inference: same-spelled calls and shadowing can be false positives.
    results = set()
    for candidate in catalog:
        row = mapped(candidate)
        owners = _unique_owners(row["definitions"])
        all_owners = {d["location_id"]: d["symbol"] for d in row["definitions"]}
        for edge in row["unresolved_edges"]:
            if edge["callee_kind"] != "name" or edge["callee_hint"] != query["symbol"]:
                continue
            location = edge["lexical_owner_location_id"]
            owner = owners.get(location)
            if owner:
                results.add((candidate, owner))
            elif location in all_owners:
                ambiguous.add((candidate, all_owners[location]))
    return sorted(results), ("CANDIDATES" if results else "HOLD"), sorted(ambiguous)


def _verify_heldout_references(refs):
    # The intentionally absent marker must not even occur in pinned source.
    # This independent check is stricter than a lexical candidate HOLD.
    for kind, query in HELDOUT_QUERIES:
        if kind == "no_context":
            if HELDOUT_LABELS[kind] or query["symbol"] in refs.read(query["path"])["text"]:
                raise ValueError("negative held-out reference is not independently absent")
    for labels in HELDOUT_LABELS.values():
        for path, symbol, anchor in labels:
            if anchor not in symbol_span(refs.read(path), symbol)["text"]:
                raise ValueError("held-out label anchor missing")


def _score_heldout(candidates, status, ambiguous, label_set):
    # No relevance ranking inferred. Every returned name is a lexical candidate.
    ranked = sorted(set(candidates))[:HELDOUT_K]
    matched = sorted(set(ranked) & label_set)
    missing = sorted(label_set - set(ranked))
    unreviewed = sorted(set(ranked) - label_set)
    encoded_names = json.dumps(ranked, ensure_ascii=False, separators=(",", ":"))
    return {"references": sorted(label_set), "candidates_at_k": ranked,
            "candidate_count": len(set(candidates)), "matched": matched, "missing": missing,
            "unreviewed_candidates": unreviewed, "ambiguous_candidates": sorted(set(ambiguous)),
            "reference_recall_at_k": len(matched) / len(label_set) if label_set else None,
            "reviewed_hit_fraction_at_k": len(matched) / len(ranked) if ranked else None,
            "correct_abstention": status == "HOLD" and not candidates and not ambiguous if not label_set else None,
            "candidate_name_list_bytes": len(encoded_names.encode("utf-8")),
            "candidate_name_list_tokens_estimate": estimate_tokens(encoded_names)}


def heldout_quality_bench(revision):
    if revision != HELDOUT_REVISION:
        raise ValueError("held-out labels require the exact reviewed revision")
    cto = CountingCTO(ROOT)
    # Verify the ground truth independently once. Drift/invalid labels block the
    # experiment, not silently update the reference set.
    refs = PinnedSnapshot(cto, revision)
    _verify_heldout_references(refs)
    rows = []
    for kind, query in HELDOUT_QUERIES:
        label_set = {(path, symbol) for path, symbol, _ in HELDOUT_LABELS[kind]}
        snapshot = PinnedSnapshot(cto, revision)
        calls_before = cto.calls
        start = time.perf_counter()
        candidates, status, ambiguous = _heldout_candidates(snapshot, kind, query)
        elapsed = time.perf_counter() - start
        rows.append({"query_id": kind, "query": query, "candidate_status": status,
                     **_score_heldout(candidates, status, ambiguous, label_set),
                     "seconds": elapsed, "git_calls": cto.calls - calls_before})
    return {"scope": "offline held-out source navigation only", "revision": revision,
            "k": HELDOUT_K, "ranking": "LEXICAL_PATH_SYMBOL", "label_set_complete": False,
            "fixture_scope": "FOUR_MANUALLY_SELECTED_QUERIES_NOT_MODEL_GENERALIZATION", "cases": rows,
            "git_calls_including_reference_review": cto.calls,
            "dependency_completeness": "UNKNOWN", "verified_model_quality": None,
            "release_evidence": False, "dispatch_allowed": False}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--revision', required=True)
    p.add_argument('--trials', type=int, default=3)
    modes = p.add_mutually_exclusive_group()
    modes.add_argument('--dependency-navigation', action='store_true')
    modes.add_argument('--heldout-quality', action='store_true')
    args = p.parse_args(argv)
    if args.heldout_quality:
        result = heldout_quality_bench(args.revision)
    else:
        result = dependency_bench(args.revision) if args.dependency_navigation else bench(args.revision, args.trials)
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == '__main__':
    main()
