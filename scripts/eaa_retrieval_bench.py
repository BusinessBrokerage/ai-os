"""Paired exact-retrieval microbenchmark; no inference, editing or release evidence."""
from __future__ import annotations

import argparse
import json
import statistics
import time

from scripts.eaa_context import CTO, ROOT, PinnedSnapshot, TaskTicket, compare_capsule, pinned_text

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


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--revision', required=True)
    p.add_argument('--trials', type=int, default=3)
    p.add_argument('--dependency-navigation', action='store_true')
    args = p.parse_args(argv)
    result = dependency_bench(args.revision) if args.dependency_navigation else bench(args.revision, args.trials)
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == '__main__':
    main()
