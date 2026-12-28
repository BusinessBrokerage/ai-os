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


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--revision', required=True)
    p.add_argument('--trials', type=int, default=3)
    args = p.parse_args(argv)
    print(json.dumps(bench(args.revision, args.trials), indent=2, allow_nan=False))


if __name__ == '__main__':
    main()
