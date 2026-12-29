"""Bounded parallel fixed-edit fixture; never a model or task dispatcher."""
import ast
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import statistics
import tempfile
import time
import unittest

from scripts import test_eaa_lanes
from scripts.eaa_lane_review import LaneEdit, review_lane_commits
from scripts.eaa_context import pinned_text


class ParallelFixture(unittest.TestCase):
    def setUp(self):
        plan = test_eaa_lanes.LaneTests()
        self.addCleanup(plan.doCleanups)
        plan.setUp()
        self.plan = plan
        self.repo = plan.fixture
        self.parent = Path(self.enterContext(tempfile.TemporaryDirectory()))
        hooks = self.parent / 'empty-hooks'
        hooks.mkdir()
        self.repo.git('config', 'core.hooksPath', str(hooks))

    def fixed_edit(self, root, ticket, expected):
        # Only known test-owned files/bytes. No execution of generated code.
        import subprocess
        started = time.perf_counter_ns()
        path = root / 'scripts' / (ticket + '.py')
        original = path.read_bytes()
        self.assertEqual(original.count(b'return 42'), 1)
        path.write_bytes(original.replace(b'return 42', f'return {expected}'.encode(), 1))
        def git(*args):
            return subprocess.check_output(['git', '-C', str(root), *args],
                                           text=True, timeout=30)
        git('add', '--', f'scripts/{ticket}.py')
        git('commit', '-qm', 'fixed parallel fixture proposal')
        edit = LaneEdit(ticket, git('rev-parse', 'HEAD').strip(), 'work')
        return edit, started, time.perf_counter_ns()

    def pair(self, parallel):
        proposed = self.plan.run_plan()
        self.assertEqual([x['status'] for x in proposed['lanes']], ['SHADOW_CANDIDATE'] * 2)
        self.assertFalse(proposed['dispatch_allowed'])
        roots = []
        for ticket in ('a', 'b'):
            root = self.parent / ticket
            self.repo.git('worktree', 'add', '--detach', str(root), self.repo.rev)
            roots.append(root)
            self.addCleanup(self.repo.git, 'worktree', 'remove', str(root))
        args = tuple(zip(roots, ('a', 'b'), (43, 44)))
        start = time.perf_counter_ns()
        if parallel:
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(self.fixed_edit, *arg) for arg in args]
                receipts = tuple(f.result(timeout=90) for f in futures)
        else:
            receipts = tuple(self.fixed_edit(*arg) for arg in args)
        edits = tuple(r[0] for r in receipts)
        overlap = max(0, min(r[2] for r in receipts) - max(r[1] for r in receipts))
        if not parallel:
            self.assertEqual(overlap, 0)
        result = review_lane_commits(self.repo.cto, self.plan.manifest, edits)
        self.assertEqual(len(result['candidates']), 2)
        self.assertEqual([c['status'] for c in result['candidates']], ['SCOPE_CANDIDATE'] * 2)
        self.assertFalse(result['merge_allowed'])
        self.assertFalse(result['dispatch_allowed'])
        # A fixed semantic assertion, independent of the patch-scope reviewer.
        for candidate, expected in zip(result['candidates'], (43, 44)):
            source = pinned_text(self.repo.cto, candidate['commit'], candidate['path'])['text']
            node = ast.parse(source).body[0]
            self.assertEqual(node.name, 'work')
            self.assertEqual(len(node.body), 1)
            self.assertIsInstance(node.body[0], ast.Return)
            self.assertEqual(ast.literal_eval(node.body[0].value), expected)
        self.assertEqual(self.repo.git('status', '--porcelain'), '')
        self.assertEqual(self.repo.git('rev-parse', 'HEAD').strip(), self.repo.rev)
        elapsed = time.perf_counter_ns() - start
        return {'mode': 'parallel' if parallel else 'serial',
                'wall_ns': elapsed, 'worker_overlap_ns': overlap, 'fixed_assertions_passed': 2,
                'candidate_scope_passed': 2, 'model_dispatch_count': 0,
                'dispatch_allowed': False, 'merge_allowed': False}

    def test_serial(self):
        self.pair(False)

    def test_parallel(self):
        self.pair(True)


def benchmark():
    """Three paired alternating fixed-input trials; setup/cleanup excluded."""
    samples = []
    for i in range(3):
        for parallel in ((False, True) if i % 2 == 0 else (True, False)):
            test = ParallelFixture()
            try:
                test.setUp()
                samples.append({'trial': i + 1, **test.pair(parallel)})
            finally:
                test.doCleanups()
    medians = {mode: statistics.median(s['wall_ns'] for s in samples if s['mode'] == mode)
               for mode in ('serial', 'parallel')}
    return {'scope': 'fixed_disposable_git_fixture_only', 'trials_per_mode': 3,
            'samples': samples, 'median_wall_ns': medians,
            'speed_ratio': medians['serial'] / medians['parallel'],
            'excludes': ['worktree_setup', 'cleanup', 'model_inference', 'host_isolation'],
            'decision': 'HOLD', 'dispatch_allowed': False, 'release_evidence': False}


if __name__ == '__main__':
    print(json.dumps(benchmark(), indent=2, allow_nan=False))
