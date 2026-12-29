"""Actual disposable Git worktrees; fixed synthetic edits, never agent execution."""
import copy
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts import test_eaa_task_manifest
from scripts.eaa_lane_review import LaneEdit, review_lane_commits, _check_body


class LaneReviewTests(unittest.TestCase):
    def setUp(self):
        fixture = test_eaa_task_manifest.ManifestTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture = fixture
        self.manifest = copy.deepcopy(fixture.manifest)
        self.manifest["tasks"][0]["depends_on"] = []
        self.parent = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.hooks = self.parent / "empty-hooks"
        self.hooks.mkdir()
        fixture.git("config", "core.hooksPath", str(self.hooks))

    def git_at(self, root, *args):
        return subprocess.check_output(["git", "-C", str(root), *args], text=True)

    def branch(self, label):
        root = self.parent / label
        self.fixture.git("worktree", "add", "--detach", str(root), self.fixture.rev)
        self.addCleanup(self.fixture.git, "worktree", "remove", str(root))
        return root

    def commit(self, root):
        self.git_at(root, "add", ".")
        self.git_at(root, "commit", "-qm", "fixed synthetic proposal")
        return self.git_at(root, "rev-parse", "HEAD").strip()

    def edit(self, root, name, old, new):
        path = root / f"scripts/{name}.py"
        path.write_bytes(path.read_bytes().replace(old, new, 1))

    def test_two_real_disposable_worktrees_same_base_disjoint_edits(self):
        a, b = self.branch("lane-a"), self.branch("lane-b")
        self.edit(a, "a", b"return 42", b"return 43")
        self.edit(b, "b", b"return 42", b"return 44")
        edits = (LaneEdit("a", self.commit(a), "work"), LaneEdit("b", self.commit(b), "work"))
        result = review_lane_commits(self.fixture.cto, self.manifest, edits)
        self.assertEqual(len(result["candidates"]), 2)
        self.assertTrue(all(c["status"] == "SCOPE_CANDIDATE" for c in result["candidates"]))
        self.assertFalse(result["merge_allowed"])
        self.assertFalse(result["dispatch_allowed"])
        self.assertFalse(result["worktree_identity_verified"])
        self.assertEqual(self.fixture.git("status", "--porcelain"), "")
        self.assertEqual(self.fixture.git("rev-parse", "HEAD").strip(), self.fixture.rev)

    def test_wrong_path_or_other_symbol_rejected(self):
        for label, name, old, new in (("other-path", "b", b"return 42", b"return 43"),
                                     ("other-symbol", "a", b"def unrelated()", b"def other()"),
                                     ("signature", "a", b"def work()", b"def work(x=1)")):
            with self.subTest(label=label):
                root = self.branch(label)
                self.edit(root, name, old, new)
                edit = LaneEdit("a", self.commit(root), "work")
                with self.assertRaises(ValueError):
                    review_lane_commits(self.fixture.cto, self.manifest, (edit,))

    def test_stale_parent_and_duplicate_commits_rejected(self):
        root = self.branch("stale")
        self.edit(root, "a", b"return 42", b"return 43")
        first = self.commit(root)
        self.edit(root, "a", b"return 43", b"return 44")
        second = self.commit(root)
        for edits in ((LaneEdit("a", second, "work"),),
                      (LaneEdit("a", first, "work"), LaneEdit("b", first, "work")),
                      (LaneEdit("a", first, "unrelated"),)):
            with self.subTest(edits=edits):
                with self.assertRaises(ValueError):
                    review_lane_commits(self.fixture.cto, self.manifest, edits)

    def test_line_offsets_use_lf_not_unicode_separators(self):
        before = "# embedded \u2028 separator\ndef work():\n    return 42\n"
        after = before.replace("return 42", "return 43")
        self.assertEqual(_check_body(before, after, "work"), (1, 1))
        with self.assertRaises(ValueError):
            _check_body(before, after.replace("embedded", "changed"), "work")

    def test_policy_change_or_oversized_edit_rejected(self):
        root = self.branch("policy")
        self.edit(root, "a", b"return 42", b"return 43")
        (root / "llms.txt").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            review_lane_commits(self.fixture.cto, self.manifest, (LaneEdit("a", self.commit(root), "work"),))
        root = self.branch("oversized")
        self.edit(root, "a", b"return 42", b"return " + repr("x" * 5000).encode())
        with self.assertRaises(ValueError):
            review_lane_commits(self.fixture.cto, self.manifest, (LaneEdit("a", self.commit(root), "work"),))
