"""Pinned context fixtures verify exact spans, metadata and fail-closed behavior."""
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.eaa_context import PinnedSnapshot, compare_capsule, pinned_text, symbol_span
from tools.ai_forge.cto.core import CTO
from tools.ai_forge.queue import TaskTicket


class EaaContextTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "core.autocrlf", "false")
        (self.root / "scripts").mkdir()
        self.target = self.root / "scripts" / "sample.py"
        self.text = "def unrelated():\n    return 'unused'\n\nclass Example:\n    @staticmethod\n    def work():\n        return 42\n"
        self.target.write_bytes(self.text.encode())
        (self.root / "AGENTS.md").write_bytes(b"Keep verifier immutable.\n")
        (self.root / "llms.txt").write_bytes(b"HARD_INVARIANTS:\n- Strict policy.\n")
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        self.rev = self.git("rev-parse", "HEAD").strip()
        self.cto = CTO(self.root)
        self.ticket = TaskTicket("T1", "Fixture", "tier2_builder", ["scripts/sample.py"],
                                 "Improve work", ["Keep behavior"], "python -m unittest")

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], text=True)

    def test_exact_pinned_span_ignores_changed_worktree(self):
        self.target.write_bytes(b"changed working tree\n")
        source = pinned_text(self.cto, self.rev, "scripts/sample.py")
        self.assertEqual(source["sha256"], hashlib.sha256(self.text.encode()).hexdigest())
        span = symbol_span(source, "Example.work")
        self.assertEqual((span["first_line"], span["last_line"]), (5, 7))
        self.assertEqual(span["text"], "    @staticmethod\n    def work():\n        return 42\n")
        result = compare_capsule(self.cto, self.rev, self.ticket, ["Example.work"])
        parsed = json.loads(result["compact_capsule"])
        self.assertEqual(parsed["task"]["verify_cmd"], "python -m unittest")
        self.assertEqual(parsed["task"]["constraints"], ["Keep behavior"])
        self.assertEqual(parsed["policies"][1]["text"], "HARD_INVARIANTS:\n- Strict policy.\n")
        self.assertNotIn("unrelated", parsed["source"][0]["text"])
        self.assertEqual(parsed["source_provenance"]["sha256"], source["sha256"])
        self.assertEqual(parsed["source_provenance"]["blob"], source["blob"])
        self.assertEqual(result["retrieved_symbols"], ["Example.work"])
        self.assertIsNone(result["verified_success"])
        self.assertEqual(result["dependency_completeness"], "UNKNOWN")

    def _commit_source(self, text):
        self.target.write_bytes(text.encode())
        self.git("add", ".")
        self.git("commit", "-qm", "dependency fixture")
        return self.git("rev-parse", "HEAD").strip()

    def test_expansion_is_pinned_transitive_bounded_and_advisory(self):
        text = ("def entry():\n    return helper() + external.run()\n\n"
                "def helper():\n    return nested()\n\n"
                "def nested():\n    return helper()\n\n"
                "def unused():\n    raise AssertionError('not executed')\n")
        rev = self._commit_source(text)
        self.target.write_bytes(b"not the pinned file")
        original = compare_capsule(self.cto, rev, self.ticket, ["entry"])
        expanded = compare_capsule(self.cto, rev, self.ticket, ["entry"], expand_candidates=True,
                                   snapshot=PinnedSnapshot(self.cto, rev))
        self.assertEqual(original["retrieved_symbols"], ["entry"])
        self.assertEqual(expanded["required_symbols"], ["entry"])
        self.assertEqual(expanded["retrieved_symbols"], ["entry", "helper", "nested"])
        self.assertEqual(expanded["dependency_navigation"]["nominated_symbols"], ["helper", "nested"])
        self.assertEqual(expanded["dependency_completeness"], "UNKNOWN")
        self.assertIsNone(expanded["verified_success"])
        parsed = json.loads(expanded["compact_capsule"])
        self.assertEqual(parsed["task"]["verify_cmd"], self.ticket.to_dict()["verify_cmd"])
        self.assertEqual(parsed["policies"], json.loads(original["compact_capsule"])["policies"])
        self.assertEqual(parsed["source"][1]["text"], "def helper():\n    return nested()\n")
        self.assertNotIn("unused", expanded["retrieved_symbols"])
        self.assertEqual(expanded, compare_capsule(self.cto, rev, self.ticket, ["entry"],
                                                  expand_candidates=True))

    def test_expansion_rejects_ambiguous_limit_and_overlapping_definitions(self):
        for text, seed in (
                ("def main():\n    return helper()\ndef helper():\n    pass\ndef helper():\n    pass\n", "main"),
                ("def main():\n    return [" + ", ".join(f"f{i}()" for i in range(16)) + "]\n" +
                 "".join(f"def f{i}():\n    pass\n" for i in range(16)), "main"),
                ("class Example:\n    def work(self):\n        return Example()\n", "Example.work")):
            with self.subTest(seed=seed, text=text):
                rev = self._commit_source(text)
                with self.assertRaises(ValueError):
                    compare_capsule(self.cto, rev, self.ticket, [seed], expand_candidates=True)

    def test_candidate_expansion_never_trims_oversized_context(self):
        rev = self._commit_source("def main():\n    return helper()\ndef helper():\n    return " + repr("x" * 5000) + "\n")
        result = compare_capsule(self.cto, rev, self.ticket, ["main"], expand_candidates=True,
                                 context_limit=512, completion_reserve=128, harness_reserve=64)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["retrieved_symbols"], ["helper", "main"])
        self.assertGreater(result["compact_estimated_tokens"], result["input_budget_estimate"])

    def test_snapshot_matches_uncached_and_never_reuses_new_revision(self):
        snapshot = PinnedSnapshot(self.cto, self.rev)
        first = compare_capsule(self.cto, self.rev, self.ticket, ["Example.work"], snapshot=snapshot)
        self.assertEqual(first, compare_capsule(self.cto, self.rev, self.ticket, ["Example.work"]))
        value = snapshot.read("llms.txt")
        value["text"] = "tampered"
        self.assertNotEqual(snapshot.read("llms.txt")["text"], "tampered")
        with self.assertRaises(AttributeError):
            snapshot.revision = "HEAD"
        snapshot.MAX_FILES = 3
        with self.assertRaises(ValueError):
            snapshot.read("another.py")
        (self.root / "llms.txt").write_bytes(b"New policy.\n")
        self.git("add", "."); self.git("commit", "-qm", "new policy")
        new = self.git("rev-parse", "HEAD").strip()
        with self.assertRaises(ValueError):
            compare_capsule(self.cto, new, self.ticket, ["Example.work"], snapshot=snapshot)
        changed = compare_capsule(self.cto, new, self.ticket, ["Example.work"], snapshot=PinnedSnapshot(self.cto, new))
        self.assertNotEqual(first["policy_hashes"], changed["policy_hashes"])
        self.assertEqual(first, compare_capsule(self.cto, self.rev, self.ticket, ["Example.work"], snapshot=snapshot))

    def test_invalid_queries_and_insufficient_budget_fail_closed(self):
        for rev, path in (("HEAD", "scripts/sample.py"), (self.rev, "../AGENTS.md"),
                          (self.rev, "scripts/*.py")):
            with self.assertRaises(ValueError):
                pinned_text(self.cto, rev, path)
        for symbols in (["missing"], ["Example", "Example.work"], ["Example.work", "Example.work"]):
            with self.assertRaises(ValueError):
                compare_capsule(self.cto, self.rev, self.ticket, symbols)
        result = compare_capsule(self.cto, self.rev, self.ticket, ["Example.work"],
                                 context_limit=64, completion_reserve=16, harness_reserve=16)
        self.assertEqual(result["status"], "HOLD")
        self.ticket.target_files = ["docs/adr/protected.py"]
        with self.assertRaises(ValueError):
            compare_capsule(self.cto, self.rev, self.ticket, ["Example.work"])

    def test_duplicate_definition_is_not_silently_selected(self):
        self.target.write_bytes(b"def foo():\n    pass\ndef foo():\n    pass\n")
        self.git("add", ".")
        self.git("commit", "-qm", "ambiguous")
        source = pinned_text(self.cto, self.git("rev-parse", "HEAD").strip(), "scripts/sample.py")
        with self.assertRaises(ValueError):
            symbol_span(source, "foo")

    def test_multiline_decorator_and_git_symlink_are_exact(self):
        text = "@(\n    dec\n)\ndef foo():\n    pass\n"
        self.target.write_bytes(text.encode())
        self.git("add", ".")
        blob = self.git("rev-parse", ":scripts/sample.py").strip()
        self.git("update-index", "--add", "--cacheinfo", f"120000,{blob},scripts/link.py")
        self.git("commit", "-qm", "decorator and symlink")
        rev = self.git("rev-parse", "HEAD").strip()
        span = symbol_span(pinned_text(self.cto, rev, "scripts/sample.py"), "foo")
        self.assertEqual(span["text"], text)
        with self.assertRaises(ValueError):
            pinned_text(self.cto, rev, "scripts/link.py")
