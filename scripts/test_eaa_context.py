"""Pinned context fixtures verify exact spans, metadata and fail-closed behavior."""
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import eaa_context as eaa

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

    def test_system_map_counts_lexical_calls_once_and_pins_exact_source(self):
        source = ("module_call(123)\nclass C:\n    @decorate()\n    async def meth(self):\n"
                  "        def nested():\n            return getattr(self, 'PRIVATE_LITERAL')()\n"
                  "        return nested() + self.other()\n"
                  "def dup():\n    return alpha()\n"
                  "def dup():\n    return beta()\n")
        rev = self._commit_source(source)
        self.target.write_bytes(b"not the pinned file")
        paths = (("01", "scripts/sample.py"),)
        result = eaa._system_map(self.cto, rev, paths, detail=True)
        self.assertEqual(result, eaa._system_map(self.cto, rev, paths, detail=True))
        self.assertEqual(result["counts"], {"files": 1, "functions": 4, "classes": 1, "unresolved_call_expressions": 8})
        row = result["files"][0]
        self.assertEqual(row["sha256"], hashlib.sha256(source.encode()).hexdigest())
        self.assertEqual(row["blob"], pinned_text(self.cto, rev, "scripts/sample.py")["blob"])
        self.assertEqual(row["commit"], rev)
        self.assertEqual([d["symbol"] for d in row["definitions"]], ["C", "C.meth", "C.meth.nested", "dup", "dup"])
        self.assertEqual(len({d["location_id"] for d in row["definitions"]}), 5)
        meth = row["definitions"][1]
        self.assertEqual((meth["first_line"], meth["last_line"], meth["kind"]), (4, 7, "async_function"))
        expected = "\n".join(source.split("\n")[3:7]) + "\n"
        self.assertEqual(meth["statement_line_sha256"], hashlib.sha256(expected.encode()).hexdigest())
        edges = row["unresolved_edges"]
        self.assertEqual(len(edges), 8)
        self.assertTrue(all(edge["target"] is None and edge["resolution"] == "UNRESOLVED" for edge in edges))
        self.assertIsNone(edges[0]["lexical_owner_location_id"])
        self.assertEqual([e["callee_hint"] for e in edges if e["lexical_owner_location_id"] == "5:8"], ["getattr", None])
        self.assertNotIn("PRIVATE_LITERAL", json.dumps(result))
        self.assertNotIn("not the pinned file", json.dumps(result))
        for field in ("wiring_verified", "test_linkage_verified", "runtime_verified", "authorizes_dispatch", "release_evidence"):
            self.assertIs(result[field], False)
        summary = eaa._system_map(self.cto, rev, paths, detail=False)
        self.assertEqual(summary["counts"], result["counts"])
        self.assertNotIn("definitions", summary["files"][0])
        self.assertNotIn("unresolved_edges", summary["files"][0])

    def test_system_map_bounds_and_scope_are_fail_closed(self):
        paths = (("01", "scripts/sample.py"),)
        for limit in ("MAX_MAP_AST_NODES", "MAX_MAP_DEFINITIONS", "MAX_MAP_SCOPE_DEPTH", "MAX_MAP_DETAIL_BYTES"):
            with self.subTest(limit=limit), patch.object(eaa, limit, 0), self.assertRaises(ValueError):
                eaa._system_map(self.cto, self.rev, paths, detail=True)
        with patch.object(eaa, "MAX_MAP_SUMMARY_BYTES", 1), self.assertRaises(ValueError):
            eaa._system_map(self.cto, self.rev, paths, detail=False)
        rev = self._commit_source("def work():\n    return helper()\n")
        with patch.object(eaa, "MAX_MAP_CALLS", 0), self.assertRaises(ValueError):
            eaa._system_map(self.cto, rev, paths, detail=False)
        for bad in (("01", "scripts/../AGENTS.md"), ("99", "scripts/sample.py"), ("01", "scripts/missing.py")):
            with self.subTest(path=bad), self.assertRaises((ValueError, eaa.CTOError)):
                eaa._system_map(self.cto, rev, (bad,), detail=False)
        with self.assertRaises(ValueError):
            eaa._system_map(self.cto, rev, paths + (("02", "SCRIPTS/SAMPLE.PY"),), detail=False)
        with self.assertRaises(ValueError):
            eaa._system_map(self.cto, "HEAD", paths, detail=False)
        with self.assertRaises(ValueError):
            eaa.studio_system_map(self.cto, rev, detail=True)
        with self.assertRaises(ValueError):
            eaa.studio_system_map(self.cto, rev, stage="unknown")
        self.assertEqual([s[0] for s in eaa.STUDIO_PIPELINE], [f"{n:02}" for n in range(1, 9)])
        all_paths = [path for stage in eaa.STUDIO_PIPELINE for path in stage[3]]
        self.assertEqual(len(all_paths), 17)
        self.assertEqual(len(set(p.casefold() for p in all_paths)), 17)
        for selector in ("../AGENTS.md", "scripts/*.py", "SCRIPTS/EAA_CONTEXT.PY"):
            with self.assertRaises(ValueError):
                eaa.studio_system_map(self.cto, rev, path=selector, detail=True)
        with self.assertRaises(ValueError):
            eaa.studio_system_map(self.cto, rev, stage="03", path="scripts/eaa_context.py", detail=True)
        # Exact selector restricts the helper before reading any repository data.
        with patch.object(eaa, "_system_map", return_value={}) as build:
            eaa.studio_system_map(self.cto, rev, path="scripts/eaa_context.py", detail=True)
        build.assert_called_once_with(self.cto, rev, (("01", "scripts/eaa_context.py"),), detail=True)
