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

    def test_system_map_exact_symbol_is_bounded_and_lexical_only(self):
        rev = self._commit_source("class C:\n    def work(self):\n        def nested():\n"
                                  "            return hidden()\n        return self.call() + nested()\n"
                                  "def dup():\n    return first()\ndef dup():\n    return second()\n")
        paths = (("01", "scripts/sample.py"),)
        self.target.write_text("changed outside pinned revision", encoding="utf-8")
        result = eaa._system_map(self.cto, rev, paths, detail=True, symbol="C.work")
        self.assertEqual(result["scope"], "PINNED_PYTHON_EXACT_SYMBOL_ONLY")
        self.assertEqual(result["counts_scope"], "FILE_TOTALS")
        self.assertEqual([row["symbol"] for row in result["files"][0]["definitions"]], ["C.work"])
        self.assertEqual([row["callee_hint"] for row in result["files"][0]["unresolved_edges"]],
                         ["self.call", "nested"])
        self.assertNotIn("hidden", json.dumps(result))
        self.assertNotIn("changed outside pinned revision", json.dumps(result))
        self.assertFalse(result["authorizes_dispatch"])
        self.assertFalse(result["wiring_verified"])
        self.assertFalse(result["runtime_verified"])
        for bad in ("dup", "work", "C.missing", "C.*", ""):
            with self.subTest(symbol=bad), self.assertRaises(ValueError):
                eaa._system_map(self.cto, rev, paths, detail=True, symbol=bad)
        with patch.object(eaa, "MAX_MAP_SUMMARY_BYTES", 1), self.assertRaises(ValueError):
            eaa._system_map(self.cto, rev, paths, detail=True, symbol="C.work")
        for options in ({"symbol": "work"}, {"symbol": "work", "path": "studio/server.js", "family": "studio-js"},
                        {"symbol": "work", "path": "scripts/eaa_context.py", "detail": True},
                        {"symbol": "work", "path": "scripts/*.py"}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                eaa.studio_system_map(self.cto, rev, **options)
        with patch.object(eaa, "_system_map", return_value={}) as build:
            eaa.studio_system_map(self.cto, rev, path="scripts/eaa_context.py", symbol="main")
        build.assert_called_once_with(self.cto, rev, (("01", "scripts/eaa_context.py"),), detail=True, symbol="main")

    def test_function_registry_logical_identity_and_revision_instance(self):
        rev1 = self._commit_source("def work():\n    return call()\nclass C:\n    async def meth(self):\n        return work()\n")
        path = (("01", "scripts/sample.py"),)
        first = eaa._system_map(self.cto, rev1, path, detail=True, functions_only=True)
        self.assertEqual(first["scope"], "PINNED_PYTHON_FUNCTION_REGISTRY_ONLY")
        self.assertEqual(first["function_registry"]["function_records_emitted"], 2)
        self.assertEqual(first["function_registry"]["declarations"], "ALL_SELECTED_NAMED_FUNCTIONS")
        self.assertEqual(first["function_registry"]["repository_pipeline_completeness"], "UNKNOWN_FIXED_CATALOG_ONLY")
        row = first["files"][0]
        self.assertNotIn("unresolved_edges", row)
        self.assertEqual([d["symbol"] for d in row["definitions"]], ["work", "C.meth"])
        before = row["definitions"][0]
        rev2 = self._commit_source("# shifted\ndef work():\n    return other_call()\nclass C:\n    async def meth(self):\n        return work()\n")
        self.target.write_text("worktree drift ignored", encoding="utf-8")
        next_result = eaa._system_map(self.cto, rev2, path, detail=True, functions_only=True)
        after = next_result["files"][0]["definitions"][0]
        self.assertEqual(before["symbol_id"], after["symbol_id"])
        self.assertNotEqual(before["definition_instance_id"], after["definition_instance_id"])
        self.assertNotEqual(before["statement_line_sha256"], after["statement_line_sha256"])
        self.assertEqual(next_result["files"][0]["commit"], rev2)
        self.assertFalse(next_result["wiring_verified"])
        self.assertFalse(next_result["runtime_verified"])
        self.assertFalse(next_result["authorizes_dispatch"])

    def test_function_registry_duplicate_ancestors_and_typed_unresolved_hint(self):
        rev = self._commit_source("class C:\n    def work(self):\n        return a()\nclass C:\n    def different(self):\n        return b()\ndef dup():\n    pass\ndef dup():\n    pass\n")
        path = (("01", "scripts/sample.py"),)
        result = eaa._system_map(self.cto, rev, path, detail=True)
        row = result["files"][0]
        self.assertTrue(all(d["symbol_id"] is None for d in row["definitions"]))
        self.assertEqual(len({d["definition_instance_id"] for d in row["definitions"]}), 6)
        self.assertTrue(all(d["relationship"] == "DECLARED_IN_PINNED_FILE" for d in row["definitions"]))
        self.assertTrue(all(e["edge_kind"] == "LEXICAL_CALL_HINT" and e["target"] is None for e in row["unresolved_edges"]))
        with self.assertRaises(ValueError):
            eaa._system_map(self.cto, rev, path, detail=True, symbol="C.work")

    def test_map_coverage_pins_tree_classifies_missing_and_unknown(self):
        # Only the reviewed catalog name gets a stage. Another Python file,
        # an ignored/untracked file and a historical source cannot impersonate it.
        mapped = self.root / "scripts/eaa_context.py"
        mapped.write_text("def sample(): pass\n", encoding="utf-8")
        extra = self.root / "tools/ai_forge/new.py"
        extra.parent.mkdir(parents=True)
        extra.write_text("def new(): pass\n", encoding="utf-8")
        outside = self.root / "unscanned.py"
        outside.write_text("def outside(): pass\n", encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-qm", "tracked map coverage fixture")
        rev = self.git("rev-parse", "HEAD").strip()
        (self.root / "scripts/untracked.py").write_text("no source", encoding="utf-8")
        result = eaa.studio_map_coverage(self.cto, rev)
        self.assertEqual(result["counts"]["tracked_python_paths"], 3)
        self.assertEqual(result["counts"]["reviewed_catalog_present"], 1)
        self.assertEqual(result["counts"]["unclassified_paths"], 2)
        self.assertEqual(result["function_completeness"], "UNKNOWN")
        self.assertFalse(result["authorizes_dispatch"])
        self.assertEqual(len(result["missing_catalog_paths"]), 16)
        rows = {r["path"]:r for r in result["paths"]}
        self.assertEqual(rows["scripts/eaa_context.py"]["stage"], "01")
        self.assertIsNone(rows["tools/ai_forge/new.py"]["stage"])
        self.assertNotIn("unscanned.py", rows)
        self.assertNotIn("scripts/untracked.py", rows)
        with patch.object(eaa, "MAX_MAP_CENSUS_PATHS", 1), self.assertRaises(ValueError):
            eaa.studio_map_coverage(self.cto, rev)
        with patch.object(eaa, "MAX_MAP_CENSUS_BYTES", 1), self.assertRaises(ValueError):
            eaa.studio_map_coverage(self.cto, rev)
        with self.assertRaises(ValueError):
            eaa.studio_map_coverage(self.cto, "HEAD")

    def test_function_registry_selection_and_limits(self):
        for options in ({"functions_only": True, "family": "rust"},
                        {"functions_only": True, "detail": True},
                        {"functions_only": True, "path": "scripts/eaa_context.py", "symbol": "main"},
                        {"functions_only": True, "path": "scripts/*.py"}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                eaa.studio_system_map(self.cto, self.rev, **options)
        with patch.object(eaa, "_system_map", return_value={}) as build:
            eaa.studio_system_map(self.cto, self.rev, path="scripts/eaa_context.py", functions_only=True)
        build.assert_called_once_with(self.cto, self.rev, (("01", "scripts/eaa_context.py"),), detail=True, functions_only=True)
        with patch.object(eaa, "MAX_MAP_DETAIL_BYTES", 1), self.assertRaises(ValueError):
            eaa._system_map(self.cto, self.rev, (("01", "scripts/sample.py"),), detail=True, functions_only=True)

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

    def test_cross_system_map_manifest_and_anchor_only_evidence(self):
        studio = self.root / "studio"
        studio.mkdir()
        original = "app.get('/api/engineering-acceleration', (_req, res) => {\napp.get('/api/performance-registry', (req, res) => {\nPRIVATE_LITERAL\n"
        server = studio / "server.js"
        server.write_bytes(original.encode())
        package = studio / "package.json"
        package.write_bytes(b'{"name":"ai-os-studio","scripts":{"dev":"node server.js","start":"PRIVATE_INJECTION && node server.js","test":"node --test tests/studio.test.mjs tests/performance-statistics.test.mjs"}}')
        self.git("add", "."); self.git("commit", "-qm", "cross family")
        rev = self.git("rev-parse", "HEAD").strip()
        server.write_bytes(b"not the pinned file")
        package.write_bytes(b"not the pinned manifest")
        result = eaa.studio_system_map(self.cto, rev, family="studio-js", path="studio/server.js", detail=True)
        self.assertEqual(result["typescript_coverage"], "NOT_IN_REVIEWED_CATALOG")
        row = result["files"][0]
        self.assertEqual(row["sha256"], hashlib.sha256(original.encode()).hexdigest())
        self.assertEqual(row["commit"], rev)
        self.assertEqual(row["blob"], pinned_text(self.cto, rev, "studio/server.js")["blob"])
        self.assertEqual([r["line"] for r in row["records"]], [1, 2])
        self.assertEqual(row["records"][0]["line_sha256"], hashlib.sha256(original.split("\n")[0].encode()).hexdigest())
        self.assertTrue(all(r["resolution"] == "UNVERIFIED" for r in row["records"]))
        self.assertNotIn("PRIVATE_LITERAL", json.dumps(result))
        self.assertIsNone(result["counts"]["functions"])
        self.assertIsNone(result["counts"]["unresolved_call_expressions"])
        for flag in ("syntax_verified", "wiring_verified", "test_linkage_verified", "runtime_verified", "authorizes_dispatch", "release_evidence"):
            self.assertIs(result[flag], False)
        manifest = eaa.studio_system_map(self.cto, rev, family="studio-js", path="studio/package.json", detail=True)
        records = {r["id"]: r for r in manifest["files"][0]["records"]}
        self.assertEqual(records["dev"]["target_candidates"], ["studio/server.js"])
        self.assertEqual(records["start"]["target_candidates"], [])
        self.assertEqual(records["start"]["status"], "MISSING_OR_UNREVIEWED_DECLARATION")
        self.assertNotIn("PRIVATE_INJECTION", json.dumps(manifest))
        self.assertNotIn("records", eaa.studio_system_map(self.cto, rev, family="studio-js", path="studio/server.js")["files"][0])
        with patch.object(eaa, "MAX_MAP_DETAIL_BYTES", 1), self.assertRaises(ValueError):
            eaa.studio_system_map(self.cto, rev, family="studio-js", path="studio/server.js", detail=True)
        for bad in ("../AGENTS.md", "studio/*.js", "STUDIO/SERVER.JS", "scripts/eaa_context.py"):
            with self.subTest(path=bad), self.assertRaises(ValueError):
                eaa.studio_system_map(self.cto, rev, family="studio-js", path=bad, detail=True)
        with self.assertRaises(ValueError):
            eaa.studio_system_map(self.cto, rev, family="studio-js", stage="02", path="studio/server.js", detail=True)
        with self.assertRaises(ValueError):
            eaa.studio_system_map(self.cto, rev, family="studio-js", detail=True)
        with self.assertRaises(ValueError):
            eaa.studio_system_map(self.cto, rev, family="unknown")
        self.git("update-index", "--cacheinfo", "120000," + row["blob"] + ",studio/server.js")
        self.git("commit", "-qm", "nonregular source pin")
        link_rev = self.git("rev-parse", "HEAD").strip()
        with self.assertRaises(ValueError):
            eaa.studio_system_map(self.cto, link_rev, family="studio-js", path="studio/server.js", detail=True)

    def test_cross_map_manifest_and_anchor_uncertainty(self):
        for invalid in ('{"scripts":{},"scripts":{}}', '{"scripts":{"dev":NaN}}', '[]'):
            with self.subTest(value=invalid), self.assertRaises(ValueError):
                eaa._js_map_declarations(invalid)
        anchors = (("test", "literal anchor"),)
        for text, status in (("comment literal anchor", "ANCHOR_MISSING"), ("literal anchor\nliteral anchor", "ANCHOR_AMBIGUOUS")):
            row = eaa._text_map_anchors(text, anchors)[0]
            self.assertEqual(row["status"], status)
            self.assertIsNone(row["line"])
            self.assertIsNone(row["line_sha256"])
        members = list(eaa.RUST_TARGETS)
        good = '[workspace]\nmembers = ' + json.dumps(members)
        self.assertEqual(eaa._rust_map_declarations("Cargo.toml", good)[0]["status"], "DECLARED_MEMBER_SET")
        for bad in (members + ["../PRIVATE_MEMBER"], members[:-1] + ["crates/*"], members[:-1] + [members[0]]):
            result = eaa._rust_map_declarations("Cargo.toml", '[workspace]\nmembers = ' + json.dumps(bad))[0]
            self.assertEqual(result["status"], "STALE_OR_UNREVIEWED_MEMBER_SET")
            self.assertEqual(result["target_candidates"], [])
            self.assertNotIn("PRIVATE_MEMBER", json.dumps(result))
        with self.assertRaises(ValueError):
            eaa._rust_map_declarations("Cargo.toml", good + "\nmembers = []")
        package = '[package]\nname = "libaios"\n[lib]\nname = "libaios"\n'
        self.assertEqual(eaa._rust_map_declarations("crates/libaios/Cargo.toml", package)[0]["target_candidates"], ["crates/libaios/src/lib.rs"])
        stale = eaa._rust_map_declarations("crates/libaios/Cargo.toml", package + 'path = "../PRIVATE_MEMBER"')[0]
        self.assertEqual(stale["target_candidates"], [])
        self.assertEqual(stale["status"], "MISSING_OR_UNREVIEWED_DECLARATION")
        for family, rows in eaa.CROSS_MAP_CATALOG.items():
            with self.subTest(family=family):
                paths = [row[1] for row in rows]
                self.assertLessEqual(len(paths), PinnedSnapshot.MAX_FILES)
                self.assertEqual(len(set(p.casefold() for p in paths)), len(paths))

    def test_lexical_test_nomination_uses_pinned_test_blob_not_worktree(self):
        target = self.root / "scripts" / "test_eaa_context.py"
        target.write_bytes(b"from scripts.eaa_context import OtherWidget\n"
                           b"def test_fixture():\n    w = OtherWidget()\n    w.check()\n")
        self.git("add", ".")
        self.git("commit", "-qm", "test nomination fixture")
        revision = self.git("rev-parse", "HEAD").strip()
        target.write_text("not the pinned source", encoding="utf-8")
        actual = eaa.nominate_lexical_tests(PinnedSnapshot(self.cto, revision),
                                           "scripts/eaa_context.py", "OtherWidget.check")
        self.assertEqual(actual, ([("scripts/test_eaa_context.py", "test_fixture")], []))

    def test_pinned_blob_long_metadata_uses_two_git_reads_and_preserves_bytes(self):
        path = "scripts/sample.py"
        raw = self.text.encode("utf-8")
        expected_id = self.git("rev-parse", f"{self.rev}:{path}").strip()
        with patch.object(self.cto, "_git", wraps=self.cto._git) as calls:
            snap = PinnedSnapshot(self.cto, self.rev)
            observed = snap.read(path)
            self.assertEqual(snap.read(path), observed)
        prefix = ("--no-replace-objects",)
        self.assertEqual([call.args for call in calls.call_args_list], [
            prefix + ("cat-file", "-t", self.rev),
            prefix + ("ls-tree", "-l", "-z", self.rev, "--", path),
            prefix + ("cat-file", "blob", expected_id),
        ])
        self.assertEqual(observed, {"path": path, "commit": self.rev, "blob": expected_id,
                                    "sha256": hashlib.sha256(raw).hexdigest(),
                                    "trust": eaa.TRUST, "text": self.text})

        # A real Git blob that exceeds the cap is rejected before content read.
        with patch.object(eaa, "MAX_SOURCE_BYTES", len(raw) - 1), \
                patch.object(self.cto, "_git", wraps=self.cto._git) as calls:
            with self.assertRaisesRegex(ValueError, "source size exceeds"):
                PinnedSnapshot(self.cto, self.rev).read(path)
        self.assertEqual([call.args[1] for call in calls.call_args_list], ["cat-file", "ls-tree"])

    def test_pinned_blob_rejects_bad_long_metadata_before_content_read(self):
        path = "scripts/sample.py"
        obj = b"a" * 40
        def entry(size=b"1", mode=b"100644", kind=b"blob", oid=obj, name=path.encode()):
            return b" ".join((mode, kind, oid, size)) + b"\t" + name + b"\0"
        for metadata in (
            b"", entry() + entry(), entry()[:-1], entry(size=b""),
            entry(size=b"-1"), entry(size=b"+1"), entry(size=b"01"),
            entry(size=b"-"), entry(size=b"1.0"), entry(size=b"9" * 100),
            entry(size=str(eaa.MAX_SOURCE_BYTES + 1).encode()),
            entry(mode=b"120000"), entry(kind=b"tree"), entry(oid=b"g" * 40),
            entry(name=b"scripts/other.py"), entry(size=b"\xff"),
        ):
            with self.subTest(metadata=metadata), patch.object(self.cto, "_git", return_value=metadata) as calls:
                with self.assertRaises(ValueError):
                    eaa._pinned_text(self.cto, self.rev, path, checked_commit=True)
                calls.assert_called_once_with("--no-replace-objects", "ls-tree", "-l", "-z",
                                              self.rev, "--", path)

    def test_pinned_blob_content_still_requires_exact_size_and_hash(self):
        path = "scripts/sample.py"
        raw = b"x\n"
        for declared_size, object_id in (
            (len(raw), "a" * 40),
            (len(raw) + 1, hashlib.sha1(f"blob {len(raw) + 1}\0".encode("ascii") + raw,
                                       usedforsecurity=False).hexdigest()),
        ):
            meta = f"100644 blob {object_id} {declared_size}\t{path}\0".encode("ascii")
            with self.subTest(size=declared_size), patch.object(self.cto, "_git", side_effect=[meta, raw]) as calls:
                with self.assertRaises(ValueError):
                    eaa._pinned_text(self.cto, self.rev, path, checked_commit=True)
                self.assertEqual(calls.call_count, 2)
