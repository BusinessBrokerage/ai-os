"""Fixed, synthetic quality regressions. No model or provider execution."""
from unittest import TestCase
from unittest.mock import patch

from scripts import eaa_retrieval_bench as bench
from scripts import eaa_context as context
from scripts import eaa_source_links as links


class Snapshot:
    def __init__(self, source):
        self.source = source

    def read(self, path):
        return {"text": self.source, "path": path}


class RetrievalQualityTests(TestCase):
    def test_scoring_retains_misses_and_unreviewed_without_false_precision(self):
        hit, unknown, missing = ("a", "hit"), ("b", "unknown"), ("c", "missing")
        labels = {hit, missing}
        actual = bench._score_heldout([unknown, hit, hit], "CANDIDATES", [], labels)
        self.assertEqual(actual["candidates_at_k"], [hit, unknown])
        self.assertEqual(actual["matched"], [hit])
        self.assertEqual(actual["missing"], [missing])
        self.assertEqual(actual["unreviewed_candidates"], [unknown])
        self.assertEqual(actual["reference_recall_at_k"], 0.5)
        self.assertEqual(actual["reviewed_hit_fraction_at_k"], 0.5)
        with patch.object(bench, "HELDOUT_K", 1):
            limited = bench._score_heldout([unknown, hit], "CANDIDATES", [], labels)
        self.assertEqual(limited["candidates_at_k"], [hit])
        missed = bench._score_heldout([], "HOLD", [], labels)
        self.assertEqual(missed["reference_recall_at_k"], 0)
        self.assertIsNone(missed["reviewed_hit_fraction_at_k"])
        self.assertFalse(bench._score_heldout([], "HOLD", [hit], set())["correct_abstention"])
        self.assertTrue(bench._score_heldout([], "HOLD", [], set())["correct_abstention"])

    def test_negative_reference_verified_independently(self):
        queries = (("no_context", {"path": "fixed.py", "symbol": "__absent"}),)
        with patch.object(bench, "HELDOUT_QUERIES", queries), patch.object(bench, "HELDOUT_LABELS", {"no_context": ()}):
            bench._verify_heldout_references(Snapshot("def unrelated(): pass"))
            with self.assertRaisesRegex(ValueError, "not independently absent"):
                bench._verify_heldout_references(Snapshot("# __absent"))

    def test_candidate_not_given_reference_labels(self):
        path = "scripts/eaa_context.py"
        query = {"path": path, "diagnostic": "diagnostic"}
        definition = {"first_line": 1, "last_line": 3, "first_column_byte": 0,
                      "symbol": "actual", "location_id": "1:0"}
        row = {"definitions": [definition]}
        with patch.object(bench, "_map_file", return_value=row):
            before = bench._heldout_candidates(Snapshot("diagnostic"), "trace_to_code", query)
            with patch.object(bench, "HELDOUT_LABELS", {"trace_to_code": (("fake", "leak", "bad"),)}):
                after = bench._heldout_candidates(Snapshot("diagnostic"), "trace_to_code", query)
        self.assertEqual(before, after)
        self.assertEqual(before, ([(path, "actual")], "CANDIDATES", []))
        duplicate = {**definition, "location_id": "5:0", "first_line": 5, "last_line": 7}
        with patch.object(bench, "_map_file", return_value={"definitions": [definition, duplicate]}):
            self.assertEqual(bench._heldout_candidates(Snapshot("diagnostic"), "trace_to_code", query),
                             ([], "HOLD", [(path, "actual")]))

    def test_wrong_revision_rejected_before_io(self):
        with patch.object(bench, "CountingCTO") as cto:
            with self.assertRaisesRegex(ValueError, "exact reviewed revision"):
                bench.heldout_quality_bench("HEAD")
            cto.assert_not_called()

    def test_lexical_test_nomination_is_general_and_unambiguous(self):
        text = """from sample.module import Gadget as G
class Suite:
    def test_real(self):
        instance = G()
        self.assertEqual(instance.work(), 1)
    def test_reassigned(self):
        instance = G()
        instance = Other()
        instance.work()
    def test_other(self):
        instance = Other()
        instance.work()
    def test_nested(self):
        instance = G()
        def inner():
            instance.work()
    def test_shadow(self, G):
        instance = G()
        instance.work()
    def test_text(self):
        instance = G()
        return "instance.work()"
    def test_overwritten(self):
        instance = G()
        instance.work = other
        instance.work()
    def test_duplicate(self):
        instance = G()
        instance.work()
    def test_duplicate(self):
        instance = G()
        instance.work()
"""
        expected = (["Suite.test_real"], ["Suite.test_duplicate"])
        self.assertEqual(context._lexical_test_methods(text, "sample.module", "Gadget", "work"), expected)
        self.assertEqual(context._lexical_test_methods(text + "\nfrom other import Gadget as G",
                                                       "sample.module", "Gadget", "work"), ([], []))
        with patch.object(context, "MAX_MAP_AST_NODES", 1):
            with self.assertRaisesRegex(ValueError, "AST limit"):
                context._lexical_test_methods(text, "sample.module", "Gadget", "work")

    def test_exact_conventional_path_no_scan_or_fallback(self):
        from unittest.mock import Mock
        snapshot = Mock()
        snapshot.read.return_value = {"text": "from scripts.eaa_context import Widget\n"
                                             "def test_fixture():\n    w = Widget()\n    w.check()\n"}
        self.assertEqual(context.nominate_lexical_tests(snapshot, "scripts/eaa_context.py", "Widget.check"),
                         ([("scripts/test_eaa_context.py", "test_fixture")], []))
        snapshot.read.assert_called_once_with("scripts/test_eaa_context.py")
        snapshot.reset_mock()
        self.assertEqual(context.nominate_lexical_tests(snapshot, "../other.py", "Widget.check"), ([], []))
        snapshot.read.assert_not_called()
        snapshot.read.side_effect = ValueError("source is missing or ambiguous")
        self.assertEqual(context.nominate_lexical_tests(snapshot, "scripts/eaa_context.py", "Widget.check"), ([], []))
        snapshot.read.side_effect = ValueError("source size exceeds offline limit")
        with self.assertRaisesRegex(ValueError, "size"):
            context.nominate_lexical_tests(snapshot, "scripts/eaa_context.py", "Widget.check")

    def test_reviewed_link_filter_does_not_read_unrelated_paths(self):
        from unittest.mock import Mock
        snapshot = Mock(revision=bench.HELDOUT_REVISION)
        result = links.project_reviewed_links(snapshot, target_path="scripts/eaa_context.py")
        self.assertEqual(result["edges"], [])
        snapshot.read.assert_not_called()
