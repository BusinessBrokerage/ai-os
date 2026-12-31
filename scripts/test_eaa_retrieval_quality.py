"""Fixed, synthetic quality regressions. No model or provider execution."""
from unittest import TestCase
from unittest.mock import patch

from scripts import eaa_retrieval_bench as bench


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
