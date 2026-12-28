"""Regression tests for honest acceleration measurement receipts."""
import unittest

from scripts.eaa_profile import RECEIPT_NAME, _headroom_ok, summarize


class EaaProfileTest(unittest.TestCase):
    def test_receipt_name_cannot_address_another_path_or_stream(self):
        for name in ("../receipt.json", "file:stream.json", "C:receipt.json", "/receipt.json", "..json"):
            self.assertIsNone(RECEIPT_NAME.fullmatch(name))
        self.assertIsNotNone(RECEIPT_NAME.fullmatch("eaa-01.json"))

    def test_failed_or_changed_profiles_never_pass(self):
        before = {"commit": "abc", "worktree_fingerprint": "one", "policy_hashes": {}}
        result = unittest.TestResult()
        result.testsRun = 3
        result.errors = [("error-test", "traceback")]
        result.skipped = [("skip-test", "unavailable on Windows")]
        receipt = summarize(result, 2.5, 4, before, before)
        self.assertEqual(receipt["status"], "FAILED")
        self.assertEqual(receipt["errors"], 1)
        self.assertEqual(receipt["skipped"], 1)
        self.assertEqual(receipt["failed_test_ids"], ["error-test"])
        self.assertEqual(receipt["subprocess_spawns_in_test_process"], 4)
        after = dict(before, worktree_fingerprint="two")
        self.assertEqual(summarize(unittest.TestResult(), 1, 0, before, after)["status"], "INVALIDATED")

    def test_success_is_scoped_to_unchanged_suite(self):
        before = {"commit": "abc", "worktree_fingerprint": "one", "policy_hashes": {}}
        result = unittest.TestResult()
        result.testsRun = 1
        self.assertEqual(summarize(result, 1, 0, before, before)["status"], "PASSED")

    def test_unknown_headroom_and_empty_suite_are_not_success(self):
        self.assertFalse(_headroom_ok({"ram_used_mib": None, "vram_used_mib": 0}))
        self.assertFalse(_headroom_ok({"ram_used_mib": 12001, "vram_used_mib": 100}))
        self.assertFalse(_headroom_ok({"ram_used_mib": 1000, "vram_used_mib": 4801}))
        self.assertTrue(_headroom_ok({"ram_used_mib": 11900, "vram_used_mib": 4800}))
        before = {"commit": "abc", "worktree_fingerprint": "one", "policy_hashes": {}}
        self.assertEqual(summarize(unittest.TestResult(), 0, 0, before, before)["status"], "INVALIDATED")
