import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
from scripts.eaa_replay_receipt import audit, STATE, MANIFEST


class ReplayReceiptTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        (self.root / STATE).mkdir(parents=True)
        self.snapshot = SimpleNamespace(commit="a"*40, working_tree_clean=True,
                                        worktree_fingerprint="same", policy_hashes={})
        mock = patch("scripts.eaa_replay_receipt.CTO")
        self.cto = mock.start()
        self.addCleanup(mock.stop)
        self.cto.return_value.bootstrap.return_value = self.snapshot

    def test_missing_ledger_does_not_create_history(self):
        receipt = audit(self.root)
        self.assertEqual(receipt["reason_code"], "LEDGER_UNAVAILABLE")
        self.assertIsNone(receipt["eligible_episodes"])
        self.assertEqual(receipt["actual_runs"], 0)
        self.assertFalse(receipt["dispatch_authorized"])
        self.assertEqual(list((self.root / STATE).iterdir()), [])

    def test_plan_is_not_evidence(self):
        (self.root / MANIFEST).write_text("{}", encoding="utf-8")
        with patch("scripts.eaa_replay_receipt.plan_replay", return_value={
            "status": "PLAN_ONLY", "reason": "eligible fixture grid",
            "available_episodes": 25, "eligible_episodes": 20, "expected_total_runs": 120,
            "runs": [{"private": "do not expose"}]
        }):
            receipt = audit(self.root)
        self.assertEqual(receipt["reason_code"], "FIXTURE_GRID_ONLY")
        self.assertEqual(receipt["expected_total_runs"], 120)
        self.assertEqual(receipt["actual_runs"], 0)
        self.assertNotIn("runs", receipt)
        self.assertFalse(receipt["dispatch_authorized"])

    def test_changed_snapshot_is_hold(self):
        modified = SimpleNamespace(**{**vars(self.snapshot), "worktree_fingerprint": "changed"})
        self.cto.return_value.bootstrap.side_effect = [self.snapshot, modified]
        with patch("scripts.eaa_replay_receipt.plan_replay", return_value={
            "status": "PLAN_ONLY", "reason": "eligible fixture grid", "expected_total_runs": 120
        }):
            receipt = audit(self.root)
        self.assertEqual(receipt["status"], "HOLD")
        self.assertEqual(receipt["expected_total_runs"], 0)
