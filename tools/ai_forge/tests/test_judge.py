"""Tests for the Judge Expert approval gate (L-130).

Pure stdlib unittest. Verifies:
- RequireHumanApproval vs AutoApprove decisions
- TAINTED_EXTERNAL mutating intent gating
- 3-strike lock behavior
- Human reset of strikes
- No self-approval (decisions are deterministic, not model-driven)
"""

from __future__ import annotations

from scripts.ci_test_env import patched_environment
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from ai_forge.judge import JudgeExpert


class TestJudgeExpertInit(unittest.TestCase):
    def test_default_state_no_strikes(self):
        with tempfile.TemporaryDirectory() as td:
            # Patch the state dir to use temp dir
            judge = JudgeExpert.__new__(JudgeExpert)
            judge.repo_root = pathlib.Path(td)
            judge.state_dir = judge.repo_root / "tools" / "ai_forge" / "state"
            judge.state_dir.mkdir(parents=True, exist_ok=True)
            judge.strike_file = judge.state_dir / "judge_strikes.json"
            data = judge._load_strikes()
            self.assertEqual(data, {"strikes": {}, "locked": False, "locked_until": 0})

    def test_strike_limit_is_three(self):
        with tempfile.TemporaryDirectory() as td:
            judge = JudgeExpert.__new__(JudgeExpert)
            judge.repo_root = pathlib.Path(td)
            judge.state_dir = judge.repo_root / "tools" / "ai_forge" / "state"
            judge.state_dir.mkdir(parents=True, exist_ok=True)
            judge.strike_file = judge.state_dir / "judge_strikes.json"
            self.assertEqual(judge.THREE_STRIKE_LIMIT, 3)


class TestJudgeEvaluateIntent(unittest.TestCase):
    def setUp(self):
        self.td = self.enterContext(tempfile.TemporaryDirectory())
        self.repo_root = pathlib.Path(self.td) / "repo"
        self.repo_root.mkdir()
        self.enterContext(patched_environment({"AIOS_STATE_DIR": str(pathlib.Path(self.td) / "state")}))
        self.judge = JudgeExpert(self.repo_root)

    def test_safe_non_mutating_intent_auto_approve(self):
        result = self.judge.evaluate_intent(
            ticket_id="L-001",
            intent_verb="status",
            taint_mask=0,
            is_mutating=False,
        )
        self.assertEqual(result["decision"], "AutoApprove")
        self.assertIn("safe", result["reason"].lower())
        self.assertFalse(result["locked"])

    def test_tainted_external_mutating_requires_human_approval(self):
        result = self.judge.evaluate_intent(
            ticket_id="L-002",
            intent_verb="promote_skill",
            taint_mask=1,
            is_mutating=True,
        )
        self.assertEqual(result["decision"], "RequireHumanApproval")
        self.assertIn("tainted", result["reason"].lower())
        self.assertFalse(result["locked"])

    def test_require_human_approval_verb_needs_approval(self):
        result = self.judge.evaluate_intent(
            ticket_id="L-003",
            intent_verb="RequireHumanApproval",
            taint_mask=0,
            is_mutating=False,
            human_approved=False,
        )
        self.assertEqual(result["decision"], "RequireHumanApproval")
        self.assertIn("not yet approved", result["reason"])

    def test_require_human_approval_verb_with_approval_auto_approves(self):
        result = self.judge.evaluate_intent(
            ticket_id="L-004",
            intent_verb="RequireHumanApproval",
            taint_mask=0,
            is_mutating=False,
            human_approved=True,
        )
        self.assertEqual(result["decision"], "AutoApprove")

    def test_uncertain_intent_defaults_to_human_approval(self):
        result = self.judge.evaluate_intent(
            ticket_id="L-005",
            intent_verb="unknown_verb",
            taint_mask=0,
            is_mutating=True,
        )
        self.assertEqual(result["decision"], "RequireHumanApproval")


class TestJudgeStrikeLock(unittest.TestCase):
    def setUp(self):
        self.td = self.enterContext(tempfile.TemporaryDirectory())
        self.repo_root = pathlib.Path(self.td) / "repo"
        self.repo_root.mkdir()
        self.enterContext(patched_environment({"AIOS_STATE_DIR": str(pathlib.Path(self.td) / "state")}))
        self.judge = JudgeExpert(self.repo_root)

    def test_not_locked_initially(self):
        self.assertFalse(self.judge.is_locked())

    def test_three_strikes_triggers_lock(self):
        # Record 3 strikes
        for i in range(3):
            result = self.judge.record_strike("L-010")
        self.assertTrue(result["locked"])
        self.assertTrue(self.judge.is_locked())
        self.assertEqual(result["strikes"], 3)

    def test_locked_intent_is_denied(self):
        # Trigger lock
        for i in range(3):
            self.judge.record_strike("L-011")
        result = self.judge.evaluate_intent(
            ticket_id="L-011",
            intent_verb="status",
            taint_mask=0,
            is_mutating=False,
        )
        self.assertEqual(result["decision"], "Denied")
        self.assertTrue(result["locked"])
        self.assertIn("3-strike lock", result["reason"])

    def test_human_reset_clears_lock(self):
        # Trigger lock then reset with explicit independent human approver
        for _ in range(3):
            self.judge.record_strike("L-012")
        self.assertTrue(self.judge.is_locked())
        result = self.judge.reset_strikes("L-012", approved_by="alice", actor="bob")
        self.assertTrue(result["ok"])
        self.assertFalse(self.judge.is_locked())

    def test_strike_count_persists_across_calls(self):
        self.judge.record_strike("L-013")
        self.judge.record_strike("L-013")
        data = self.judge._load_strikes()
        self.assertEqual(data["strikes"]["L-013"], 2)


class TestJudgeCLIArgs(unittest.TestCase):
    def test_cli_judge_status(self):
        with tempfile.TemporaryDirectory() as td, patched_environment({"AIOS_STATE_DIR": str(pathlib.Path(td) / "state")}
        ):
            judge = JudgeExpert(pathlib.Path(td))
            data = judge._load_strikes()
            self.assertEqual(data, {"strikes": {}, "locked": False, "locked_until": 0})


if __name__ == "__main__":
    unittest.main()
