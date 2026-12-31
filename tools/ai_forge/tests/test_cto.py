"""Regression tests for the advisory CTO and local checkpoint store."""

import contextlib
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from tools.ai_forge import cli
from tools.ai_forge.cto import CTO, CheckpointManager, CTOError


class TestCTO(unittest.TestCase):
    _seed_tmp: tempfile.TemporaryDirectory[str]
    _seed_repo: pathlib.Path

    @classmethod
    def setUpClass(cls) -> None:
        cls._seed_tmp = tempfile.TemporaryDirectory()
        cls._seed_repo = pathlib.Path(cls._seed_tmp.name) / "seed"
        cls._seed_repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=cls._seed_repo, check=True, capture_output=True)
        (cls._seed_repo / "AGENTS.md").write_text("Project rules\n", encoding="utf-8")
        (cls._seed_repo / "llms.txt").write_text("Project invariants\n", encoding="utf-8")
        (cls._seed_repo / "tracked.txt").write_text("original\n", encoding="utf-8")
        subprocess.run(["git", "add", "AGENTS.md", "llms.txt", "tracked.txt"], cwd=cls._seed_repo, check=True, capture_output=True)
        subprocess.run(
            ["git", "-c", "user.name=CTO Test", "-c", "user.email=cto@example.invalid", "commit", "-qm", "initial"],
            cwd=cls._seed_repo,
            check=True,
            capture_output=True,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._seed_tmp.cleanup()

    def setUp(self) -> None:
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = pathlib.Path(self.tmp) / "repo"
        shutil.copytree(self._seed_repo, self.root)
        self.state = pathlib.Path(self.tmp) / "state"
        self.enterContext(patch.dict(os.environ, {"AIOS_STATE_DIR": str(self.state)}))
        self.cto = CTO(self.root)
        self.manager = CheckpointManager(self.cto)

    def git(self, *args: str) -> None:
        subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True)

    def run_cli(self, *args: str) -> tuple[int, dict]:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = cli.main(["cto", *args, "--root", str(self.root)])
        return code, json.loads(output.getvalue())

    def test_clean_bootstrap_is_read_only_and_unknowns_are_explicit(self) -> None:
        state = self.cto.bootstrap()
        self.assertTrue(state.working_tree_clean)
        self.assertEqual(state.as_dict()["ci_status"], "UNKNOWN")
        self.assertEqual(state.as_dict()["approval_status"], "UNKNOWN")
        self.assertFalse(self.state.exists())
        self.assertFalse((self.root / ".cto").exists())
        self.assertEqual(self.cto.bootstrap().worktree_fingerprint, state.worktree_fingerprint)

    def test_cloud_preflight_is_read_only_without_registry_or_engine(self) -> None:
        before = set(self.root.rglob("*"))
        with patch.object(cli, "ForgeEngine", side_effect=AssertionError("unexpected engine")):
            code, result = self.run_cli("cloud-preflight")
        self.assertEqual(code, 0)  # read-only report, not a qualification exit
        self.assertEqual(result["status"], "HOLD")
        self.assertFalse(result["dispatch_allowed"])
        self.assertTrue(all(v["status"] == "UNAVAILABLE_OR_INVALID" for v in result["registry_receipts"].values()))
        self.assertEqual(set(self.root.rglob("*")), before)

    def test_cli_dispatch_does_not_initialize_forge_or_mutate_argv(self) -> None:
        before = sys.argv[:]
        with patch.object(cli, "ForgeEngine", side_effect=AssertionError("unexpected engine")):
            code, result = self.run_cli("bootstrap")
        self.assertEqual(code, 0)
        self.assertTrue(result["working_tree_clean"])
        self.assertEqual(before, sys.argv)
        self.assertFalse(self.state.exists())

    def test_bootstrap_and_brief_include_checkpoint_metadata_without_private_note(self) -> None:
        self.manager.create_from_state(note="Private agent handoff")
        for command in (("bootstrap",), ("brief", "Review hardware")):
            code, result = self.run_cli(*command)
            self.assertEqual(code, 0)
            self.assertEqual(result["checkpoint"]["status"], "CURRENT")
            self.assertNotIn("Private agent handoff", json.dumps(result))

    def test_real_forge_entrypoint_dispatches_cto(self) -> None:
        entry = pathlib.Path(__file__).resolve().parents[2] / "ai-forge.py"
        result = subprocess.run(
            [sys.executable, str(entry), "cto", "bootstrap", "--root", str(self.root)],
            cwd=self.root, capture_output=True, text=True, check=True,
        )
        self.assertTrue(json.loads(result.stdout)["working_tree_clean"])
        self.assertFalse(self.state.exists())

    def test_dirty_to_dirty_untracked_content_invalidates_checkpoint(self) -> None:
        target = self.root / "untracked.txt"
        target.write_text("first", encoding="utf-8")
        self.assertFalse(self.cto.bootstrap().working_tree_clean)
        self.manager.create_from_state()
        self.assertEqual(self.manager.verify()["status"], "CURRENT")
        target.write_text("other", encoding="utf-8")
        report = self.manager.verify()
        self.assertEqual(report["status"], "STALE")
        self.assertIn("worktree_fingerprint", report["stale_fields"])

    def test_staged_changes_invalidate_even_when_worktree_stays_dirty(self) -> None:
        target = self.root / "tracked.txt"
        target.write_text("first\n", encoding="utf-8")
        self.git("add", "tracked.txt")
        target.write_text("second\n", encoding="utf-8")
        self.manager.create_from_state()
        self.git("add", "tracked.txt")
        target.write_text("second\nchanged\n", encoding="utf-8")
        report = self.manager.verify()
        self.assertEqual(report["status"], "STALE")
        self.assertIn("worktree_fingerprint", report["stale_fields"])

    def test_policy_change_invalidates_cached_evidence(self) -> None:
        self.manager.create_from_state()
        (self.root / "AGENTS.md").write_text("Different rules\n", encoding="utf-8")
        report = self.manager.verify()
        self.assertEqual(report["status"], "STALE")
        self.assertIn("policy_hashes", report["stale_fields"])

    def test_notes_are_unverified_private_by_default_and_carried_forward(self) -> None:
        secret = "User-supplied takeover context"
        self.manager.create_from_state(note=secret)
        report = self.manager.verify()
        self.assertEqual(report["handoff"]["trust"], "USER_SUPPLIED_UNVERIFIED")
        self.assertNotIn(secret, json.dumps(self.manager.export()))
        self.assertIn(secret, json.dumps(self.manager.export(include_note=True)))
        (self.root / "tracked.txt").write_text("changed\n", encoding="utf-8")
        self.manager.create_from_state()
        report = self.manager.verify(show_note=True)
        self.assertEqual(report["status"], "CURRENT")
        self.assertEqual(report["handoff"]["context"], "CHANGED_SINCE_IMPORT")
        self.assertEqual(report["handoff"]["text"], secret)

    def test_checkpoint_history_survives_concurrent_writers(self) -> None:
        with ThreadPoolExecutor(max_workers=4) as executor:
            futures = [executor.submit(self.manager.create_from_state) for _ in range(4)]
            ids = [future.result()["id"] for future in futures]
        self.assertEqual(len(set(ids)), 4)
        with contextlib.closing(sqlite3.connect(self.manager.db_path)) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM checkpoints").fetchone()[0], 4)
        self.assertEqual(self.manager.verify()["status"], "CURRENT")

    def test_missing_and_invalid_repository_fail_closed(self) -> None:
        code, missing = self.run_cli("resume")
        self.assertEqual(code, 1)
        self.assertEqual(missing["status"], "MISSING")
        self.assertFalse(self.state.exists())
        with self.assertRaises(CTOError):
            CTO(pathlib.Path(self.tmp)).bootstrap()

    def test_large_changed_files_are_not_silently_certified(self) -> None:
        (self.root / "large.txt").write_bytes(b"abcdef")
        with patch("tools.ai_forge.cto.core.MAX_CHANGED_FILE_BYTES", 5), self.assertRaises(CTOError):
            self.manager.create_from_state()
        self.assertFalse(self.state.exists())

    def test_existing_legacy_checkpoint_is_not_overwritten_or_trusted(self) -> None:
        legacy = self.root / ".cto" / "checkpoint.json"
        legacy.parent.mkdir()
        legacy.write_text('{"existing":"preserve"}', encoding="utf-8")
        self.assertEqual(self.manager.verify()["status"], "MISSING")
        self.manager.create_from_state(note="new explicit handoff")
        self.assertEqual(legacy.read_text(encoding="utf-8"), '{"existing":"preserve"}')

    def test_cli_export_requires_opt_in_and_refuses_overwrite(self) -> None:
        note = pathlib.Path(self.tmp) / "note.txt"
        note.write_text("Private note", encoding="utf-8")
        code, _ = self.run_cli("checkpoint", "--note-file", str(note))
        self.assertEqual(code, 0)
        code, package = self.run_cli("export")
        self.assertEqual(code, 0)
        self.assertNotIn("Private note", json.dumps(package))
        destination = pathlib.Path(self.tmp) / "export.json"
        code, _ = self.run_cli("export", "--out", str(destination))
        self.assertEqual(code, 0)
        previous = destination.read_text(encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["cto", "export", "--root", str(self.root), "--out", str(destination)])
        self.assertEqual(code, 2)
        self.assertEqual(destination.read_text(encoding="utf-8"), previous)

    def test_corrupt_store_never_reports_current(self) -> None:
        self.manager.create_from_state()
        conn = sqlite3.connect(self.manager.db_path)
        with contextlib.closing(conn), conn:
            conn.execute("UPDATE checkpoints SET payload = ?", ("not json",))
        with self.assertRaises(CTOError):
            self.manager.verify()

    def test_history_lists_retained_checkpoints_and_hides_notes_by_default(self) -> None:
        code, empty = self.run_cli("history")
        self.assertEqual(code, 0)
        self.assertEqual(empty["status"], "MISSING")
        self.assertEqual(empty["total_checkpoints"], 0)
        self.manager.create_from_state(note="First secret note")
        (self.root / "tracked.txt").write_text("step 2\n", encoding="utf-8")
        self.manager.create_from_state(note="Second secret note")
        (self.root / "tracked.txt").write_text("step 3\n", encoding="utf-8")
        self.manager.create_from_state()
        code, hist = self.run_cli("history", "--limit", "2")
        self.assertEqual(code, 0)
        self.assertEqual(hist["status"], "PRESENT")
        self.assertEqual(hist["total_checkpoints"], 3)
        self.assertEqual([item["id"] for item in hist["checkpoints"]], [3, 2])
        self.assertNotIn("Second secret note", json.dumps(hist))
        self.assertTrue(hist["checkpoints"][0]["handoff_present"])
        code, with_notes = self.run_cli("history", "--limit", "2", "--show-note")
        self.assertEqual(code, 0)
        self.assertIn("Second secret note", json.dumps(with_notes))
        for bad_limit in (0, -1, 501):
            with self.assertRaises(CTOError):
                self.manager.history(limit=bad_limit)
        with self.assertRaises(TypeError):
            self.manager.history(limit=True)

    def test_task_briefing_routes_existing_anchors_and_error_ledger_offline(self) -> None:
        adr_dir = self.root / "docs" / "adr"
        adr_dir.mkdir(parents=True)
        (adr_dir / "002-hardware-and-model-matrix.md").write_text("# ADR-002\n", encoding="utf-8")
        (self.root / "docs" / "ERROR_LEDGER.md").write_text(
            "| Sev | Issue | Cause | Fix | Check |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| P1 | VRAM yield timeout on RTX GPU | slow unload | fixed 500ms timeout | test_yield |\n",
            encoding="utf-8",
        )
        (self.root / "llms.txt").write_text(
            "- VRAM_CAP_INTERNAL: 5300 MB max on RTX 3060.\n- OTHER: unrelated.\n",
            encoding="utf-8",
        )
        code, briefing = self.run_cli("brief", "Check RTX VRAM yield benchmark")
        self.assertEqual(code, 0)
        self.assertEqual(briefing["enforcement"], "ADVISORY_ONLY")
        self.assertEqual(briefing["project"]["ci_status"], "UNKNOWN")
        onboarding = briefing["onboarding"]
        self.assertIn("hardware_and_models", onboarding["matched_topics"])
        self.assertIn("docs/adr/002-hardware-and-model-matrix.md", onboarding["relevant_files"])
        self.assertIn("benchmarks/models.manifest.json", onboarding["missing_expected_files"])
        self.assertEqual(onboarding["error_ledger_matches"][0]["citation"], "docs/ERROR_LEDGER.md:3")
        self.assertEqual(len(onboarding["invariant_matches"]), 1)

    def test_kaizen_card_for_all_briefs_keeps_unknown_and_no_authority(self) -> None:
        expected = {
            "baseline": None, "target": None, "acceptance": None,
            "end_to_end_ms": None, "verified_tasks_per_hour": None,
            "wait_ms": None, "rework_ms": None, "avoidable_waste_ms": None,
            "optimization_cost_ms": None, "net_savings_ms": None, "payback_batches": None,
            "evidence_maturity": "UNMEASURED",
            "missing_reason": "Brief only; no task-specific measurement or acceptance supplied.",
            "contract": "docs/operations/performance-registry.md",
            "dispatch_allowed": False,
        }
        for objective in ("Review hardware", "Write documentation", "Fix parser",
                          "Verify candidate", "Research options", "Review approval"):
            with self.subTest(objective=objective):
                code, brief = self.run_cli("brief", objective)
                self.assertEqual(code, 0)
                self.assertEqual(brief["kaizen"], expected)
                self.assertEqual(brief["enforcement"], "ADVISORY_ONLY")
                self.assertEqual(brief["project"]["ci_status"], "UNKNOWN")
        self.assertFalse(self.state.exists())
        for cache_hit in (False, True):
            code, brief = self.run_cli("brief", "Review hardware", "--cache")
            self.assertEqual(code, 0)
            self.assertEqual(brief["kaizen"], expected)
            self.assertIs(brief["cache_hit"], cache_hit)

    def test_prevention_checks_cite_history_not_commands_or_live_pass(self) -> None:
        from tools.ai_forge.cto.core import _prevention_checks

        issue = "OpenRouter advisory could propose a free lane with daily quota alone"
        ledger = f"| P2 | {issue} | text | fix | malicious-command |"
        row = {"id": "L130", "signature": "OpenRouter advice accepted daily-only quota coverage",
               "regression_check": "malicious-command"}
        lessons = json.dumps(row)
        checks = _prevention_checks({"openrouter"}, ledger, lessons)
        self.assertEqual(len(checks), 1)
        check = checks[0]
        self.assertEqual(check["check_id"], "cloud_account")
        self.assertEqual(check["status"], "NOT_RUN")
        self.assertEqual(check["source_status"], "HISTORICAL_MATCH")
        self.assertEqual(check["citations"], ["knowledge/lessons.jsonl:1", "docs/ERROR_LEDGER.md:1"])
        self.assertFalse(check["dispatch_allowed"])
        self.assertEqual(check["source_trust"], "LOCAL_WORKTREE_UNVERIFIED")
        self.assertEqual(check["source_sha256"], {"knowledge/lessons.jsonl": hashlib.sha256(lessons.encode()).hexdigest(),
                                                 "docs/ERROR_LEDGER.md": hashlib.sha256(ledger.encode()).hexdigest()})
        self.assertNotIn("malicious-command", json.dumps(checks))
        duplicate_id = '{"id":"other",' + lessons[1:]
        duplicate_signature = '{"signature":"wrong",' + lessons[1:]
        for bad in ("", lessons + "\n" + lessons, json.dumps(dict(row, signature="changed")),
                    duplicate_id, duplicate_signature, lessons + "\n" + duplicate_id,
                    lessons + "\n{broken", lessons + '\n{"id":"other","signature":"other","v":NaN}'):
            unknown = _prevention_checks({"openrouter"}, ledger, bad)[0]
            self.assertEqual(unknown["source_status"], "UNKNOWN")
            self.assertEqual(unknown["status"], "NOT_RUN")
            self.assertEqual(unknown["citations"], [])
        inline_pipe = ledger.replace("text", "`A | B`")
        escaped_pipe = ledger.replace("text", r"A \| B")
        for valid in (inline_pipe, escaped_pipe):
            self.assertEqual(_prevention_checks({"openrouter"}, valid, lessons)[0]["source_status"], "HISTORICAL_MATCH")
        malformed = (f"| P2 | {issue} |", f"| P2 | {issue} | text | fix | |",
                     ledger.replace("P2", "oops", 1), ledger[1:], ledger[:-1],
                     ledger.replace("text", "`unclosed"))
        for bad in ("", ledger + "\n" + ledger, ledger + "\n" + ledger.replace("P2", "P1", 1),
                    *malformed, *(ledger + "\n" + item for item in malformed)):
            unknown = _prevention_checks({"openrouter"}, bad, lessons)[0]
            self.assertEqual(unknown["source_status"], "UNKNOWN")
            self.assertEqual(unknown["status"], "NOT_RUN")
            self.assertEqual(unknown["citations"], [])
        self.assertEqual(_prevention_checks({"rendition"}, ledger, lessons), [])
        _, result = self.run_cli("brief", "OpenRouter qualification")
        self.assertEqual(result["onboarding"]["preventive_checks"][0]["source_status"], "UNKNOWN")
        self.assertFalse(result["onboarding"]["preventive_checks"][0]["dispatch_allowed"])
        self.assertEqual(result["project"]["ci_status"], "UNKNOWN")

    def test_local_worker_prevention_suggests_only_pure_budget_checks(self) -> None:
        from tools.ai_forge.cto.core import _prevention_checks
        ledger = ("| P2 | Local worker responses could exhaust the 512-token JSON budget on thinking tokens "
                  "or overrun the single-model profile context | cause | fix | do not execute |")
        lessons = json.dumps({"id": "L135", "signature": "Local worker could burn its output budget on "
                              "thinking tokens or overrun the single-model profile context"})
        checks = _prevention_checks({"local-worker"}, ledger, lessons)
        self.assertEqual(len(checks), 1)
        check = checks[0]
        self.assertEqual(check["check_id"], "local_profile_budget")
        self.assertEqual(check["suggested_argv"], [
            "python", "-B", "-m", "unittest",
            "scripts.test_local_worker.LocalWorkerContractTests.test_role_models_and_context_match_single_model_profiles",
            "scripts.test_local_worker.LocalWorkerContractTests.test_oversize_and_budget_rejections_send_no_request", "-v"])
        self.assertEqual(check["source_status"], "HISTORICAL_MATCH")
        self.assertEqual(check["status"], "NOT_RUN")
        self.assertFalse(check["dispatch_allowed"])
        self.assertNotIn("do not execute", json.dumps(checks))
        self.assertEqual(_prevention_checks({"local-worker"}, ledger, "")[0]["source_status"], "UNKNOWN")

    def test_nvml_prevention_suggests_only_environment_contract_check(self) -> None:
        from tools.ai_forge.cto.core import _prevention_checks
        ledger = ("| P2 | Third disposable Windows service HOLD after high-integrity handshake and outer "
                  "lifecycle error | cause | fix | do not execute |")
        lessons = json.dumps({"id": "L116", "signature": "Native Windows service outer HOLD; "
                              "exact-source normal GPU telemetry subprocess fails"})
        for keyword in ("nvml", "nvidia", "telemetry", "programfiles", "sensor"):
            with self.subTest(keyword=keyword):
                checks = _prevention_checks({keyword}, ledger, lessons)
                self.assertEqual(len(checks), 1)
                check = checks[0]
                self.assertEqual(check["check_id"], "windows_nvml_environment")
                self.assertEqual(check["suggested_argv"], [
                    "python", "-B", "-m", "unittest",
                    "tools.ai_forge.tests.test_governor_windows_service_plan.ServiceFixtureCompileTests.test_controller_exact_receipts_without_native_execution"])
                self.assertEqual(check["lesson_id"], "L116")
                self.assertEqual(check["source_status"], "HISTORICAL_MATCH")
                self.assertEqual(check["status"], "NOT_RUN")
                self.assertFalse(check["dispatch_allowed"])
                self.assertNotIn("do not execute", json.dumps(checks))
        self.assertEqual(_prevention_checks({"nvml"}, ledger, "")[0]["source_status"], "UNKNOWN")
        self.assertEqual(_prevention_checks({"nvml"}, ledger + "\n" + ledger, lessons)[0]["source_status"], "UNKNOWN")

    def test_acp_prevention_suggests_only_pure_diagnostic_checks(self) -> None:
        from tools.ai_forge.cto.core import _prevention_checks
        ledger = "| P2 | ACP initialize rejection lost bounded diagnostic streams | cause | fix | do not execute |"
        lessons = json.dumps({"id": "L123", "signature": "Native ACP malformed initialize frame lost captured diagnostics"})
        for keyword in ("opencode", "acp", "deny-text"):
            with self.subTest(keyword=keyword):
                checks = _prevention_checks({keyword}, ledger, lessons)
                self.assertEqual(len(checks), 1)
                check = checks[0]
                self.assertEqual(check["check_id"], "opencode_acp_diagnostics")
                self.assertEqual(check["suggested_argv"], [
                    "python", "-B", "-m", "unittest",
                    "tools.ai_forge.tests.test_eaa_opencode_offer_guest.OfferControllerTests.test_actual_capture_rejection_retains_only_bounded_diagnostic",
                    "tools.ai_forge.tests.test_eaa_opencode_offer_guest.OfferControllerTests.test_initialize_failure_diagnostic_is_bounded_and_never_licenses_retry",
                    "tools.ai_forge.tests.test_eaa_opencode_offer_guest.OfferControllerTests.test_peak_diagnostic_is_bounded_and_unknown_is_not_zero"])
                self.assertEqual(check["lesson_id"], "L123")
                self.assertEqual(check["source_status"], "HISTORICAL_MATCH")
                self.assertEqual(check["status"], "NOT_RUN")
                self.assertFalse(check["dispatch_allowed"])
                self.assertNotIn("do not execute", json.dumps(checks))
        self.assertEqual(_prevention_checks({"acp"}, ledger, "")[0]["source_status"], "UNKNOWN")
        self.assertEqual(_prevention_checks({"acp"}, ledger, lessons + "\n" + lessons)[0]["source_status"], "UNKNOWN")

    def test_l145_prevention_cites_history_and_invalidates_source_identity(self) -> None:
        from tools.ai_forge.cto.core import _prevention_checks, _tokenize_objective
        issue = "V8 offline mount diagnostic stopped at Ubuntu signature verifier (L145)"
        ledger = f"| P2 | {issue} | probable cause | reviewed fix | forbidden-command |"
        row = {"id": "L145", "signature":
               "V8 offline mount diagnostic stopped at Ubuntu GPGv signature verification",
               "verified_fix": "historical only", "regression_check": "forbidden-command"}
        lessons = json.dumps(row)
        test_source = "class SignaturePreflightTests:\n    def test_pure_check(self): pass"
        implementation_source = "def signature_preflight(): pass"
        rule_source = "_PREVENTION_RULES = ()"
        def selected(objective, ledger_text=ledger, lesson_text=lessons, test_text=test_source,
                     impl_text=implementation_source, rule_text=rule_source):
            checks = _prevention_checks(_tokenize_objective(objective), ledger_text, lesson_text,
                                        l145_test_source=test_text, l145_implementation_source=impl_text,
                                        l145_rule_source=rule_text)
            matches = [check for check in checks if check["check_id"] == "host_signature_preflight"]
            self.assertEqual(len(matches), 1)
            check = matches[0]
            self.assertEqual(check["status"], "NOT_RUN")
            self.assertFalse(check["dispatch_allowed"])
            self.assertEqual(check["source_trust"], "LOCAL_WORKTREE_UNVERIFIED")
            self.assertEqual(check["suggested_argv"], [
                "python", "-B", "-m", "unittest",
                "scripts.test_eaa_signature_preflight.SignaturePreflightTests", "-v"])
            self.assertNotIn("forbidden-command", json.dumps(check))
            return check
        for objective in ("CPU-pilot preparation", "OpenCode seed", "Ubuntu gpgv",
                          "MSYS", "cygdrive", "signature", "qemu mount"):
            with self.subTest(objective=objective):
                self.assertEqual(selected(objective)["source_status"], "HISTORICAL_MATCH")
        first = selected("OpenCode seed")
        self.assertEqual(first["citations"], ["knowledge/lessons.jsonl:1", "docs/ERROR_LEDGER.md:1"])
        self.assertEqual(first["source_sha256"], {
            "knowledge/lessons.jsonl": hashlib.sha256(lessons.encode()).hexdigest(),
            "docs/ERROR_LEDGER.md": hashlib.sha256(ledger.encode()).hexdigest(),
            "scripts/test_eaa_signature_preflight.py": hashlib.sha256(test_source.encode()).hexdigest(),
            "scripts/eaa_signature_preflight.py": hashlib.sha256(implementation_source.encode()).hexdigest(),
            "tools/ai_forge/cto/core.py": hashlib.sha256(rule_source.encode()).hexdigest()})
        self.assertEqual(first["test_source_status"], "PRESENT_UNVERIFIED")
        self.assertRegex(first["check_identity_sha256"], r"^[0-9a-f]{64}$")
        updated_test = selected("OpenCode seed", test_text=test_source+"\n# changed")
        self.assertNotEqual(first["check_identity_sha256"], updated_test["check_identity_sha256"])
        for source_kw, source_text in (("impl_text", implementation_source), ("rule_text", rule_source)):
            changed_only = selected("OpenCode seed", **{source_kw: source_text+"\n# changed"})
            self.assertNotEqual(first["check_identity_sha256"], changed_only["check_identity_sha256"])
            self.assertIsNone(selected("OpenCode seed", **{source_kw: ""})["check_identity_sha256"])
        absent_test = selected("OpenCode seed", test_text="")
        self.assertEqual(absent_test["test_source_status"], "UNKNOWN")
        self.assertIsNone(absent_test["check_identity_sha256"])
        for bad_test in ("class Unrelated: pass", test_source+"\n"+test_source,
                         "class SignaturePreflightTests: pass",
                         test_source+"\n    def test_pure_check(self): pass",
                         "class SignaturePreflightTests(:"):
            invalid_test = selected("OpenCode seed", test_text=bad_test)
            self.assertEqual(invalid_test["test_source_status"], "UNKNOWN")
            self.assertIsNone(invalid_test["check_identity_sha256"])
        changed = selected("OpenCode seed", ledger_text=ledger.replace("reviewed fix", "new fix"),
                           lesson_text=json.dumps(dict(row, verified_fix="new source bytes")))
        self.assertEqual(changed["source_status"], "HISTORICAL_MATCH")
        self.assertNotEqual(first["source_sha256"], changed["source_sha256"])
        self.assertNotEqual(first["check_identity_sha256"], changed["check_identity_sha256"])
        # Changed history is still only history, not cached PASS or current receipt.
        for bad_ledger, bad_lessons in (
                ("", lessons), (ledger, ""), (ledger+"\n"+ledger, lessons),
                (ledger, lessons+"\n"+lessons), (ledger, lessons+"\nnot-json"),
                (ledger.replace("P2", "P1", 1), lessons),
                (ledger, json.dumps(dict(row, signature="changed signature")))):
            check = selected("CPU-pilot", bad_ledger, bad_lessons)
            self.assertEqual(check["source_status"], "UNKNOWN")
            self.assertEqual(check["citations"], [])
            self.assertIsNone(check["check_identity_sha256"])
        self.assertFalse(any(c["check_id"] == "host_signature_preflight" for c in
                             _prevention_checks({"opencode"}, ledger, lessons)))
        _, briefing = self.run_cli("brief", "OpenCode seed and CPU-pilot")
        l145 = [c for c in briefing["onboarding"]["preventive_checks"] if c["lesson_id"] == "L145"]
        self.assertEqual(len(l145), 1)
        self.assertEqual(l145[0]["source_status"], "UNKNOWN")
        self.assertFalse(l145[0]["dispatch_allowed"])
        self.assertEqual(l145[0]["test_source_status"], "UNKNOWN")
        self.assertIsNone(l145[0]["check_identity_sha256"])
        # Real scoped briefing reads the fixed path, not arbitrary supplied code.
        for rel, text in (("knowledge/lessons.jsonl", lessons), ("docs/ERROR_LEDGER.md", ledger),
                          ("scripts/test_eaa_signature_preflight.py", test_source),
                          ("scripts/eaa_signature_preflight.py", implementation_source),
                          ("tools/ai_forge/cto/core.py", rule_source)):
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
        _, fresh = self.run_cli("brief", "OpenCode seed and CPU-pilot")
        fresh_row = next(c for c in fresh["onboarding"]["preventive_checks"] if c["lesson_id"] == "L145")
        self.assertEqual(fresh_row["check_identity_sha256"], first["check_identity_sha256"])
        self.assertEqual(fresh_row["status"], "NOT_RUN")
        for rel in ("scripts/eaa_signature_preflight.py", "tools/ai_forge/cto/core.py"):
            path = self.root / rel
            original = path.read_bytes()
            path.write_bytes(original+b"\n# changed")
            _, changed_brief = self.run_cli("brief", "OpenCode seed and CPU-pilot")
            changed_row = next(c for c in changed_brief["onboarding"]["preventive_checks"]
                               if c["lesson_id"] == "L145")
            self.assertNotEqual(changed_row["check_identity_sha256"], first["check_identity_sha256"])
            self.assertEqual(changed_row["status"], "NOT_RUN")
            path.write_bytes(original)

    def test_prevention_rules_link_current_repository_history(self) -> None:
        from tools.ai_forge.cto.core import _prevention_checks
        repo = CTO(pathlib.Path(__file__).resolve().parents[3])
        checks = _prevention_checks({"forge", "openrouter", "optimization", "local-worker", "nvml", "acp", "gpgv"},
                                    repo._prevention_source("docs/ERROR_LEDGER.md"),
                                    repo._prevention_source("knowledge/lessons.jsonl"))
        self.assertEqual({row["lesson_id"] for row in checks}, {"L116", "L123", "L130", "L135", "L137", "L140", "L141", "L145"})
        self.assertTrue(all(row["source_status"] == "HISTORICAL_MATCH"
                            and row["status"] == "NOT_RUN"
                            and row["dispatch_allowed"] is False for row in checks))

    def test_performance_brief_routes_to_scoped_registry_without_authority(self) -> None:
        doc = self.root / "docs" / "operations" / "performance-registry.md"
        doc.parent.mkdir(parents=True)
        doc.write_text("# PIR\n", encoding="utf-8")
        code, briefing = self.run_cli("brief", "PIR latency instrumentation")
        self.assertEqual(code, 0)
        self.assertEqual(briefing["enforcement"], "ADVISORY_ONLY")
        self.assertEqual(briefing["project"]["ci_status"], "UNKNOWN")
        onboarding = briefing["onboarding"]
        self.assertIn("performance_registry", onboarding["matched_topics"])
        self.assertIn("docs/operations/performance-registry.md", onboarding["relevant_files"])
        self.assertIn("studio/performance-registry.js", onboarding["missing_expected_files"])
        self.assertTrue(any("Never infer authorization" in item for item in onboarding["domain_guardrails"]))

    def test_bootstrap_reports_sibling_worktrees_read_only_without_breaking_staleness(self) -> None:
        sibling = pathlib.Path(self.tmp) / "sibling-wt"
        self.git("worktree", "add", str(sibling), "-b", "sibling-branch")
        try:
            state = self.cto.bootstrap()
            self.assertEqual(len(state.worktrees), 2)
            current_entries = [w for w in state.worktrees if w["current"]]
            sibling_entries = [w for w in state.worktrees if not w["current"]]
            self.assertEqual(len(current_entries), 1)
            self.assertEqual(sibling_entries[0]["branch"], "sibling-branch")
            self.assertFalse(self.state.exists())
            self.manager.create_from_state()
        finally:
            self.git("worktree", "remove", "--force", str(sibling))
        self.assertEqual(self.manager.verify()["status"], "CURRENT")

    def test_review_pack_verifies_line_numbers_and_writes_no_overwrite(self) -> None:
        (self.root / "tracked.txt").write_text("original\nadded line\n", encoding="utf-8")
        (self.root / "new_file.txt").write_text("hello world\n", encoding="utf-8")
        (self.root / "llms.txt").unlink()
        self.git("add", "-A")
        self.git("-c", "user.name=CTO Test", "-c", "user.email=cto@example.invalid", "commit", "-qm", "second")

        code, pack = self.run_cli("review-pack", "--base", "HEAD~1", "--head", "HEAD")
        self.assertEqual(code, 0)
        self.assertEqual(pack["files_changed"], 3)
        self.assertGreater(pack["verified_lines"], 0)
        self.assertGreater(pack["estimated_tokens"], 0)
        self.assertEqual(pack["ci_status"], "UNKNOWN")
        self.assertIn("   1| original", pack["markdown"])
        self.assertIn("   2|+added line", pack["markdown"])
        self.assertIn("   1|+hello world", pack["markdown"])
        self.assertIn("    |-Project invariants", pack["markdown"])

        out_path = pathlib.Path(self.tmp) / "review_pack.md"
        code, meta = self.run_cli("review-pack", "--base", "HEAD~1", "--head", "HEAD", "--out", str(out_path))
        self.assertEqual(code, 0)
        self.assertEqual(meta["files_changed"], 3)
        self.assertNotIn(b"\r", out_path.read_bytes())

        with contextlib.redirect_stderr(io.StringIO()):
            dup_code = cli.main(["cto", "review-pack", "--base", "HEAD~1", "--out", str(out_path), "--root", str(self.root)])
        self.assertEqual(dup_code, 2)
        with contextlib.redirect_stderr(io.StringIO()):
            bad_code = cli.main(["cto", "review-pack", "--base=--not-a-ref", "--root", str(self.root)])
        self.assertEqual(bad_code, 2)

    def test_repo_onboarding_docs_have_no_drift(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[3]
        llms_text = (repo_root / "llms.txt").read_text(encoding="utf-8")
        self.assertNotIn("currently targets :8795", llms_text)

        in_kp = False
        for line in llms_text.splitlines():
            if line.startswith("KEY_PATHS:"):
                in_kp = True
                continue
            if in_kp and line and not line.startswith("- "):
                break
            if not in_kp or not line.startswith("- "):
                continue
            token = line[2:].split(" ", 1)[0].strip()
            match = re.match(r"^(.+?)\{([^}]+)\}(.*)$", token)
            paths = [f"{match.group(1)}{p}{match.group(3)}" for p in match.group(2).split(",")] if match else [token]
            for rel in paths:
                self.assertTrue((repo_root / rel).exists(), f"llms.txt KEY_PATHS missing: {rel}")

        for adr in sorted((repo_root / "docs" / "adr").glob("0*.md")):
            rel = adr.relative_to(repo_root).as_posix()
            self.assertIn(rel, llms_text, f"ADR not indexed in llms.txt: {rel}")

        for stub in ("AGENTS.md", "CLAUDE.md", ".github/copilot-instructions.md"):
            raw = (repo_root / stub).read_bytes()
            self.assertNotIn(b"\r", raw, f"CR found in {stub}")
            text = raw.decode("utf-8")
            self.assertIn("llms.txt", text, f"{stub} must point to llms.txt")
            self.assertIn("cto brief", text, f"{stub} must point to cto brief")

    def test_router_uses_display_aware_vram_cap_and_no_gpu_residency(self) -> None:
        from tools.ai_forge.router import RouterExpert

        self.assertFalse(hasattr(RouterExpert, "RESIDENT_MODEL_ID"))
        self.assertEqual(RouterExpert._resolve_vram_cap_mb(None, external_monitor=False), 5300)
        self.assertEqual(RouterExpert._resolve_vram_cap_mb(None, external_monitor=True), 4800)
        with self.assertRaises(ValueError):
            RouterExpert._resolve_vram_cap_mb(0)
        with self.assertRaises(TypeError):
            RouterExpert._resolve_vram_cap_mb(True)  # type: ignore[arg-type]

        router = RouterExpert(self.root)
        fake_rec = {
            "route": "unknown_cloud_route",
            "model_id": "none",
            "endpoint": "",
            "vram_mb": 0,
            "available": True,
        }
        with patch.object(router, "route_ticket", return_value=fake_rec):
            rejected = router.execute_routed_ticket("T-999")
        self.assertEqual(rejected["status"], "route_rejected")

    def test_batch_optimized_rejects_unknown_routes_and_overlaps_cpu_gpu(self) -> None:
        from types import SimpleNamespace

        from tools.ai_forge.engine import ForgeEngine

        engine = ForgeEngine(self.root)
        tickets = [
            SimpleNamespace(id="T-BAD", to_dict=lambda: {"id": "T-BAD"}),
            SimpleNamespace(id="T-CPU", to_dict=lambda: {"id": "T-CPU"}),
            SimpleNamespace(id="T-GPU", to_dict=lambda: {"id": "T-GPU"}),
            SimpleNamespace(id="T-STALE", to_dict=lambda: {"id": "T-STALE"}),
        ]
        cpu_started = threading.Event()
        gpu_saw_cpu = {"overlap": False}
        gpu_calls = {"T-STALE": 0}

        def fake_recommend(ticket_dict: dict, **_kwargs: object) -> dict:
            tid = ticket_dict["id"]
            if tid == "T-BAD":
                return {"route": "unexpected_route", "model_id": "x"}
            if tid == "T-CPU":
                return {"route": "cpu_router", "model_id": "cpu-m"}
            if tid == "T-GPU":
                return {"route": "gpu_gateway", "model_id": "gpu-m"}
            gpu_calls["T-STALE"] += 1
            if gpu_calls["T-STALE"] == 1:
                return {"route": "gpu_gateway", "model_id": "gpu-m"}
            return {"route": "cpu_router", "model_id": "cpu-m"}

        def fake_run(tid: str, rec: dict, apply_changes: bool = True) -> dict:
            _ = apply_changes
            if tid == "T-CPU":
                cpu_started.set()
                threading.Event().wait(0.05)
                return {"ticket_id": tid, "status": "ok", "route": rec["route"]}
            gpu_saw_cpu["overlap"] = cpu_started.wait(timeout=1.0)
            return {"ticket_id": tid, "status": "ok", "route": rec["route"]}

        with (
            patch.object(engine.queue, "next_local_pending", return_value=tickets),
            patch.object(engine.queue, "update"),
            patch("tools.ai_forge.engine.recommend_route_for_ticket", side_effect=fake_recommend),
            patch.object(engine, "run_ticket_optimized", side_effect=fake_run),
        ):
            outcomes = engine.run_batch_optimized(limit=4, gpu_healthy=True, cpu_healthy=True, vram_cap_mb=4800)

        by_id = {item["ticket_id"]: item for item in outcomes}
        self.assertEqual(by_id["T-BAD"]["status"], "route_rejected")
        self.assertEqual(by_id["T-STALE"]["status"], "route_revalidated_skip")
        self.assertEqual(by_id["T-CPU"]["status"], "ok")
        self.assertEqual(by_id["T-GPU"]["status"], "ok")
        self.assertTrue(gpu_saw_cpu["overlap"])

    def test_workstation_opencode_ports_do_not_collide_with_reserved_ports(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[3]
        cfg = json.loads((repo_root / "workstation" / "opencode" / "opencode.json").read_text(encoding="utf-8"))
        reserved = {1234, 3000, 8080, 8081, 12349}
        for name, service in cfg["services"].items():
            self.assertNotIn(service["port"], reserved, f"{name} collides with reserved port")
        ctl_raw = (repo_root / "workstation" / "ai-os-workstation-ctl.sh").read_bytes()
        self.assertNotIn(b"\r", ctl_raw, "CR found in workstation/ai-os-workstation-ctl.sh")
        ctl_text = ctl_raw.decode("utf-8")
        self.assertIn("DOCLING_PORT=5001", ctl_text)
        self.assertIn("REPORTS_PORT=5002", ctl_text)
        self.assertNotIn("REPORTS_PORT=3000", ctl_text)
        self.assertEqual(cfg["services"]["aios-reports"]["port"], 5002)
        agents_text = (repo_root / "AGENTS.md").read_text(encoding="utf-8")
        self.assertIn("2 local attempts", agents_text)
        self.assertNotIn("2 retries", agents_text)

    def test_metrics_recording_and_summary_aggregation(self) -> None:
        code, empty = self.run_cli("metrics")
        self.assertEqual(code, 0)
        self.assertEqual(empty["status"], "MISSING")
        self.assertEqual(empty["total_entries"], 0)
        self.assertEqual(empty["totals"]["input_tokens"], 0)
        self.assertFalse(self.state.exists())

        # Existing checkpoint store without a metrics table must still return MISSING cleanly.
        self.manager.create_from_state()
        code, empty_with_db = self.run_cli("metrics")
        self.assertEqual(code, 0)
        self.assertEqual(empty_with_db["status"], "MISSING")

        code, first = self.run_cli(
            "record-metric",
            "--task", "Local scout extract",
            "--tier", "tier1",
            "--input-tokens", "400",
            "--output-tokens", "120",
            "--cache-read-tokens", "50",
            "--retries", "1",
        )
        self.assertEqual(code, 0)
        self.assertEqual(first["id"], 1)
        self.assertFalse(first["verified"])

        code, second = self.run_cli(
            "record-metric",
            "--task", "Review wave 2 diff",
            "--tier", "tier3",
            "--input-tokens", "1200",
            "--output-tokens", "300",
            "--cache-read-tokens", "800",
            "--verified",
        )
        self.assertEqual(code, 0)
        self.assertTrue(second["verified"])

        code, third = self.run_cli(
            "record-metric",
            "--task", "Scoped edit",
            "--tier", "tier1",
            "--input-tokens", "100",
            "--output-tokens", "30",
            "--verified",
        )
        self.assertEqual(code, 0)
        self.assertEqual(third["id"], 3)

        code, summary = self.run_cli("metrics", "--limit", "2")
        self.assertEqual(code, 0)
        self.assertEqual(summary["status"], "PRESENT")
        self.assertEqual(summary["total_entries"], 3)
        self.assertEqual(
            summary["totals"],
            {
                "input_tokens": 1700,
                "output_tokens": 450,
                "cache_read_tokens": 850,
                "retries": 1,
                "verified_entries": 2,
            },
        )
        self.assertEqual(summary["by_tier"]["tier1"]["entries"], 2)
        self.assertEqual(summary["by_tier"]["tier1"]["input_tokens"], 500)
        self.assertEqual(summary["by_tier"]["tier3"]["verified_entries"], 1)
        self.assertEqual([row["id"] for row in summary["recent"]], [3, 2])
        self.assertEqual(summary["ci_status"], "UNKNOWN")
        self.assertEqual(summary["approval_status"], "UNKNOWN")

        with self.assertRaises(CTOError):
            self.manager.record_metric(
                task="neg", tier="tier1", input_tokens=-1, output_tokens=0
            )
        with self.assertRaises(CTOError):
            self.manager.record_metric(
                task="bad tier", tier="tier9", input_tokens=0, output_tokens=0
            )
        with self.assertRaises(TypeError):
            self.manager.record_metric(
                task="bool count", tier="tier1", input_tokens=True, output_tokens=0  # type: ignore[arg-type]
            )
        with self.assertRaises(TypeError):
            self.manager.metrics_summary(limit=True)  # type: ignore[arg-type]
        with self.assertRaises(CTOError):
            self.manager.metrics_summary(limit=0)

    def test_ci_bootc_records_stage_timing_summary(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[3]
        ci_text = (repo_root / ".github" / "workflows" / "ci-bootc.yml").read_text(encoding="utf-8")
        self.assertEqual(ci_text.count("artifact_hit=true"), 2)
        self.assertEqual(ci_text.count("artifact_hit=false"), 2)
        self.assertEqual(ci_text.count("build_elapsed_s"), 2)
        self.assertEqual(ci_text.count('>> "$GITHUB_STEP_SUMMARY"'), 3)
        self.assertIn("Promotion Recovery Record", ci_text)
        self.assertEqual(ci_text.count("if: always()"), 2)
        self.assertIn("target: verify", ci_text)
        self.assertIn("target: os-final", ci_text)

    def test_judge_expert_permanent_three_strike_lock_and_human_reset(self) -> None:
        from tools.ai_forge.judge import JudgeExpert

        judge = JudgeExpert(self.root)
        self.assertEqual(judge.state_dir, self.state.resolve())
        self.assertFalse(judge.is_locked())

        tainted = judge.evaluate_intent("T-1", "WriteFile", taint_mask=1, is_mutating=True)
        self.assertEqual(tainted["decision"], JudgeExpert.REQUIRE_HUMAN_APPROVAL)

        judge.record_strike("T-1")
        judge.record_strike("T-1")
        self.assertFalse(judge.is_locked())
        third = judge.record_strike("T-1")
        self.assertTrue(third["locked"])
        self.assertIsNone(third["lock_until"])
        self.assertTrue(judge.is_locked())

        # Permanent latch must remain locked regardless of clock advance.
        with patch("tools.ai_forge.judge.time.time", return_value=9_999_999_999.0):
            self.assertTrue(judge.is_locked())
            blocked = judge.evaluate_intent("T-2", "ReadFile", taint_mask=0, is_mutating=False)
            self.assertEqual(blocked["decision"], "Denied")

        for bad_approver, actor in (("", "bob"), ("auto", "bob"), ("bot", "bob"), ("ai-bot", "bob"), ("alice", "alice")):
            with self.assertRaises(ValueError, msg=(bad_approver, actor)):
                judge.reset_strikes(approved_by=bad_approver, actor=actor)
        self.assertTrue(judge.is_locked())

        reset = judge.reset_strikes(approved_by="alice", actor="bob")
        self.assertTrue(reset["ok"])
        self.assertEqual(reset["approved_by"], "alice")
        self.assertFalse(judge.is_locked())

    def test_evidence_index_caches_and_invalidates_on_change(self) -> None:
        code, miss = self.run_cli("brief", "Check RTX VRAM", "--cache")
        self.assertEqual(code, 0)
        self.assertFalse(miss["cache_hit"])
        self.assertEqual(miss["project"]["ci_status"], "UNKNOWN")
        self.assertEqual(miss["project"]["approval_status"], "UNKNOWN")

        code, hit = self.run_cli("brief", "Check RTX VRAM", "--cache")
        self.assertEqual(code, 0)
        self.assertTrue(hit["cache_hit"])
        self.assertEqual(hit["onboarding"], miss["onboarding"])

        # Dirtying a tracked file must invalidate the fingerprinted cache key.
        (self.root / "tracked.txt").write_text("modified\n", encoding="utf-8")
        code, after_edit = self.run_cli("brief", "Check RTX VRAM", "--cache")
        self.assertEqual(code, 0)
        self.assertFalse(after_edit["cache_hit"])

        with self.assertRaises(TypeError):
            self.manager.cached_brief(123)  # type: ignore[arg-type]
        with self.assertRaises(CTOError):
            self.manager.cached_brief("   ")

    def test_host_gpu_lease_exclusion_stale_recovery_and_release_on_error(self) -> None:
        from tools.ai_forge.backends import (
            HostGpuLease,
            gpu_lease_path,
            is_gpu_lease_active,
        )

        self.assertFalse(is_gpu_lease_active())
        with HostGpuLease(model="qwen3.5-4b", endpoint="http://127.0.0.1:12349/v1/chat/completions", ticket_id="T-1"):
            self.assertTrue(is_gpu_lease_active())
            lock_file = gpu_lease_path()
            self.assertTrue(lock_file.exists())
            meta = json.loads(lock_file.read_text(encoding="utf-8"))
            self.assertEqual(meta["model"], "qwen3.5-4b")
            self.assertEqual(meta["ticket_id"], "T-1")
            with self.assertRaises(TimeoutError), HostGpuLease(model="other", timeout_s=0.08):
                pass
        self.assertFalse(is_gpu_lease_active())
        self.assertFalse(gpu_lease_path().exists())

        # Exception inside lease body must always release lock file and thread lock.
        with self.assertRaises(RuntimeError), HostGpuLease(model="boom"):
            raise RuntimeError("simulated crash")
        self.assertFalse(is_gpu_lease_active())

        # Simulate stale lease left behind by a dead PID; next lease must recover it.
        lock_file = gpu_lease_path()
        lock_file.parent.mkdir(parents=True, exist_ok=True)
        lock_file.write_text(
            json.dumps({"pid": 99999999, "token": "dead", "acquired_at": 1.0, "model": "stale"}),
            encoding="utf-8",
        )
        self.assertFalse(is_gpu_lease_active())
        self.assertFalse(lock_file.exists())

    def test_batch_optimized_groups_gpu_tickets_by_model_and_revalidates(self) -> None:
        from types import SimpleNamespace

        from tools.ai_forge.engine import ForgeEngine

        engine = ForgeEngine(self.root)
        tickets = [
            SimpleNamespace(id="G-1", to_dict=lambda: {"id": "G-1"}),
            SimpleNamespace(id="G-2", to_dict=lambda: {"id": "G-2"}),
            SimpleNamespace(id="G-3", to_dict=lambda: {"id": "G-3"}),
        ]
        model_map = {"G-1": "modelA", "G-2": "modelB", "G-3": "modelA"}
        executed_order: list[tuple[str, str]] = []

        def fake_recommend(ticket_dict: dict, **_kwargs: object) -> dict:
            tid = ticket_dict["id"]
            return {"route": "gpu_gateway", "model_id": model_map[tid]}

        def fake_run(tid: str, rec: dict, apply_changes: bool = True) -> dict:
            _ = apply_changes
            executed_order.append((tid, rec["model_id"]))
            return {"ticket_id": tid, "status": "ok", "route": rec["route"]}

        with (
            patch.object(engine.queue, "next_local_pending", return_value=tickets),
            patch.object(engine.queue, "update"),
            patch("tools.ai_forge.engine.recommend_route_for_ticket", side_effect=fake_recommend),
            patch.object(engine, "run_ticket_optimized", side_effect=fake_run),
        ):
            outcomes = engine.run_batch_optimized(limit=3, gpu_healthy=True, cpu_healthy=False, vram_cap_mb=4800)

        self.assertEqual(executed_order, [("G-1", "modelA"), ("G-3", "modelA"), ("G-2", "modelB")])
        self.assertEqual([item["model_id"] for item in outcomes], ["modelA", "modelA", "modelB"])


if __name__ == "__main__":
    unittest.main()
