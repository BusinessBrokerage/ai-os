"""Regression tests for the advisory CTO and local checkpoint store."""

from scripts.ci_test_env import patched_environment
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
        self.enterContext(patched_environment({"AIOS_STATE_DIR": str(self.state)}))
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

    def _oauth_receipts(self):
        from datetime import datetime, timezone, timedelta
        base = self.root / "tools" / "ai_forge" / "state" / "model-comparison"
        base.mkdir(parents=True)
        now = datetime.now(timezone.utc)
        scope = "a" * 64
        catalog = {"schema_version": 1, "observed_at": now.isoformat(), "scope": scope,
                   "catalog": {"providerID": "openai", "id": "gpt-6.3-astra",
                       "package": "@opencode/ai/providers/openai/responses", "type": "chat",
                       "status": "active", "enabled": True, "capabilities":
                       {"tools": True, "temperature": False, "input": ["text"], "output": ["text"]},
                       "limit": {"context": 4096, "input": 3000, "output": 1024},
                       "variants": [{"id": "low"}]}}
        usage = {"schema_version": 1, "observed_at": now.isoformat(), "usage":
                 {"provider": "openai", "app": "opencode", "auth_mode": "chatgpt_oauth",
                  "scope": scope, "model": "gpt-6.3-astra", "effort": "low",
                  "service_tier": "standard", "purpose": "synthetic_smoke_only",
                  "credential_expires_at": (now + timedelta(hours=1)).isoformat(),
                  "app_credits_enabled": False, "automatic_credit_purchase": False,
                  "synthetic_only": True, "windows": [
                      {"scope": key, "window": "weekly", "unit": "tokens", "remaining": 256,
                       "limit": 1024, "reset_at": (now + timedelta(days=1)).isoformat()}
                      for key in ("plan", "app")]}}
        cp = base / "opencode-oauth-catalog-observation.json"
        up = base / "opencode-oauth-usage-observation.json"
        cp.write_text(json.dumps(catalog), encoding="utf-8")
        up.write_text(json.dumps(usage), encoding="utf-8")
        return cp, up, catalog, usage, now

    def test_oauth_preflight_missing_receipts_no_engine_or_fallback(self) -> None:
        before = set(self.root.rglob("*"))
        with patch.object(cli, "ForgeEngine", side_effect=AssertionError("unexpected engine")), \
                patch("tools.ai_forge.provider_wire.present_cloud_registry",
                      side_effect=AssertionError("unexpected OpenRouter fallback")), \
                patch("socket.socket", side_effect=AssertionError("unexpected socket")):
            code, result = self.run_cli("cloud-preflight", "--route", "opencode-oauth")
        self.assertEqual(code, 0)
        self.assertEqual((result["status"], result["dispatch_allowed"]), ("HOLD", False))
        self.assertTrue(all(v["status"] == "UNAVAILABLE_OR_INVALID"
                            for v in result["registry_receipts"].values()))
        self.assertEqual(set(self.root.rglob("*")), before)
        self.assertFalse(self.state.exists())

    def test_oauth_preflight_actual_cli_entrypoint_and_default_isolation(self) -> None:
        cp, up, catalog, usage, _ = self._oauth_receipts()
        before = {p: p.read_bytes() for p in (cp, up)}
        entry = pathlib.Path(__file__).resolve().parents[2] / "ai-forge.py"
        run = subprocess.run([sys.executable, "-B", str(entry), "cto", "cloud-preflight",
                              "--route", "opencode-oauth", "--root", str(self.root)],
                             cwd=self.root, capture_output=True, text=True, check=True)
        result = json.loads(run.stdout)
        self.assertEqual((result["status"], result["reason"]), ("HOLD", "observations_match_only"))
        self.assertTrue(result["window_bounds_match"])
        self.assertTrue(result["credential_expiration_reported_valid"])
        self.assertFalse(result["coverage_complete"])
        self.assertFalse(result["dispatch_allowed"])
        for key in ("account_scope_verified", "model_entitlement_verified", "quota_allowance_verified",
                    "credit_policy_verified", "credential_expiration_verified", "provider_privacy_verified",
                    "native_transport_verified", "trusted_admission_verified",
                    "purpose_bound_egress_verified", "exact_request_authorized"):
            self.assertIs(result[key], False)
        self.assertNotIn(catalog["scope"], run.stdout)
        self.assertNotIn("body", result)
        self.assertEqual({p: p.read_bytes() for p in before}, before)
        with patch("tools.ai_forge.provider_wire.present_opencode_oauth_registry",
                   side_effect=AssertionError("unexpected OAuth fallback")):
            _, default = self.run_cli("cloud-preflight")
            _, explicit = self.run_cli("cloud-preflight", "--route", "openrouter")
        self.assertEqual(default["registry_scope"], explicit["registry_scope"])
        self.assertEqual(default["registry_receipts"], explicit["registry_receipts"])
        self.assertTrue(all(v["status"] == "UNAVAILABLE_OR_INVALID"
                            for v in explicit["registry_receipts"].values()))

    def test_oauth_preflight_stale_malformed_unsanitized_and_linked_hold(self) -> None:
        from datetime import timedelta
        cp, up, catalog, usage, now = self._oauth_receipts()
        variants = [
            (cp, json.dumps(dict(catalog, observed_at=(now - timedelta(days=1)).isoformat())),
             "catalog", "STALE_OR_FUTURE"),
            (up, json.dumps(dict(usage, observed_at=(now + timedelta(days=1)).isoformat())),
             "usage", "STALE_OR_FUTURE"),
            (cp, json.dumps(dict(catalog, catalog=dict(catalog["catalog"],
                    headers={"Authorization": "TEST_SECRET_NOT_FOR_OUTPUT"}))),
             "catalog", "UNAVAILABLE_OR_INVALID"),
            (up, '{"schema_version":1,"schema_version":1}', "usage", "UNAVAILABLE_OR_INVALID"),
            (up, "x" * 16385, "usage", "UNAVAILABLE_OR_INVALID"),
        ]
        for path, raw, receipt, state in variants:
            with self.subTest(receipt=receipt, state=state):
                path.write_text(raw, encoding="utf-8")
                _, result = self.run_cli("cloud-preflight", "--route", "opencode-oauth")
                self.assertEqual(result["status"], "HOLD")
                self.assertFalse(result["dispatch_allowed"])
                self.assertNotEqual(result["reason"], "observations_match_only")
                self.assertEqual(result["registry_receipts"][receipt]["status"], state)
                self.assertNotIn("TEST_SECRET_NOT_FOR_OUTPUT", json.dumps(result))
                cp.write_text(json.dumps(catalog), encoding="utf-8")
                up.write_text(json.dumps(usage), encoding="utf-8")
        os.link(cp, cp.with_suffix(".hardlink"))
        _, result = self.run_cli("cloud-preflight", "--route", "opencode-oauth")
        self.assertEqual(result["registry_receipts"]["catalog"]["status"], "UNAVAILABLE_OR_INVALID")
        self.assertFalse(result["dispatch_allowed"])

    def _plan_percentage_report(self, now, scope):
        from datetime import timedelta
        return {"schema_version": 1, "observed_at": now.isoformat(), "percentages": {
            "provider": "openai", "app": "opencode", "auth_mode": "chatgpt_oauth",
            "scope": scope, "plan": "plus",
            "five_hour": {"remaining_percent": 83, "reset_at": (now + timedelta(hours=4)).isoformat()},
            "weekly": {"remaining_percent": 67, "reset_at": (now + timedelta(days=6)).isoformat()},
            "app_limit_percent_of_weekly": 50, "app_used_percent_of_app_limit": 12,
            "app_credits_enabled": False, "automatic_credit_purchase": False}}

    def test_oauth_percentage_only_is_report_only_through_real_entrypoint(self) -> None:
        cp, up, catalog, _, now = self._oauth_receipts()
        up.unlink()  # Settings percentages cannot stand in for the numeric receipt.
        pp = cp.with_name("opencode-oauth-plan-usage-observation.json")
        pp.write_text(json.dumps(self._plan_percentage_report(now, catalog["scope"])), encoding="utf-8")
        before = {p: p.read_bytes() for p in (cp, pp)}
        entry = pathlib.Path(__file__).resolve().parents[2] / "ai-forge.py"
        run = subprocess.run([sys.executable, "-B", str(entry), "cto", "cloud-preflight",
                              "--route", "opencode-oauth", "--root", str(self.root)],
                             cwd=self.root, capture_output=True, text=True, check=True)
        result = json.loads(run.stdout)
        report = result["plan_percentage_report"]
        self.assertEqual(report["status"], "REPORTED_FRESH")
        self.assertEqual((report["five_hour_remaining_percent"], report["weekly_remaining_percent"],
                          report["app_limit_percent_of_weekly"], report["app_used_percent_of_app_limit"]),
                         (83, 67, 50, 12))
        self.assertEqual(report["report_indicator"], "REPORTED_NONZERO_NOT_QUOTA_PROOF")
        self.assertIs(report["credit_controls_reported_off"], True)
        self.assertEqual(result["registry_receipts"]["usage"]["status"], "UNAVAILABLE_OR_INVALID")
        for key in ("dispatch_allowed", "quota_allowance_verified"):
            self.assertIs(report[key], False)
            self.assertIs(result[key], False)
        self.assertEqual(result["status"], "HOLD")
        self.assertFalse(result["window_bounds_match"])
        self.assertFalse(result["coverage_complete"])
        self.assertNotIn(catalog["scope"], run.stdout)
        self.assertEqual({p: p.read_bytes() for p in before}, before)
        self.assertFalse(self.state.exists())

    def test_oauth_included_plan_alternative_report_only_and_no_quota_fabrication(self) -> None:
        from copy import deepcopy
        from datetime import timedelta
        cp, up, catalog, usage, now = self._oauth_receipts()
        pp = cp.with_name("opencode-oauth-plan-usage-observation.json")
        up.unlink()
        base = self._plan_percentage_report(now, catalog["scope"])
        variants = [
            ({}, "REPORTED_INCLUDED_PLAN_CANDIDATE_ONLY"),
            ({"app_limit_percent_of_weekly": 50, "app_credits_enabled": True}, "REPORTED_INCLUDED_PLAN_CANDIDATE_ONLY"),
            ({"app_limit_percent_of_weekly": 100, "app_credits_enabled": False}, "REPORTED_INCLUDED_PLAN_CANDIDATE_ONLY"),
            ({"app_limit_percent_of_weekly": 100, "app_credits_enabled": True}, "HOLD"),
            ({"automatic_credit_purchase": True}, "HOLD"),
            ({"app_used_percent_of_app_limit": None}, "HOLD"),
            ({"app_used_percent_of_app_limit": 100}, "HOLD"),
            ({"app_limit_percent_of_weekly": 0}, "HOLD"),
            ({"five_hour": {"remaining_percent": 0, "reset_at": base["percentages"]["five_hour"]["reset_at"]}}, "HOLD"),
            ({"weekly": {"remaining_percent": 0, "reset_at": base["percentages"]["weekly"]["reset_at"]}}, "HOLD"),
            ({"scope": "b" * 64}, "HOLD"),
            ({"app": "another-app"}, "HOLD"),
            ({"app_credits_enabled": None}, "HOLD"),
        ]
        def project(report, expected):
            pp.write_text(json.dumps(report), encoding="utf-8")
            with patch.object(cli, "ForgeEngine", side_effect=AssertionError("unexpected engine")), \
                    patch("socket.socket", side_effect=AssertionError("unexpected socket")):
                _, output = self.run_cli("cloud-preflight", "--route", "opencode-oauth")
            candidate = output["plan_percentage_report"]["included_plan_alternative"]
            self.assertEqual(candidate["status"], expected)
            self.assertEqual(output["status"], "HOLD")
            for k in ("dispatch_allowed", "account_app_identity_verified", "exact_scope_authorized", "quota_allowance_verified"):
                self.assertIs(candidate[k], False)
            for k in ("quota_remaining_tokens", "quota_remaining_requests", "quota_debit"):
                self.assertIsNone(candidate[k])
            self.assertEqual(candidate["attempt_envelope"]["max_provider_attempts"], 1)
            self.assertEqual(candidate["attempt_envelope"]["retries"], 0)
            self.assertFalse(candidate["attempt_envelope"]["paid_fallback_allowed"])
            self.assertEqual(candidate["attempt_envelope"]["max_input_tokens"] + candidate["attempt_envelope"]["max_output_tokens"], 256)
            self.assertFalse(output["window_bounds_match"] if not up.exists() else output["dispatch_allowed"])
        for fields, expected in variants:
            with self.subTest(fields=fields):
                report = deepcopy(base); report["percentages"].update(fields)
                project(report, expected)
        stale = deepcopy(base); stale["observed_at"] = (now - timedelta(days=1)).isoformat()
        project(stale, "HOLD")
        future = deepcopy(base); future["observed_at"] = (now + timedelta(days=1)).isoformat()
        project(future, "HOLD")
        for fields in ({"scope": "b" * 64}, {"app_credits_enabled": True}, {"synthetic_only": False}):
            report = deepcopy(usage); report["usage"].update(fields)
            up.write_text(json.dumps(report), encoding="utf-8")
            project(base, "HOLD")
        report = deepcopy(usage); report["usage"]["windows"][0]["remaining"] = 0
        up.write_text(json.dumps(report), encoding="utf-8"); project(base, "HOLD")
        up.write_text(json.dumps(usage), encoding="utf-8"); project(base, "REPORTED_INCLUDED_PLAN_CANDIDATE_ONLY")
        # Both derived credit-control booleans are false but raw flags disagree.
        changed = deepcopy(usage); changed["usage"]["automatic_credit_purchase"] = True
        up.write_text(json.dumps(changed), encoding="utf-8")
        settings = deepcopy(base); settings["percentages"]["app_credits_enabled"] = True
        project(settings, "HOLD")
        up.unlink()
        settings = deepcopy(base); del settings["percentages"]["app_credits_enabled"]
        project(settings, "HOLD")
        disabled = deepcopy(catalog); disabled["catalog"]["enabled"] = False
        cp.write_text(json.dumps(disabled), encoding="utf-8"); project(base, "HOLD")

    def test_oauth_percentage_independent_of_numeric_and_openrouter(self) -> None:
        cp, _, catalog, _, now = self._oauth_receipts()
        pp = cp.with_name("opencode-oauth-plan-usage-observation.json")
        _, before = self.run_cli("cloud-preflight", "--route", "opencode-oauth")
        report = self._plan_percentage_report(now, catalog["scope"])
        report["percentages"]["app_used_percent_of_app_limit"] = None
        pp.write_text(json.dumps(report), encoding="utf-8")
        with patch.object(cli, "ForgeEngine", side_effect=AssertionError("unexpected engine")), \
                patch("socket.socket", side_effect=AssertionError("unexpected socket")):
            _, result = self.run_cli("cloud-preflight", "--route", "opencode-oauth")
        projection = result.pop("plan_percentage_report")
        old_projection = before.pop("plan_percentage_report")
        result.pop("pilot_readiness_checklist")  # separate advisory checklist follows both views
        before.pop("pilot_readiness_checklist")
        result["registry_receipts"].pop("plan_percentage")
        before["registry_receipts"].pop("plan_percentage")
        self.assertEqual(result, before)
        self.assertEqual(old_projection["status"], "UNAVAILABLE_OR_INVALID")
        self.assertIsNone(projection["app_used_percent_of_app_limit"])
        self.assertEqual(projection["report_indicator"], "REPORTED_PARTIAL")
        report["percentages"]["five_hour"]["remaining_percent"] = 0
        report["percentages"]["app_credits_enabled"] = True
        pp.write_text(json.dumps(report), encoding="utf-8")
        _, zero = self.run_cli("cloud-preflight", "--route", "opencode-oauth")
        self.assertEqual(zero["plan_percentage_report"]["report_indicator"], "REPORTED_ZERO_OR_CAP_REACHED")
        self.assertFalse(zero["plan_percentage_report"]["credit_controls_reported_off"])
        self.assertEqual(zero["status"], "HOLD")
        _, default = self.run_cli("cloud-preflight")
        self.assertNotIn("plan_percentage_report", default)

    def test_oauth_percentage_rejects_stale_untrusted_or_malformed_payload(self) -> None:
        from datetime import timedelta
        from copy import deepcopy
        cp, _, catalog, _, now = self._oauth_receipts()
        pp = cp.with_name("opencode-oauth-plan-usage-observation.json")
        base = self._plan_percentage_report(now, catalog["scope"])
        cases = []
        for key, value in (("observed_at", (now - timedelta(days=1)).isoformat()),
                           ("observed_at", (now + timedelta(days=1)).isoformat())):
            bad = deepcopy(base); bad[key] = value
            cases.append((json.dumps(bad), "STALE_OR_FUTURE"))
        for key, value in (("scope", "b" * 64), ("scope", "0" * 64),
                           ("app_limit_percent_of_weekly", True), ("app_limit_percent_of_weekly", 101),
                           ("app_used_percent_of_app_limit", -1), ("app_used_percent_of_app_limit", 12.5),
                           ("plan", "pro"), ("app_credits_enabled", "false"),
                           ("five_hour", {"remaining_percent": 10, "reset_at": (now + timedelta(hours=6)).isoformat()}),
                           ("weekly", {"remaining_percent": 10, "reset_at": (now - timedelta(seconds=1)).isoformat()}),
                           ("headers", {"Authorization": "TEST_SECRET_NOT_FOR_OUTPUT"}),
                           ("tokens_remaining", 1000)):
            bad = deepcopy(base); bad["percentages"][key] = value
            cases.append((json.dumps(bad), "CORRELATION_UNPROVEN" if key == "scope" and value == "b" * 64
                          else "UNAVAILABLE_OR_INVALID"))
        bad = deepcopy(base); del bad["percentages"]["weekly"]
        cases.extend(((json.dumps(bad), "UNAVAILABLE_OR_INVALID"),
                      ('{"schema_version":1,"schema_version":1}', "UNAVAILABLE_OR_INVALID"),
                      ("x" * 8193, "UNAVAILABLE_OR_INVALID")))
        for raw, state in cases:
            with self.subTest(state=state, raw=raw[:90]):
                pp.write_text(raw, encoding="utf-8")
                _, result = self.run_cli("cloud-preflight", "--route", "opencode-oauth")
                row = result["plan_percentage_report"]
                self.assertEqual(row["status"], state)
                self.assertIsNone(row["five_hour_remaining_percent"])
                self.assertIsNone(row["app_limit_percent_of_weekly"])
                self.assertEqual(result["status"], "HOLD")
                self.assertFalse(result["dispatch_allowed"])
                self.assertNotIn("TEST_SECRET_NOT_FOR_OUTPUT", json.dumps(result))
        pp.write_text(json.dumps(base), encoding="utf-8")
        os.link(pp, pp.with_suffix(".hardlink"))
        _, result = self.run_cli("cloud-preflight", "--route", "opencode-oauth")
        self.assertEqual(result["plan_percentage_report"]["status"], "UNAVAILABLE_OR_INVALID")

    def test_oauth_readiness_checklist_preserves_independent_explicit_warnings(self) -> None:
        cp, up, catalog, usage, now = self._oauth_receipts()
        pp = cp.with_name("opencode-oauth-plan-usage-observation.json")
        settings = self._plan_percentage_report(now, catalog["scope"])
        settings["percentages"]["five_hour"]["remaining_percent"] = 0
        settings["percentages"]["app_credits_enabled"] = True
        pp.write_text(json.dumps(settings), encoding="utf-8")
        before = {p: p.read_bytes() for p in (cp, up, pp)}
        entry = pathlib.Path(__file__).resolve().parents[2] / "ai-forge.py"
        run = subprocess.run([sys.executable, "-B", str(entry), "cto", "cloud-preflight",
                              "--route", "opencode-oauth", "--root", str(self.root)],
                             cwd=self.root, capture_output=True, text=True, check=True)
        result = json.loads(run.stdout); check = result["pilot_readiness_checklist"]
        self.assertEqual(result["reason"], "observations_match_only")  # existing numeric meaning unchanged
        self.assertEqual(check["checks"]["numeric_windows"], "REPORTED_MATCH_UNVERIFIED")
        self.assertEqual(check["checks"]["plan_settings_percentage"], "REPORTED_ZERO_OR_CAP_REACHED")
        self.assertEqual(check["checks"]["settings_credit_controls_off"], "REPORTED_BLOCK")
        self.assertEqual(check["checks"]["cross_report_credit_controls"], "REPORTED_CONFLICT")
        self.assertEqual(check["reported_warnings"], ["plan_settings_percentage",
            "settings_credit_controls_off", "cross_report_credit_controls"])
        self.assertEqual(check["status"], "HOLD")
        self.assertFalse(check["dispatch_allowed"])
        self.assertFalse(result["dispatch_allowed"])
        self.assertEqual(check["missing_authority_prerequisites"], result["missing_prerequisites"])
        self.assertNotIn(catalog["scope"], run.stdout)
        self.assertEqual({p: p.read_bytes() for p in before}, before)

    def test_oauth_readiness_checklist_reports_missing_invalid_stale_and_negative(self) -> None:
        from copy import deepcopy
        from datetime import timedelta
        cp, up, catalog, base, now = self._oauth_receipts()
        pp = cp.with_name("opencode-oauth-plan-usage-observation.json")
        pp.write_text(json.dumps(self._plan_percentage_report(now, catalog["scope"])), encoding="utf-8")
        up.unlink()
        _, missing = self.run_cli("cloud-preflight", "--route", "opencode-oauth")
        check = missing["pilot_readiness_checklist"]
        self.assertEqual(check["checks"]["numeric_usage_shape"], "MISSING_OR_UNREADABLE")
        self.assertEqual(check["checks"]["numeric_windows"], "UNKNOWN")
        self.assertEqual(check["reported_warnings"], [])
        variants = []
        stale = deepcopy(base); stale["observed_at"] = (now - timedelta(days=1)).isoformat()
        variants.append((stale, "numeric_usage_shape", "STALE_OR_FUTURE", False))
        malformed = deepcopy(base); malformed["usage"]["windows"][0]["remaining"] = True
        variants.append((malformed, "numeric_usage_shape", "INVALID", False))
        for scope, state, warning in (("b" * 64, "REPORTED_MISMATCH", True), ("bad", "INVALID", False)):
            data = deepcopy(base); data["usage"]["scope"] = scope
            variants.append((data, "numeric_usage_shape", state, warning))
        for expiry, state, warning in ((None, "MISSING", False),
                ((now - timedelta(hours=1)).isoformat(), "REPORTED_EXPIRED", True)):
            data = deepcopy(base); data["usage"]["credential_expires_at"] = expiry
            variants.append((data, "credential_expiration", state, warning))
        unsupported = deepcopy(base); unsupported["usage"]["windows"][0]["window"] = "rolling"
        variants.append((unsupported, "numeric_windows", "UNSUPPORTED_WINDOW", False))
        insufficient = deepcopy(base); insufficient["usage"]["windows"][0]["remaining"] = 255
        variants.append((insufficient, "numeric_windows", "REPORTED_INSUFFICIENT", True))
        for key in ("app_credits_enabled", "automatic_credit_purchase", "synthetic_only"):
            data = deepcopy(base); data["usage"][key] = not data["usage"][key]
            variants.append((data, "synthetic_only_scope" if key == "synthetic_only" else
                             "numeric_credit_controls_off", "REPORTED_BLOCK", True))
        for data, key, expected, warning in variants:
            with self.subTest(key=key, expected=expected):
                up.write_text(json.dumps(data), encoding="utf-8")
                with patch.object(cli, "ForgeEngine", side_effect=AssertionError("unexpected engine")), \
                        patch("socket.socket", side_effect=AssertionError("unexpected socket")):
                    _, result = self.run_cli("cloud-preflight", "--route", "opencode-oauth")
                check = result["pilot_readiness_checklist"]
                self.assertEqual(check["checks"][key], expected)
                self.assertEqual(key in check["reported_warnings"], warning)
                self.assertEqual(key in check["unresolved_observations"], not warning)
                self.assertEqual(check["status"], "HOLD")
                self.assertFalse(check["dispatch_allowed"])
                self.assertFalse(result["quota_allowance_verified"])
        # Even two positive, internally consistent supplied views are not authority.
        up.write_text(json.dumps(base), encoding="utf-8")
        _, matching = self.run_cli("cloud-preflight", "--route", "opencode-oauth")
        check = matching["pilot_readiness_checklist"]
        self.assertEqual(check["reported_warnings"], [])
        self.assertEqual(check["unresolved_observations"], [])
        self.assertEqual(check["checks"]["native_authority"], "UNVERIFIED")
        self.assertFalse(check["dispatch_allowed"])
        self.assertTrue(check["missing_authority_prerequisites"])

    def test_oauth_preflight_rejects_unknown_route_and_legacy_storage(self) -> None:
        cp, up, _, _, _ = self._oauth_receipts()
        # Correct bytes under a legacy filename are not a route-specific observation.
        cp.rename(cp.with_name("provider-catalog-current.json"))
        up.rename(up.with_name("provider-account-observations.json"))
        _, result = self.run_cli("cloud-preflight", "--route", "opencode-oauth")
        self.assertTrue(all(v["status"] == "UNAVAILABLE_OR_INVALID"
                            for v in result["registry_receipts"].values()))
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as exc:
                self.run_cli("cloud-preflight", "--route", "auto")
        self.assertEqual(exc.exception.code, 2)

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

    def test_studio_architecture_brief_is_scoped_and_approval_guidance_only(self) -> None:
        for objective in ("Studio system architecture approval readiness",
                          "Studio pipeline", "studio-system-map", "studio-architecture"):
            with self.subTest(objective=objective):
                code, brief = self.run_cli("brief", objective)
                self.assertEqual(code, 0)
                row = brief["onboarding"]
                self.assertIn("studio_architecture", row["matched_topics"])
                expected = set(row["relevant_files"]) | set(row["missing_expected_files"])
                self.assertIn("docs/operations/studio-opencode-map.md", expected)
                self.assertIn("scripts/eaa_source_links.py", expected)
                guide = row["approval_readiness_guidance"]
                self.assertEqual(guide["scope"], "STUDIO_ARCHITECTURE_GUIDANCE")
                self.assertEqual(guide["readiness"], "UNKNOWN")
                self.assertEqual(guide["approval_status"], "UNKNOWN")
                self.assertIsNone(guide["prepared"])
                self.assertIsNone(guide["ready_to_ask"])
                self.assertIsNone(guide["quiet_preapproval_check_id"])
                for key in ("authorizes_approval", "authorizes_close", "authorizes_launch",
                            "dispatch_allowed", "release_evidence"):
                    self.assertIs(guide[key], False)
                self.assertTrue(guide["controller_rechecks_required"])
        _, unrelated = self.run_cli("brief", "Final OS architecture")
        self.assertNotIn("studio_architecture", unrelated["onboarding"]["matched_topics"])
        self.assertNotIn("approval_readiness_guidance", unrelated["onboarding"])

    def test_approval_feasibility_self_interference_and_artifact_trust_fail_closed(self) -> None:
        from tools.ai_forge.cto.core import _approval_feasibility_projection, _APPROVAL_FEASIBILITY_IDS
        clear = {key: "REPORTED_CLEAR" for key in _APPROVAL_FEASIBILITY_IDS}
        # A required harness remaining alive conflicts with an exclusive route;
        # same-user writable artifacts cannot satisfy protected creator identity.
        # These are caller-reported hypothetical facts, never actual evidence.
        for key in ("harness_self_interference", "artifact_trust_boundary"):
            with self.subTest(key=key):
                row = _approval_feasibility_projection({
                    **clear, key: "REPORTED_STRUCTURAL_CONFLICT"})
                self.assertEqual(row["status"], "REPORTED_STRUCTURAL_CONFLICT")
                self.assertEqual(row["unsatisfied_prerequisite_ids"], [key])
                self.assertEqual(row["structural_conflict_ids"], [key])
                self.assertEqual(row["environment_drift_ids"], [])
                self.assertFalse(row["prompt_recommended"])
                self.assertFalse(row["alternative_route_authorized"])
                self.assertFalse(row["retry_authorized"])
                self.assertFalse(row["dispatch_allowed"])
        drift = _approval_feasibility_projection({
            **clear, "dynamic_resource_readiness": "REPORTED_ENVIRONMENT_DRIFT"})
        self.assertEqual(drift["environment_drift_ids"], ["dynamic_resource_readiness"])
        self.assertEqual(drift["structural_conflict_ids"], [])
        self.assertFalse(drift["prompt_recommended"])
        unknown = _approval_feasibility_projection({"harness_self_interference": "REPORTED_CLEAR"})
        self.assertEqual(unknown["status"], "UNKNOWN")
        self.assertEqual(set(unknown["unsatisfied_prerequisite_ids"]), set(clear))
        reported = _approval_feasibility_projection(clear)
        self.assertEqual(reported["status"], "REPORTED_CLEAR_NATIVE_RECHECK_REQUIRED")
        self.assertEqual(reported["unsatisfied_prerequisite_ids"], [])
        self.assertFalse(reported["prompt_recommended"])
        self.assertFalse(reported["alternative_route_authorized"])

    def test_quiet_approval_brief_reuses_l152_and_cache_never_claims_ready(self) -> None:
        for cache_hit in (False, True):
            code, brief = self.run_cli("brief", "quiet-host pre-approval-census", "--cache")
            self.assertEqual(code, 0)
            self.assertIs(brief["cache_hit"], cache_hit)
            row = brief["onboarding"]
            guide = row["approval_readiness_guidance"]
            self.assertEqual(guide["scope"], "R2_STRICT_MOUNT_ONLY_PREAPPROVAL_GUIDANCE")
            self.assertEqual(guide["quiet_preapproval_check_id"], "quiet_host_readiness")
            checks = [c for c in row["preventive_checks"] if c["check_id"] == "quiet_host_readiness"]
            self.assertEqual(len(checks), 1)
            self.assertEqual(checks[0]["status"], "NOT_RUN")
            self.assertIsNone(guide["ready_to_ask"])
            self.assertEqual(guide["readiness"], "UNKNOWN")
            self.assertFalse(guide["authorizes_approval"])
            self.assertFalse(guide["authorizes_launch"])
            self.assertFalse(guide["dispatch_allowed"])
            self.assertLess(guide["required_order"].index("observe_fresh_dynamic_prerequisites_before_prompt"),
                            guide["required_order"].index("obtain_action_specific_owner_event"))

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

    def test_quiet_prevention_links_exact_history_and_fixed_review_sources(self) -> None:
        from tools.ai_forge.cto.core import _prevention_checks, _tokenize_objective
        repo = CTO(pathlib.Path(__file__).resolve().parents[3])
        ledger = repo._prevention_source("docs/ERROR_LEDGER.md")
        lessons = repo._prevention_source("knowledge/lessons.jsonl")
        test = repo._prevention_source("scripts/test_eaa_parent_invocation.py")
        impl = repo._prevention_source("scripts/eaa_parent_invocation.py")
        rules = repo._prevention_source("tools/ai_forge/cto/core.py")
        keys = {"L147": "ParentInvocationTests", "L148": "PinInventoryTests", "L149": "ShutdownPreflightTests"}
        def checks(ledger_text=ledger, lesson_text=lessons, test_text=test, impl_text=impl, rules_text=rules):
            rows = _prevention_checks(_tokenize_objective("PS5.1 quiet shutdown argv"), ledger_text, lesson_text,
                                      parent_test_source=test_text, parent_implementation_source=impl_text,
                                      parent_rule_source=rules_text)
            chosen = {row['lesson_id']:row for row in rows if row['lesson_id'] in keys}
            self.assertEqual(set(chosen),set(keys))
            for id,row in chosen.items():
                self.assertEqual(row['status'],'NOT_RUN')
                self.assertFalse(row['dispatch_allowed'])
                self.assertEqual(row['source_trust'],'LOCAL_WORKTREE_UNVERIFIED')
                self.assertEqual(row['suggested_argv'],['python','-B','-m','unittest','scripts.test_eaa_parent_invocation.'+keys[id],'-v'])
            return chosen
        first = checks()
        for row in first.values():
            self.assertEqual(row['source_status'],'HISTORICAL_MATCH')
            self.assertEqual(row['test_source_status'],'PRESENT_UNVERIFIED')
            self.assertRegex(row['check_identity_sha256'],r'^[0-9a-f]{64}$')
            self.assertEqual(len(row['source_sha256']),5)
        for mutated in (checks(test_text=test+'\n# changed'), checks(impl_text=impl+'\n# changed'), checks(rules_text=rules+'\n# changed')):
            self.assertTrue(all(mutated[k]['check_identity_sha256'] != first[k]['check_identity_sha256'] for k in keys))
        for bad in (checks(ledger_text=''),checks(lesson_text=lessons+'\nnot-json'),checks(lesson_text=lessons+'\n'+lessons),checks(ledger_text=ledger+'\n'+ledger)):
            self.assertTrue(all(row['source_status']=='UNKNOWN' and row['check_identity_sha256'] is None for row in bad.values()))
        absent=checks(test_text='class ParentInvocationTests: pass')
        self.assertTrue(all(row['test_source_status']=='UNKNOWN' and row['check_identity_sha256'] is None for row in absent.values()))
        changed_target=checks(test_text=test.replace('class PinInventoryTests(', 'class ReplacedInventoryTests('))
        self.assertEqual(changed_target['L148']['test_source_status'],'UNKNOWN')
        self.assertIsNone(changed_target['L148']['check_identity_sha256'])
        self.assertNotEqual(changed_target['L147']['check_identity_sha256'],first['L147']['check_identity_sha256'])

    def test_quiet_prevention_brief_reads_only_fixed_source_paths(self) -> None:
        repo = CTO(pathlib.Path(__file__).resolve().parents[3])
        files = ['docs/ERROR_LEDGER.md','knowledge/lessons.jsonl','scripts/test_eaa_parent_invocation.py',
                 'scripts/eaa_parent_invocation.py','tools/ai_forge/cto/core.py']
        for rel in files:
            path=self.root / rel
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text(repo._prevention_source(rel),encoding='utf-8',newline='\n')
        _, brief = self.run_cli('brief','PS5.1 quiet shutdown argv')
        chosen = {row['lesson_id']:row for row in brief['onboarding']['preventive_checks'] if row['lesson_id'] in ('L147','L148','L149')}
        self.assertEqual(set(chosen),{'L147','L148','L149'})
        self.assertTrue(all(row['check_identity_sha256'] and row['status']=='NOT_RUN' and not row['dispatch_allowed'] for row in chosen.values()))
        path=self.root / 'scripts/eaa_parent_invocation.py'
        path.write_text(path.read_text(encoding='utf-8')+'\n# changed',encoding='utf-8',newline='\n')
        _, changed = self.run_cli('brief','PS5.1 quiet shutdown argv')
        after = {row['lesson_id']:row for row in changed['onboarding']['preventive_checks'] if row['lesson_id'] in chosen}
        self.assertTrue(all(after[k]['check_identity_sha256'] != chosen[k]['check_identity_sha256'] and after[k]['status']=='NOT_RUN' for k in chosen))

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


    def _retry_fixture(self):
        actual = CTO(pathlib.Path(__file__).resolve().parents[3])
        for rel in ("docs/ERROR_LEDGER.md", "knowledge/lessons.jsonl",
                    "scripts/test_eaa_signature_preflight.py", "scripts/eaa_signature_preflight.py",
                    "scripts/test_eaa_parent_invocation.py", "scripts/eaa_parent_invocation.py",
                    "tools/ai_forge/cto/core.py"):
            target = self.root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            data = actual._prevention_source(rel)
            self.assertTrue(data, rel)
            target.write_text(data, encoding="utf-8", newline="\n")
        plan = {"scope": "quiet_native_r2_parent", "run_id": "a"*32,
                "plan_sha256": "b"*64,
                "source_head": self.cto._git("rev-parse", "HEAD").decode("ascii").strip()}
        closure = [{"path": r"C:\Fixture\gpgv.exe", "identity_sha256": "1"*64, "content_sha256": "2"*64},
                   {"path": r"C:\Fixture\msys-2.0.dll", "identity_sha256": "3"*64, "content_sha256": "4"*64}]
        return plan, closure

    def _retry_receipts(self, result):
        return [{"check_id": cid, "check_identity_sha256": result["check_identities"][cid],
                 "task_sha256": result["task_sha256"], "test_result": "PASS",
                 "evidence_maturity": "SOURCE_ONLY_ASSERTED"} for cid in result["required_check_ids"]]

    def _retry_bind(self, plan, closure, *, observed=None, receipts=None):
        return self.cto.retry_prevention_binding(plan, expected_closure=closure,
                observed_closure=closure if observed is None else observed,
                receipts=[] if receipts is None else receipts)

    def test_retry_binding_scope_not_keywords_and_l146_required(self):
        plan, closure = self._retry_fixture()
        self.assertEqual(self.cto._build_scoped_onboarding("retry native R2")["preventive_checks"], [])
        self.assertEqual(self.cto._build_scoped_onboarding("F11 dependency diagnostic")["preventive_checks"], [])
        for scope, lessons in (("native_r2_parent", ["L145","L146","L147"]),
                               ("f11_dependency_only", ["L145","L146","L147"]),
                               ("quiet_native_r2_parent", ["L145","L146","L147","L148","L149"])):
            result = self._retry_bind(dict(plan, scope=scope), closure)
            self.assertEqual(result["required_lesson_ids"], lessons)
            self.assertEqual(len(result["missing_source_receipts"]), len(lessons)-1)

    def test_retry_binding_complete_asserted_sources_still_hold(self):
        plan, closure = self._retry_fixture()
        before = self._retry_bind(plan, closure)
        self.assertFalse(before["all_source_receipts_asserted"])
        after = self._retry_bind(plan, closure, receipts=self._retry_receipts(before))
        self.assertTrue(after["all_source_receipts_asserted"])
        self.assertEqual(after["missing_source_receipts"], [])
        for key in ("native_authenticated","authorizes_close","authorizes_launch","dispatch_allowed"):
            self.assertFalse(after[key])
        self.assertEqual(after["decision"], "HOLD")

    def test_retry_binding_stale_run_plan_scope_or_head_rejected(self):
        plan, closure = self._retry_fixture()
        receipts = self._retry_receipts(self._retry_bind(plan, closure))
        for change in ({"run_id":"d"*32},{"plan_sha256":"d"*64},{"source_head":"d"*40},
                       {"scope":"native_r2_parent"},{"scope":"unknown"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self._retry_bind(dict(plan, **change), closure, receipts=receipts)
        self.git("-c","user.name=Test","-c","user.email=t@example.invalid","commit","--allow-empty","-qm","new HEAD")
        with self.assertRaisesRegex(ValueError, "source HEAD changed"):
            self._retry_bind(plan, closure)

    def test_retry_binding_source_change_or_missing_class_rejected(self):
        plan, closure = self._retry_fixture()
        receipts = self._retry_receipts(self._retry_bind(plan, closure))
        test = self.root / "scripts/test_eaa_parent_invocation.py"
        text = test.read_text(encoding="utf-8")
        test.write_text(text+"\n# changed source\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            self._retry_bind(plan, closure, receipts=receipts)
        test.write_text("class Unrelated: pass\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            self._retry_bind(plan, closure)

    def test_retry_binding_exact_closure_no_missing_extra_duplicate_or_changed(self):
        plan, closure = self._retry_fixture()
        for changed in (closure[:1], closure+[dict(closure[0],path=r"C:\Fixture\extra.dll")],
                        closure+[dict(closure[0],path=closure[0]["path"].lower())],
                        [closure[0],dict(closure[1],identity_sha256="5"*64)],
                        [closure[0],dict(closure[1],content_sha256="5"*64)]):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self._retry_bind(plan, closure, observed=changed)
        self.assertEqual(self._retry_bind(plan,closure,observed=list(reversed(closure)))["task_sha256"],
                         self._retry_bind(plan,closure)["task_sha256"])

    def test_retry_binding_new_manifest_invalidates_prior_receipts(self):
        plan, closure = self._retry_fixture()
        receipts = self._retry_receipts(self._retry_bind(plan, closure))
        new = [closure[0],dict(closure[1],content_sha256="5"*64)]
        with self.assertRaises(ValueError):
            self._retry_bind(plan,new,receipts=receipts)

    def test_retry_binding_duplicate_failed_native_assertion_rejected(self):
        plan, closure = self._retry_fixture()
        receipts = self._retry_receipts(self._retry_bind(plan, closure))
        for altered in ([receipts[0],receipts[0]], [dict(receipts[0],test_result="FAIL")],
                        [dict(receipts[0],evidence_maturity="NATIVE_PASS")],
                        [dict(receipts[0],check_identity_sha256="5"*64)],
                        [dict(receipts[0],check_id="unknown")]):
            with self.assertRaises(ValueError):
                self._retry_bind(plan,closure,receipts=altered)

    def test_retry_binding_nonquiet_cannot_inherit_quiet_receipts(self):
        plan, closure = self._retry_fixture()
        receipts = self._retry_receipts(self._retry_bind(plan, closure))
        new = dict(plan, scope="native_r2_parent")
        self.assertEqual(len(self._retry_bind(new, closure)["required_check_ids"]),2)
        with self.assertRaises(ValueError):
            self._retry_bind(new,closure,receipts=receipts[:2])

    def test_retry_binding_l146_historical_record_must_be_unique(self):
        plan, closure = self._retry_fixture()
        before = self._retry_bind(plan,closure)
        self.assertRegex(before["dependency_check_identity_sha256"], r"^[0-9a-f]{64}$")
        lessons = self.root / "knowledge/lessons.jsonl"
        original = lessons.read_text(encoding="utf-8")
        l146 = next(line for line in original.splitlines() if json.loads(line)["id"] == "L146")
        for changed in (original + l146 + "\n", original.replace(l146+"\n","")):
            lessons.write_text(changed,encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "L146 historical"):
                self._retry_bind(plan,closure)
        lessons.write_text(original,encoding="utf-8")
        ledger = self.root / "docs/ERROR_LEDGER.md"
        text = ledger.read_text(encoding="utf-8")
        row = next(line for line in text.splitlines() if "(L146, SOURCE_REVIEW)" in line)
        ledger.write_text(text+"\n"+row+"\n",encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "L146 historical"):
            self._retry_bind(plan,closure)


    def _l150_fixture(self):
        actual = CTO(pathlib.Path(__file__).resolve().parents[3])
        from tools.ai_forge.cto.core import _REQUEST_BUDGET_SOURCES
        for rel in ("docs/ERROR_LEDGER.md","knowledge/lessons.jsonl",*_REQUEST_BUDGET_SOURCES):
            path = self.root / rel
            path.parent.mkdir(parents=True,exist_ok=True)
            data = actual._prevention_source(rel)
            self.assertTrue(data,rel)
            path.write_text(data,encoding="utf-8",newline="\n")
        return "opencode_provider_request_budget"

    def test_exact_l150_prevention_fixed_test_sources_no_dispatch(self):
        cid = self._l150_fixture()
        self.assertEqual(self.cto._build_scoped_onboarding("task-715")["preventive_checks"], [])
        row = self.cto.prevention_for_check_id(cid)
        self.assertEqual((row["lesson_id"],row["status"],row["source_status"],row["test_source_status"]),
                         ("L150","NOT_RUN","HISTORICAL_MATCH","PRESENT_UNVERIFIED"))
        self.assertFalse(row["dispatch_allowed"])
        self.assertRegex(row["check_identity_sha256"],r"^[0-9a-f]{64}$")
        self.assertEqual(len(row["suggested_argv"]),9)
        self.assertEqual(len(row["source_sha256"]),6)
        self.assertEqual(self.cto.prevention_for_check_id(cid,expected_identity_sha256=row["check_identity_sha256"]),row)
        with self.assertRaises(ValueError):
            self.cto.prevention_for_check_id("task-715")
        with self.assertRaises(ValueError):
            self.cto.prevention_for_check_id(cid,expected_identity_sha256="0"*64)

    def test_exact_l150_changed_missing_or_duplicate_test_is_stale(self):
        cid = self._l150_fixture()
        before = self.cto.prevention_for_check_id(cid)["check_identity_sha256"]
        mock = self.root / "tools/ai_forge/tests/test_eaa_opencode_mock_wire.py"
        original = mock.read_text(encoding="utf-8")
        mock.write_text(original+"\n# source changed\n",encoding="utf-8")
        with self.assertRaisesRegex(ValueError,"identity changed"):
            self.cto.prevention_for_check_id(cid,expected_identity_sha256=before)
        name = "test_request_budget_does_not_infer_live_provider_calls"
        mock.write_text(original.replace("def "+name+"(", "def renamed_test("),encoding="utf-8")
        self.assertIsNone(self.cto.prevention_for_check_id(cid)["check_identity_sha256"])
        mock.write_text(original.replace("    def "+name+"(", "    def "+name+"(self): pass\n\n    def "+name+"("),encoding="utf-8")
        self.assertEqual(self.cto.prevention_for_check_id(cid)["test_source_status"],"UNKNOWN")

    def test_exact_l150_duplicate_or_missing_history_never_links(self):
        cid = self._l150_fixture()
        before = self.cto.prevention_for_check_id(cid)["check_identity_sha256"]
        lessons = self.root / "knowledge/lessons.jsonl"
        original = lessons.read_text(encoding="utf-8")
        line = next(line for line in original.splitlines() if json.loads(line)["id"]=="L150")
        for changed in (original+line+"\n",original.replace(line+"\n","")):
            lessons.write_text(changed,encoding="utf-8")
            self.assertEqual(self.cto.prevention_for_check_id(cid)["source_status"],"UNKNOWN")
            with self.assertRaises(ValueError):
                self.cto.prevention_for_check_id(cid,expected_identity_sha256=before)
        lessons.write_text(original,encoding="utf-8")
        ledger = self.root / "docs/ERROR_LEDGER.md"
        text = ledger.read_text(encoding="utf-8")
        issue = next(line for line in text.splitlines() if "(L150, SOURCE_REVIEW)" in line)
        ledger.write_text(text+"\n"+issue+"\n",encoding="utf-8")
        self.assertIsNone(self.cto.prevention_for_check_id(cid)["check_identity_sha256"])


if __name__ == "__main__":
    unittest.main()
