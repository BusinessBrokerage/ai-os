"""Deterministic, fixture-only provider advice regression checks."""
from scripts.ci_test_env import patched_environment
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import unittest
import json
from unittest.mock import patch, Mock
from tools.ai_forge.provider_quota import collect_account, project_account, project_groq_headers, _get_account

from tools.ai_forge.provider_advice import (PoolObservation, RouteObservation, advise, project_snapshot,
    project_catalog, advise_catalog_request, RequestRequirements, QuotaKey, QuotaWindow,
    FreeRouteContract, LocalRouteHint, advise_multi_quota, plan_free_first, plan_local_first)

NOW = datetime(2026, 12, 29, 16, tzinfo=timezone.utc)
POOL = PoolObservation("example", "shared", "requests", 50, 50, NOW,
                       NOW + timedelta(hours=4))
ROUTE = RouteObservation("example", "model:free", "shared", NOW, "ready",
                         None, True, True, True)


class ProviderAdviceTests(unittest.TestCase):
    def check(self, reason, route=ROUTE, pools=(POOL,), tokens=None, now=NOW):
        result = advise(route, pools, now=now, request_tokens_upper_bound=tokens)
        self.assertEqual(result.reason, reason)
        self.assertIs(result.dispatch_allowed, False)
        self.assertEqual(result.candidate, reason == "candidate_only")

    def test_candidate_remains_non_authorizing(self):
        self.check("candidate_only")
        self.check("candidate_only", replace(ROUTE, model="other:free"))

    def test_quota_not_availability(self):
        for state in ("unknown", "degraded"):
            self.check("route_not_ready", replace(ROUTE, availability=state))
        self.check("quota_insufficient", pools=(replace(POOL, remaining=0),))

    def test_shared_pool_not_summed(self):
        self.check("missing_or_ambiguous_pool", pools=(POOL, POOL))
        self.check("missing_or_ambiguous_pool", pools=(replace(POOL, provider="other"),))
        self.check("missing_or_ambiguous_pool", pools=())

    def test_unknown_cost_or_privacy_holds(self):
        for key in ("exact_zero_cost", "paid_fallback_disabled"):
            for value in (False, None, 1):
                self.check("cost_not_proven", replace(ROUTE, **{key: value}))
        self.check("data_scope_not_proven", replace(ROUTE, data_scope_allowed=False))

    def test_stale_and_future_observations(self):
        for stamp in (NOW - timedelta(minutes=6), NOW + timedelta(seconds=1)):
            self.check("stale_route", replace(ROUTE, observed_at=stamp))
            self.check("stale_quota", pools=(replace(POOL, observed_at=stamp),))
        self.check("invalid_clock", now=NOW.replace(tzinfo=None))

    def test_cooldown(self):
        self.check("cooldown", replace(ROUTE, cooldown_until=NOW + timedelta(seconds=1)))
        self.check("invalid_cooldown", replace(ROUTE, cooldown_until=NOW.replace(tzinfo=None)))

    def test_quota_window_never_assumes_reset(self):
        for reset in (None, NOW, NOW - timedelta(seconds=1)):
            self.check("unknown_or_expired_window", pools=(replace(POOL, reset_at=reset),))

    def test_invalid_quota_not_zero(self):
        for value in (None, -1, 51, True, float("nan")):
            self.check("unknown_or_invalid_quota", pools=(replace(POOL, remaining=value),))

    def test_token_budget_including_overhead(self):
        pool = replace(POOL, unit="tokens", limit=200, remaining=200)
        for demand in (None, 0, True, -1):
            self.check("unknown_token_bound", pools=(pool,), tokens=demand)
        self.check("quota_insufficient", pools=(pool,), tokens=201)
        self.check("candidate_only", pools=(pool,), tokens=200)

    def test_unknown_unit(self):
        self.check("unknown_quota_unit", pools=(replace(POOL, unit="dollars"),))




class SnapshotTests(unittest.TestCase):
    def snapshot(self):
        return {
            "schema_version": 1, "observed_at": NOW.isoformat(),
            "providers": [{
                "id": "openrouter", "unit": "requests/day", "limit": 50,
                "remaining": 50, "dispatch_allowed": False,
                "credential": "SECRET_NOT_FOR_OUTPUT",
            }],
            "attempts": [{"provider": "openrouter", "outcome": "http_429",
                          "model": "SECRET_NOT_FOR_OUTPUT"}],
        }

    def project(self, payload):
        return project_snapshot(json.dumps(payload).encode(), now=NOW)

    def test_quota_available_but_degraded_no_authority(self):
        view = self.project(self.snapshot())
        self.assertTrue(view["receipt_valid"])
        row = view["providers"][0]
        self.assertEqual(row["reported_remaining"], 50)
        self.assertEqual(row["reported_availability"], "degraded")
        self.assertEqual(row["failed_attempts"], 1)
        self.assertIsNone(row["provider_observed_at"])
        self.assertIsNone(row["reset_at"])
        self.assertEqual(row["status"], "HOLD")
        self.assertFalse(row["dispatch_allowed"])
        self.assertNotIn("SECRET_NOT_FOR_OUTPUT", json.dumps(view))

    def test_unknown_counts_are_null(self):
        payload = self.snapshot()
        payload["providers"][0].update(limit=None, remaining=None, reset="midnight")
        row = self.project(payload)["providers"][0]
        self.assertIsNone(row["reported_remaining"])
        self.assertIsNone(row["reset_at"])

    def test_invalid_quota_and_attempts(self):
        for bad in (-1, True, 51, float("nan")):
            payload = self.snapshot()
            payload["providers"][0]["remaining"] = bad
            self.assertFalse(self.project(payload)["receipt_valid"])
        payload = self.snapshot()
        payload["attempts"][0]["provider"] = "unknown"
        self.assertFalse(self.project(payload)["receipt_valid"])

    def test_duplicate_provider_and_duplicate_json_keys(self):
        payload = self.snapshot()
        payload["providers"].append(payload["providers"][0])
        self.assertFalse(self.project(payload)["receipt_valid"])
        self.assertFalse(project_snapshot(
            b'{"schema_version":1,"schema_version":1}', now=NOW)["receipt_valid"])

    def test_stale_and_future_snapshot(self):
        payload = self.snapshot()
        payload["observed_at"] = (NOW - timedelta(minutes=6)).isoformat()
        view = self.project(payload)
        self.assertTrue(view["receipt_valid"])
        self.assertFalse(view["snapshot_fresh"])
        self.assertEqual(view["providers"][0]["reason"], "historical_snapshot")
        payload["observed_at"] = (NOW + timedelta(seconds=1)).isoformat()
        self.assertFalse(self.project(payload)["receipt_valid"])

    def test_invalid_schema_or_authority(self):
        payload = self.snapshot()
        payload["providers"][0]["dispatch_allowed"] = True
        self.assertFalse(self.project(payload)["receipt_valid"])
        payload = self.snapshot()
        payload["schema_version"] = True
        self.assertFalse(self.project(payload)["receipt_valid"])

    def test_bound_and_bom(self):
        self.assertFalse(project_snapshot(b" " * 65537, now=NOW)["receipt_valid"])
        self.assertTrue(project_snapshot(
            json.dumps(self.snapshot()).encode("utf-8-sig"), now=NOW)["receipt_valid"])
        self.assertFalse(project_snapshot(b"\xff", now=NOW)["receipt_valid"])



class CatalogContractTests(unittest.TestCase):
    def row(self):
        return {
            "providerID": "openrouter", "id": "vendor/model:free",
            "package": "@opencode/ai/providers/openrouter", "type": "chat",
            "status": "active", "enabled": True,
            "capabilities": {"tools": True, "temperature": False,
                             "input": ["text"], "output": ["text"]},
            "limit": {"context": 4096, "input": 3000, "output": 1024},
            "compatibility": {"reasoningField": "reasoning_content"},
            "headers": {"authorization": "SECRET_NOT_FOR_OUTPUT"},
            "settings": {"apiKey": "SECRET_NOT_FOR_OUTPUT"},
        }

    def raw(self, *rows):
        return json.dumps({"data": list(rows) or [self.row()]}).encode()

    def advice(self, req=RequestRequirements(1200, 512), raw=None, **kw):
        return advise_catalog_request(
            raw if raw is not None else self.raw(), observed_at=kw.get("observed_at", NOW),
            now=NOW, provider=kw.get("provider", "openrouter"),
            model=kw.get("model", "vendor/model:free"), requirements=req)

    def test_project_minimal_and_no_secrets(self):
        view = project_catalog(self.raw(), observed_at=NOW, now=NOW)
        self.assertTrue(view["catalog_valid"])
        self.assertEqual(view["model_count"], 1)
        self.assertIsNone(view["models"][0]["structured_output"])
        self.assertIsNone(view["models"][0]["max_tokens_field"])
        self.assertNotIn("SECRET_NOT_FOR_OUTPUT", json.dumps(view))
        self.assertFalse(view["dispatch_allowed"])
        self.assertFalse(view["models"][0]["dispatch_allowed"])

    def test_catalog_effort_labels_are_separate_and_redacted(self):
        row = dict(self.row(), variants=[{"id": "low", "secret": "SECRET_NOT_FOR_OUTPUT"},
                                         {"id": "persistent"}, {"id": "SECRET_NOT_FOR_OUTPUT"}])
        view = project_catalog(self.raw(row), observed_at=NOW, now=NOW)
        self.assertEqual(view["models"][0]["catalog_variants"], ["low", "persistent"])
        self.assertEqual(view["models"][0]["unknown_variant_count"], 1)
        self.assertNotIn("SECRET_NOT_FOR_OUTPUT", json.dumps(view))
        self.assertEqual(self.advice(RequestRequirements(1200, 512, effort="low"),
                                     raw=self.raw(row)).reason, "effort_contract_unproven")
        row["variants"] = [{"id": "low"}, {"id": "low"}]
        self.assertIsNone(project_catalog(self.raw(row), observed_at=NOW, now=NOW)
                          ["models"][0]["catalog_variants"])

    def test_exact_public_effort_codecs_and_fixture_attribution(self):
        from tools.ai_forge.provider_advice import prepare_effort_fixture, inspect_effort_fixture
        def prepare(provider, model, package, effort, variants=None, **kw):
            row = dict(self.row(), providerID=provider, id=model, package=package,
                       variants=[{"id": k} for k in (variants or ["low", "medium", "high", "max",
                                                                  "persistent", "none"])])
            return prepare_effort_fixture(self.raw(row), observed_at=NOW, now=NOW,
                                          provider=provider, model=model, effort=effort, **kw)
        op = ("openai", "gpt-6.3-astra", "@opencode/ai/providers/openai/responses")
        gr = ("groq", "openai/gpt-oss-20b", "@opencode/ai/providers/groq")
        a = prepare(*op, "max")
        b = prepare(*gr, "low")
        self.assertEqual(json.loads(a.body)["reasoning"], {"effort": "max"})
        self.assertNotIn("reasoning_effort", json.loads(a.body))
        self.assertEqual(json.loads(b.body)["reasoning_effort"], "low")
        self.assertFalse(json.loads(b.body)["include_reasoning"])
        self.assertNotIn("reasoning", json.loads(b.body))
        for route, effort in ((op, "none"), (op, "persistent"), (gr, "max"), (gr, "none"),
                              (("openai", "gpt-6.3-astra-fast", op[2]), "low"),
                              (("openai", op[1], "@opencode/ai/providers/openai-compatible"), "low")):
            self.assertIsNone(prepare(*route, effort))
        self.assertIsNone(prepare(*op, "low", variants=["high"]))
        self.assertIsNone(prepare(*op, "low", output_bound=True))
        good = {"model": op[1], "status": "completed", "reasoning": {"effort": "max"},
                "usage": {"input_tokens": 15, "output_tokens": 10, "total_tokens": 25,
                          "output_tokens_details": {"reasoning_tokens": 9}}}
        def inspect(fixture, receipt, digest=None):
            out = inspect_effort_fixture(fixture, request_sha256=digest or fixture.body_sha256,
                                         response=json.dumps(receipt).encode())
            self.assertIsNone(out["effective_effort"])
            self.assertFalse(out["dispatch_allowed"])
            self.assertEqual(out["status"], "HOLD")
            return out
        self.assertTrue(inspect(a, good)["attribution_valid"])
        self.assertFalse(inspect(a, good, "bad")["attribution_valid"])
        self.assertEqual(inspect(a, dict(good, model="other"))["reason"], "response_model_mismatch")
        self.assertEqual(inspect(a, dict(good, status="incomplete"))["reason"], "incomplete_response")
        self.assertEqual(inspect(a, dict(good, reasoning={"effort": "low"}))["reason"],
                         "reported_effort_mismatch")
        self.assertEqual(inspect(a, dict(good, reasoning=None))["reason"], "reported_effort_unknown")
        self.assertFalse(inspect(replace(a, effort="low"), good)["attribution_valid"])
        oversized = b"x" * 4097
        with patch("hashlib.sha256", side_effect=AssertionError("oversized request was hashed")):
            out = inspect(replace(a, body=oversized), good)
            self.assertEqual(out["reason"], "request_binding_unproven")
            self.assertFalse(out["attribution_valid"])
        self.assertEqual(inspect(a, dict(good, usage=dict(good["usage"],
                    output_tokens_details={"reasoning_tokens": 11})))["reason"], "usage_bound_unproven")
        groq = {"model": gr[1], "choices": [{"finish_reason": "stop"}],
                "usage": {"prompt_tokens": 15, "completion_tokens": 2, "total_tokens": 17},
                "reasoning_effort": "low"}
        self.assertEqual(inspect(b, groq)["reason"], "reported_effort_unknown")

    def test_exact_identity_no_alias_and_no_dispatch(self):
        result = self.advice()
        self.assertTrue(result.candidate)
        self.assertFalse(result.dispatch_allowed)
        self.assertEqual(self.advice(model="vendor/model").reason, "unknown_model")
        self.assertEqual(self.advice(provider="other").reason, "unknown_model")
        row = dict(self.row(), providerID="other")
        self.assertEqual(self.advice(raw=self.raw(row, self.row())).reason, "catalog_candidate_only")

    def test_duplicate_invalid_clock_unknown_package_and_status(self):
        self.assertEqual(self.advice(raw=self.raw(self.row(), self.row())).reason, "invalid_catalog")
        self.assertEqual(self.advice(observed_at=NOW + timedelta(seconds=1)).reason, "invalid_catalog")
        self.assertEqual(self.advice(observed_at=NOW - timedelta(minutes=6)).reason, "stale_catalog")
        for change in ({"package": "unknown"}, {"status": "beta"}, {"enabled": False}, {"type": None}):
            self.assertEqual(self.advice(raw=self.raw(dict(self.row(), **change))).reason,
                             "unsupported_or_inactive_model")

    def test_native_missing_compatibility_and_prefixed_ids(self):
        row = dict(self.row(), id="@cf/vendor/model", compatibility=None)
        view = project_catalog(self.raw(row), observed_at=NOW, now=NOW)
        self.assertTrue(view["catalog_valid"])
        self.assertIsNone(view["models"][0]["reasoning_field"])
        self.assertTrue(self.advice(raw=self.raw(row), model=row["id"]).candidate)
        row["id"] = "~vendor/model-latest"
        self.assertEqual(self.advice(raw=self.raw(row), model=row["id"]).reason,
                         "mutable_model_alias")
        row["compatibility"] = "invalid"
        self.assertEqual(self.advice(raw=self.raw(row), model=row["id"]).reason,
                         "invalid_catalog")

    def test_requested_capabilities_must_be_explicit(self):
        self.assertTrue(self.advice(RequestRequirements(1200, 512, tools=True)).candidate)
        for req in (RequestRequirements(1200, 512, structured_output=True),
                    RequestRequirements(1200, 512, temperature=True)):
            self.assertEqual(self.advice(req).reason, "capability_not_proven")
        row = self.row()
        del row["capabilities"]["tools"]
        self.assertEqual(self.advice(RequestRequirements(1200, 512, tools=True),
                                     raw=self.raw(row)).reason, "capability_not_proven")
        self.assertEqual(self.advice(RequestRequirements(1200, 512, tools=1)).reason,
                         "invalid_requirements")

    def test_context_bound_and_unknown_counts(self):
        for req in (RequestRequirements(3001, 100), RequestRequirements(1200, 1025)):
            self.assertEqual(self.advice(req).reason, "context_budget_exceeded")
        row = self.row()
        row["limit"]["input"] = None
        self.assertEqual(self.advice(RequestRequirements(3500, 600), raw=self.raw(row)).reason,
                         "context_budget_exceeded")
        self.assertTrue(self.advice(RequestRequirements(3500, 596), raw=self.raw(row)).candidate)
        for req in (RequestRequirements(None, 100), RequestRequirements(100, True),
                    RequestRequirements(100, 0)):
            self.assertEqual(self.advice(req).reason, "unknown_token_bound")

    def test_invalid_budget_receipt_and_duplicate_json(self):
        for bad in (0, True, float("nan"), -1):
            row = self.row()
            row["limit"]["context"] = bad
            self.assertEqual(self.advice(raw=self.raw(row)).reason, "invalid_catalog")
        for raw in (b" " * (2 * 1024 * 1024 + 1), b'{"data":[],"data":[]}', b"not-json"):
            self.assertEqual(self.advice(raw=raw).reason, "invalid_catalog")




class MultiQuotaTests(unittest.TestCase):
    def setUp(self):
        self.route = replace(ROUTE, provider="openrouter", model="vendor/model:free")
        self.rpm = QuotaKey("openrouter", "shared", "rpm")
        self.tpm = QuotaKey("openrouter", "shared", "tpm")
        self.rpd = QuotaKey("openrouter", "account", "rpd")
        self.keys = (self.rpm, self.tpm, self.rpd)
        self.contract = FreeRouteContract(self.route, self.keys, True, True)
        self.windows = (QuotaWindow(self.rpm, 2, 2, NOW, NOW + timedelta(seconds=30)),
                        QuotaWindow(self.tpm, 1000, 1000, NOW, NOW + timedelta(seconds=30)),
                        QuotaWindow(self.rpd, 10, 10, NOW, NOW + timedelta(hours=4)))
        self.requirements = RequestRequirements(300, 100)
        self.local = LocalRouteHint("lmstudio", "local/model", NOW, True, True, True, True)
        row = CatalogContractTests().row()
        rows = [row, dict(row, id="vendor/second:free"),
                dict(row, providerID="lmstudio", id="local/model",
                     package="@opencode/ai/providers/openai-compatible")]
        self.raw = json.dumps({"data": rows}).encode()

    def check(self, reason, contract=None, windows=None, requirements=None, now=NOW):
        result = advise_multi_quota(contract if contract is not None else self.contract,
                                    self.windows if windows is None else windows, now=now,
                                    requirements=requirements if requirements is not None else self.requirements)
        self.assertEqual(result.reason, reason)
        self.assertIs(result.dispatch_allowed, False)
        self.assertEqual(result.candidate, reason == "multi_quota_candidate_only")

    def test_all_windows_are_required_not_added(self):
        self.check("multi_quota_candidate_only")
        for i in range(len(self.windows)):
            windows = list(self.windows)
            windows[i] = replace(windows[i], remaining=0)
            self.check("quota_insufficient", windows=tuple(windows))
        self.check("missing_quota_window", windows=self.windows[:2])
        self.check("invalid_quota_inventory", windows=self.windows + self.windows[:1])
        self.check("quota_coverage_not_proven", contract=replace(self.contract, required_windows=(self.rpm, self.rpd)))

    def test_coverage_and_policy_are_explicit(self):
        for bad in (False, None, 1):
            self.check("quota_coverage_not_proven", contract=replace(self.contract, coverage_complete=bad))
            self.check("tier_policy_not_proven", contract=replace(self.contract, policy_eligible=bad))
        self.check("quota_coverage_not_proven", contract=replace(self.contract, required_windows=(self.rpm, self.rpm)))
        foreign = QuotaKey("other", "shared", "rpm")
        self.check("quota_coverage_not_proven", contract=replace(self.contract, required_windows=(foreign,)))
        unsupported = QuotaKey("openrouter", "shared", "neurons/day")
        self.check("quota_coverage_not_proven", contract=replace(self.contract, required_windows=(unsupported,)))
        self.check("cost_not_proven", contract=replace(self.contract, route=replace(self.route, paid_fallback_disabled=False)))
        self.check("data_scope_not_proven", contract=replace(self.contract, route=replace(self.route, data_scope_allowed=False)))
        self.check("route_not_ready", contract=replace(self.contract, route=replace(self.route, availability="degraded")))

    def test_openrouter_requires_minute_and_daily_request_windows(self):
        for missing in (self.rpm, self.rpd):
            keys = tuple(key for key in self.keys if key != missing)
            windows = tuple(window for window in self.windows if window.key != missing)
            partial = replace(self.contract, required_windows=keys)
            with self.subTest(missing=missing.axis):
                self.check("quota_coverage_not_proven", contract=partial, windows=windows)
                self.assertEqual([x.kind for x in self.plan(free=(partial,), local=(),
                    windows=windows, requests=(self.requirements,) * 2)], ["hold", "hold"])

    def test_short_windows_have_short_freshness_and_no_assumed_reset(self):
        self.check("stale_quota_window", windows=(replace(self.windows[0], observed_at=NOW-timedelta(seconds=16)),) + self.windows[1:])
        self.check("stale_quota_window", windows=(replace(self.windows[0], observed_at=NOW+timedelta(seconds=1)),) + self.windows[1:])
        for deadline in (None, NOW, NOW+timedelta(seconds=61)):
            self.check("unknown_or_expired_window", windows=(replace(self.windows[0], reset_at=deadline),) + self.windows[1:])
        self.check("stale_quota_window", windows=self.windows[:2] + (replace(self.windows[2], observed_at=NOW-timedelta(minutes=6)),))
        for value in (None, True, -1, 3):
            self.check("unknown_or_invalid_quota", windows=(replace(self.windows[0], remaining=value),) + self.windows[1:])
        self.check("unknown_token_bound", requirements=RequestRequirements(None, 100))
        self.check("quota_insufficient", requirements=RequestRequirements(950, 100))

    def test_daily_windows_reject_impossible_reset_horizons(self):
        for delay in (timedelta(days=1), timedelta(days=1, microseconds=1)):
            windows = self.windows[:2] + (replace(self.windows[2], reset_at=NOW+delay),)
            valid = delay == timedelta(days=1)
            self.check("multi_quota_candidate_only" if valid else "unknown_or_expired_window", windows=windows)
            self.assertEqual(self.plan(local=(), windows=windows)[0].kind, "free" if valid else "hold")
        contract, windows, raw = self.groq_fixture()
        for axis in ("rpd", "tpd"):
            invalid = tuple(replace(w, reset_at=NOW+timedelta(days=2)) if w.key.axis == axis else w for w in windows)
            with self.subTest(axis=axis):
                self.check("unknown_or_expired_window", contract=contract, windows=invalid)
                self.assertEqual(self.plan(free=(contract,), local=(), windows=invalid, raw=raw)[0].kind, "hold")

    def plan(self, free=None, local=None, windows=None, requests=None, raw=None):
        result = plan_free_first(self.raw if raw is None else raw, observed_at=NOW, now=NOW,
                                 free=(self.contract,) if free is None else free,
                                 local=(self.local,) if local is None else local,
                                 windows=self.windows if windows is None else windows,
                                 requests=(self.requirements,) if requests is None else requests)
        self.assertTrue(all(x.dispatch_allowed is False for x in result))
        return result

    def local_plan(self, free=None, local=None, windows=None, requests=None, raw=None):
        result = plan_local_first(self.raw if raw is None else raw, observed_at=NOW, now=NOW,
                                  free=(self.contract,) if free is None else free,
                                  local=(self.local,) if local is None else local,
                                  windows=self.windows if windows is None else windows,
                                  requests=(self.requirements,) if requests is None else requests)
        self.assertTrue(all(x.dispatch_allowed is False for x in result))
        return result

    def test_serial_batch_shares_quota_across_models_and_accounts(self):
        second = replace(self.contract, route=replace(self.route, model="vendor/second:free"))
        # The second model has the same account quota. Do not sum two model entries.
        result = self.plan(free=(self.contract, second), requests=(self.requirements,)*3)
        self.assertEqual([x.kind for x in result], ["free", "free", "local"])
        self.assertEqual(self.windows[0].remaining, 2)  # pure simulation
        # Exhaust daily shared account even when the two minute pools have room.
        daily_one = replace(self.windows[2], remaining=1)
        result = self.plan(free=(self.contract, second), windows=self.windows[:2]+(daily_one,),
                           requests=(self.requirements,)*2)
        self.assertEqual([x.kind for x in result], ["free", "local"])

    def test_independent_minute_pools_still_share_daily_account(self):
        alt = QuotaKey("openrouter", "other-model", "rpm")
        other = replace(self.contract, route=replace(self.route, pool_id="other-model", model="vendor/second:free"),
                        required_windows=(alt, self.rpd))
        windows = (replace(self.windows[0], remaining=1), self.windows[1],
                   replace(self.windows[2], remaining=2), replace(self.windows[0], key=alt, remaining=1))
        result = self.plan(free=(self.contract, other), windows=windows, requests=(self.requirements,)*3)
        self.assertEqual([(x.kind,x.model) for x in result], [("free",self.route.model),
                         ("free",other.route.model),("local",self.local.model)])

    def groq_fixture(self, model="openai/gpt-oss-20b"):
        route = replace(self.route, provider="groq", model=model, pool_id="org")
        keys = tuple(QuotaKey("groq", "org", axis) for axis in ("rpm", "rpd", "tpm", "tpd"))
        windows = tuple(QuotaWindow(key, limit, limit, NOW, NOW + delay)
                        for key, limit, delay in zip(keys, (10, 100, 8000, 200000),
                            (timedelta(seconds=30), timedelta(hours=4),
                             timedelta(seconds=30), timedelta(hours=4))))
        row = dict(CatalogContractTests().row(), providerID="groq", id=model,
                   package="@opencode/ai/providers/groq")
        return FreeRouteContract(route, keys, True, True), windows, json.dumps({"data": [row]}).encode()

    def test_groq_requires_exact_reviewed_text_model_and_four_axes(self):
        for model in ("openai/gpt-oss-20b", "openai/gpt-oss-120b", "qwen/qwen3.8-27b"):
            contract, windows, raw = self.groq_fixture(model)
            with self.subTest(model=model):
                self.check("multi_quota_candidate_only", contract=contract, windows=windows)
                self.assertEqual([x.kind for x in self.plan(free=(contract,), local=(), windows=windows,
                    requests=(self.requirements,) * 2, raw=raw)], ["free", "free"])
                # Groq response headers only supply RPD + TPM, not RPM + TPD.
                header_only = (windows[1], windows[2])
                partial = replace(contract, required_windows=tuple(w.key for w in header_only))
                self.check("quota_coverage_not_proven", contract=partial, windows=header_only)
                self.assertEqual([x.kind for x in self.plan(free=(partial,), local=(), windows=header_only,
                    requests=(self.requirements,) * 2, raw=raw)], ["hold", "hold"])
                for missing in range(4):
                    incomplete = tuple(w for i,w in enumerate(windows) if i != missing)
                    self.check("quota_coverage_not_proven", contract=replace(contract,
                        required_windows=tuple(w.key for w in incomplete)), windows=incomplete)
        contract, windows, raw = self.groq_fixture("vendor/unknown-text-model")
        self.check("quota_coverage_not_proven", contract=contract, windows=windows)
        self.assertEqual(self.plan(free=(contract,), local=(), windows=windows, raw=raw)[0].kind, "hold")

    def test_groq_split_windows_unknown_and_shared_daily_exhaustion(self):
        contract, windows, raw = self.groq_fixture()
        for axis in ("itpm", "otpm"):
            split = replace(windows[2], key=QuotaKey("groq", "org", axis))
            self.check("invalid_quota_inventory", contract=contract, windows=windows+(split,))
            self.check("quota_coverage_not_proven", contract=replace(contract,
                required_windows=contract.required_windows+(split.key,)), windows=windows)
        for idx, rem in ((1, 1), (3, 400)):
            exhausted = tuple(replace(w, remaining=rem) if i == idx else w
                              for i,w in enumerate(windows))
            self.assertEqual([x.kind for x in self.plan(free=(contract,), local=(), windows=exhausted,
                requests=(self.requirements,) * 2, raw=raw)], ["free", "hold"])
            self.assertEqual(exhausted[idx].remaining, rem)  # pure simulation

    def test_failed_candidate_does_not_consume_quota(self):
        unavailable_model = replace(self.contract, route=replace(self.route, model="vendor/missing:free"))
        result = self.plan(free=(unavailable_model,self.contract),
                           windows=(replace(self.windows[0], remaining=1),)+self.windows[1:])
        self.assertEqual(result[0].model, self.route.model)

    def test_never_select_paid_or_unproven_local(self):
        for bad in (replace(self.local, resident_ready=False), replace(self.local, resource_preview_fits=False),
                    replace(self.local, policy_eligible=False), replace(self.local, provider="openrouter")):
            result = self.plan(free=(), local=(bad,))
            self.assertEqual(result[0].kind, "hold")
            self.assertIn("paid_review_required", result[0].reason)
            self.assertEqual(self.local_plan(free=(), local=(bad,))[0].kind, "hold")
        self.assertEqual(self.plan(free=(), raw=b"invalid")[0].kind, "hold")
        self.assertEqual(self.plan(free=(), requests=(RequestRequirements(300,100,structured_output=True),))[0].kind, "hold")
        self.assertEqual(self.plan(windows=self.windows+self.windows[:1])[0].reason, "invalid_quota_inventory")
        self.assertEqual(self.plan(requests=(self.requirements,)*65)[0].reason, "invalid_plan")

    def test_local_first_mixes_local_and_cloud_without_local_quota_debit(self):
        cloud_row = CatalogContractTests().row()
        local_row = dict(cloud_row, providerID="lmstudio", id="local/model",
                         package="@opencode/ai/providers/openai-compatible",
                         limit={"context": 500, "input": 400, "output": 200})
        raw = json.dumps({"data": [cloud_row, local_row]}).encode()
        small, large = RequestRequirements(300, 100), RequestRequirements(450, 100)
        windows = (replace(self.windows[0], limit=2, remaining=2),
                   replace(self.windows[1], limit=1000, remaining=1000), self.windows[2])
        # Small fits the resident local model and does not debit hosted quota.
        # Large exceeds the local model's input cap, so it uses the verified
        # zero-cost hosted candidate until shared quota is exhausted. The next
        # large request holds; paid routes and stale/unproven local are never selected.
        result = self.local_plan(windows=windows, raw=raw, requests=(small, large, large))
        self.assertEqual([(x.kind, x.provider) for x in result],
                         [("local", "lmstudio"), ("free", "openrouter"), ("hold", None)])
        self.assertTrue(all(x.dispatch_allowed is False for x in result))

    def test_local_first_falls_back_to_cloud_when_local_is_stale_or_unproven(self):
        for bad in (replace(self.local, observed_at=NOW - timedelta(minutes=6)),
                    replace(self.local, data_scope_allowed=False),
                    replace(self.local, observed_at=NOW + timedelta(seconds=1))):
            result = self.local_plan(local=(bad,))
            self.assertEqual(result[0].kind, "free")
            self.assertEqual(result[0].model, self.route.model)
            self.assertIs(result[0].dispatch_allowed, False)



class ProviderQuotaReceiptTests(unittest.TestCase):
    def project(self, provider, payload, now=NOW):
        result = project_account(provider, json.dumps(payload).encode(), observed_at=NOW, now=now)
        self.assertIs(result["dispatch_allowed"], False)
        self.assertIs(result["coverage_complete"], False)
        self.assertEqual(result["status"], "HOLD")
        return result

    def router_payload(self):
        return {"data": {"free_model_daily_requests": {"limit": 50, "remaining": 38, "used": 12},
                         "rate_limit": {"requests": 1000}, "limit": 100, "limit_remaining": 74.5,
                         "usage": 25.5, "label": "SECRET_NOT_FOR_OUTPUT"}}

    def test_openrouter_counter_is_not_rpm_or_credit_balance(self):
        view = self.project("openrouter", self.router_payload())
        self.assertTrue(view["receipt_valid"])
        self.assertEqual(view["windows"], [{"axis": "rpd", "scope": "free_tier_policy_unresolved_account",
            "limit": 50, "remaining": 38, "used": 12, "reset_at": None}])
        self.assertEqual(view["metrics"]["key_limit_remaining_usd"], "74.5")
        self.assertNotIn("SECRET_NOT_FOR_OUTPUT", json.dumps(view))
        self.assertEqual(self.project("openrouter", self.router_payload(), now=NOW+timedelta(minutes=6))["reason"], "stale_observation")
        payload = self.router_payload(); del payload["data"]["free_model_daily_requests"]
        self.assertEqual(self.project("openrouter",payload)["windows"], [])

    def test_inconsistent_counts_and_bad_money_are_rejected(self):
        for bad in (None, True, -1, 39, 51):
            x = self.router_payload(); x["data"]["free_model_daily_requests"]["remaining"] = bad
            self.assertFalse(self.project("openrouter", x)["receipt_valid"])
        for bad in (True, "4.2", -1, float("nan"), 10**20):
            x = self.router_payload(); x["data"]["usage"] = bad
            self.assertFalse(self.project("openrouter", x)["receipt_valid"])
        for raw in (b'{"data":{},"data":{}}', b" " * 65537, b"not JSON"):
            self.assertFalse(project_account("openrouter", raw, observed_at=NOW,now=NOW)["receipt_valid"])

    def test_pollinations_separates_visible_balance_from_quest_and_paid(self):
        view = self.project("pollinations-free", {"balance": 2.5, "accountBalance": {"total": 8, "tier": 3, "paid": 5}})
        self.assertTrue(view["receipt_valid"])
        self.assertEqual(view["metrics"]["visible_balance_usd"], "2.5")
        self.assertEqual(view["metrics"]["account_quest_usd"], "3")
        self.assertEqual(view["metrics"]["account_paid_usd"], "5")
        self.assertEqual(view["windows"], [])
        self.assertIsNone(self.project("pollinations-free", {"balance": 1})["metrics"]["account_paid_usd"])
        self.assertFalse(self.project("pollinations-free", {"balance": 1, "accountBalance": {"total": 1}})["receipt_valid"])

    def groq(self, headers=None, status=200, now=NOW):
        sample = (("X-RateLimit-Limit-Requests", "14400"), ("x-ratelimit-remaining-requests", "14370"),
                  ("x-ratelimit-reset-requests", "2m59.56s"), ("x-ratelimit-limit-tokens", "18000"),
                  ("x-ratelimit-remaining-tokens", "17997"), ("x-ratelimit-reset-tokens", "7.66s"),
                  ("authorization", "SECRET_NOT_FOR_OUTPUT"))
        r = project_groq_headers(sample if headers is None else headers,status=status,observed_at=NOW,now=now)
        self.assertFalse(r["dispatch_allowed"])
        self.assertFalse(r["coverage_complete"])
        self.assertNotIn("SECRET_NOT_FOR_OUTPUT", json.dumps(r))
        return r

    def test_groq_rpd_tpm_and_reset_are_not_swapped(self):
        r = self.groq()
        self.assertTrue(r["receipt_valid"])
        self.assertEqual([(x["axis"],x["remaining"]) for x in r["windows"]], [("rpd",14370),("tpm",17997)])
        self.assertEqual(r["windows"][1]["reset_at"], (NOW+timedelta(seconds=7.66)).isoformat())
        self.assertEqual(self.groq(status=429)["reason"],"rate_limited")
        self.assertEqual(self.groq(now=NOW+timedelta(seconds=8))["reason"],"stale_observation")
        self.assertFalse(self.groq(status=401)["receipt_valid"])
        self.assertFalse(self.groq(headers=(("x-ratelimit-limit-tokens","1"),("X-Ratelimit-Limit-Tokens","1")))["receipt_valid"])
        self.assertFalse(self.groq(headers=(("x-ratelimit-limit-tokens","1"),("x-ratelimit-remaining-tokens","1"),("x-ratelimit-reset-tokens","1h")))["receipt_valid"])

    def test_live_collector_requires_explicit_opt_in_and_fixed_path(self):
        transport = Mock(return_value=(200,json.dumps(self.router_payload()).encode()))
        with patched_environment({"OPENROUTER_API_KEY":"fixture-only-key"}, clear=True):
            self.assertEqual(collect_account("openrouter",transport=transport)["reason"], "manual_read_only_opt_in_required")
            transport.assert_not_called()
            view = collect_account("openrouter",allow_read_only=True,transport=transport)
            self.assertTrue(view["receipt_valid"])
            transport.assert_called_once_with("openrouter.ai","/api/v1/key","fixture-only-key")
            self.assertNotIn("fixture-only-key", json.dumps(view))
            self.assertEqual(collect_account("https://other.invalid",allow_read_only=True,transport=transport)["provider"],"unknown")
        with patched_environment({},clear=True):
            self.assertEqual(collect_account("openrouter",allow_read_only=True,transport=transport)["reason"],"credential_missing_or_invalid")

    def test_rejections_do_not_follow_redirect_or_expose_errors(self):
        with patched_environment({"OPENROUTER_API_KEY":"fixture-only-key"},clear=True):
            for status in (302,401,403,429,500):
                transport=Mock(return_value=(status,b"SECRET_NOT_FOR_OUTPUT"))
                r=collect_account("openrouter",allow_read_only=True,transport=transport)
                self.assertEqual(r["http_status"],status)
                self.assertFalse(r["receipt_valid"])
                self.assertNotIn("SECRET_NOT_FOR_OUTPUT",json.dumps(r))
                transport.assert_called_once()
            r=collect_account("openrouter",allow_read_only=True,transport=Mock(side_effect=OSError("SECRET_NOT_FOR_OUTPUT")))
            self.assertEqual(r["reason"],"transport_unavailable")
            self.assertNotIn("SECRET_NOT_FOR_OUTPUT",json.dumps(r))
        with patch("tools.ai_forge.provider_quota.http.client.HTTPSConnection") as tls:
            response=tls.return_value.getresponse.return_value.__enter__.return_value
            response.status=302
            self.assertEqual(_get_account("openrouter.ai","/api/v1/key","fixture-only-key"),(302,b""))
            tls.return_value.request.assert_called_once()
            response.read1.assert_not_called()
            tls.return_value.close.assert_called_once()


class WireFixtureTests(unittest.TestCase):
    def setUp(self):
        from tools.ai_forge import provider_wire as wire
        self.wire = wire
        row = CatalogContractTests().row()
        row["id"] = wire.MODEL
        self.catalog = json.dumps({"data": [row]}).encode()
        self.endpoint = wire.EndpointFixture(wire.MODEL, wire.ENDPOINT_SLUG,
            wire.RESPONSE_PROVIDER, NOW, {key: "0" for key in wire._PRICE_AXES},
            True, True, True)
        keys = (QuotaKey("openrouter", "shared", "rpm"),
                QuotaKey("openrouter", "shared", "rpd"))
        self.contract = FreeRouteContract(
            replace(ROUTE, provider="openrouter", model=wire.MODEL), keys, True, True)
        self.windows = (QuotaWindow(keys[0], 20, 10, NOW, NOW + timedelta(seconds=30)),
                        QuotaWindow(keys[1], 50, 49, NOW, NOW + timedelta(hours=4)))

    def prepare(self, **kw):
        args = dict(catalog=self.catalog, catalog_at=NOW, now=NOW, endpoint=self.endpoint,
                    contract=self.contract, windows=self.windows)
        args.update(kw)
        return self.wire.prepare_fixture(**args)

    def good(self):
        return {"id": "PRIVATE_ID_NOT_FOR_OUTPUT", "model": self.wire.MODEL,
                "provider": self.wire.RESPONSE_PROVIDER, "choices": [{"index": 0,
                "finish_reason": "stop", "message": {"role": "assistant", "content": "OK"}}],
                "usage": {"prompt_tokens": 15, "completion_tokens": 1, "total_tokens": 16, "cost": 0}}

    def inspect(self, data=None, **kw):
        preview = self.prepare()
        args = dict(request_url=self.wire.URL, request_body=preview.body, status=200,
                    response_url=self.wire.URL, raw=json.dumps(self.good() if data is None else data).encode(),
                    latency_s=0.25)
        args.update(kw)
        result = self.wire.inspect_fixture_response(preview, **args)
        self.assertFalse(result["dispatch_allowed"])
        self.assertEqual(result["status"], "HOLD")
        self.assertNotIn("PRIVATE_ID_NOT_FOR_OUTPUT", json.dumps(result))
        return result

    def test_exact_closed_request_and_response(self):
        preview = self.prepare()
        self.assertFalse(preview.dispatch_allowed)
        self.assertEqual(preview.reason, "fixture_candidate_only")
        b = json.loads(preview.body)
        self.assertEqual(b["model"], self.wire.MODEL)
        self.assertEqual(b["provider"]["max_price"], dict.fromkeys(("prompt","completion","request","image"),0))
        self.assertFalse(b["provider"]["allow_fallbacks"])
        self.assertTrue(b["provider"]["require_parameters"])
        self.assertTrue(b["provider"]["zdr"])
        self.assertEqual(b["provider"]["only"], [self.wire.ENDPOINT_SLUG])
        self.assertFalse({"models","tools","plugins","user","reasoning"}.intersection(b))
        self.assertTrue(self.inspect()["fixture_pass"])

    def test_two_wire_fixtures_share_quota_without_dispatch(self):
        for axis in (0, 1):
            for remaining in (0, 1, 2):
                windows = tuple(replace(w, remaining=remaining) if i == axis else w
                                for i, w in enumerate(self.windows))
                previews = self.wire.prepare_two_fixtures(
                    self.catalog, catalog_at=NOW, now=NOW, endpoint=self.endpoint,
                    contract=self.contract, windows=windows)
                self.assertEqual(len(previews), 2)
                self.assertEqual(sum(p.body is not None for p in previews), remaining)
                self.assertTrue(all(p.status == "HOLD" and not p.dispatch_allowed for p in previews))
                if remaining == 1:
                    # Individual previews would otherwise both see the same unit.
                    self.assertIsNotNone(self.prepare(windows=windows).body)
                    self.assertEqual(previews[1].reason, "batch_quota_or_identity_unproven")

    def test_two_wire_fixtures_keep_response_failures_independent(self):
        previews = self.wire.prepare_two_fixtures(
            self.catalog, catalog_at=NOW, now=NOW, endpoint=self.endpoint,
            contract=self.contract, windows=self.windows)
        def result(preview, status, data, response_url=None):
            return self.wire.inspect_fixture_response(
                preview, request_url=self.wire.URL, request_body=preview.body,
                status=status, response_url=response_url or self.wire.URL,
                raw=json.dumps(data).encode())
        first = result(previews[0], 200, self.good())
        self.assertTrue(first["fixture_pass"])
        for status, data, url, reason in (
                (429, self.good(), None, "rate_limited"),
                (402, self.good(), None, "payment_required"),
                (302, self.good(), "https://example.invalid", "redirect_or_endpoint_mismatch"),
                (200, dict(self.good(), model="another:model"), None, "response_identity_mismatch"),
                (200, dict(self.good(), usage=dict(self.good()["usage"], cost=1)), None, "nonzero_cost")):
            second = result(previews[1], status, data, url)
            self.assertFalse(second["fixture_pass"])
            self.assertFalse(second["dispatch_allowed"])
            self.assertEqual(second["reason"], reason)
        self.assertFalse(first["dispatch_allowed"])

    def test_price_and_endpoint_unknown_holds(self):
        for bad in (replace(self.endpoint, price_axes={"prompt":"0","completion":"0"}),
                    replace(self.endpoint, price_axes={**self.endpoint.price_axes,"request":"1"}),
                    replace(self.endpoint, price_axes={**self.endpoint.price_axes,"cache_extra":"0"}),
                    replace(self.endpoint, conditional_pricing_absent=False),
                    replace(self.endpoint, addons_disabled=False),
                    replace(self.endpoint, max_tokens_supported=False),
                    replace(self.endpoint, endpoint_slug="paid"),
                    replace(self.endpoint, observed_at=NOW-timedelta(minutes=6))):
            self.assertIsNone(self.prepare(endpoint=bad).body)

    def test_quota_catalog_and_policy_hold(self):
        for args in ({"windows": ()}, {"windows": (replace(self.windows[0],remaining=0),self.windows[1])},
                     {"contract":replace(self.contract,coverage_complete=False)},
                     {"contract":replace(self.contract,policy_eligible=False)},
                     {"contract":replace(self.contract,required_windows=(self.contract.required_windows[1],)),
                      "windows":(self.windows[1],)},
                     {"catalog_at":NOW-timedelta(minutes=6)}, {"catalog":b"{}"},
                     {"contract":replace(self.contract,route=replace(self.contract.route,model="other:free"))}):
            self.assertIsNone(self.prepare(**args).body)

    def test_tampered_body_and_origin_rejected(self):
        preview = self.prepare()
        for key,value in (("model","openrouter/auto"),("models",["paid/model"]),
                          ("messages",[{"role":"user","content":"PRIVATE_ID_NOT_FOR_OUTPUT"}]),
                          ("plugins",[{"id":"web"}]),("stream",True)):
            body=json.loads(preview.body); body[key]=value
            self.assertEqual(self.inspect(request_body=json.dumps(body).encode())["reason"],
                             "request_contract_rejected")
        self.assertEqual(self.inspect(request_url="https://evil.invalid")["reason"],"request_contract_rejected")
        self.assertFalse(self.wire.validate_fixture_request(preview,method="GET",url=self.wire.URL,body=preview.body))
        self.assertEqual(self.inspect(response_url="https://evil.invalid")["reason"],"redirect_or_endpoint_mismatch")

    def test_http_and_provider_errors_no_retry(self):
        for status,reason in ((302,"redirect_or_endpoint_mismatch"),(401,"authentication_rejected"),
                              (402,"payment_required"),(403,"permission_rejected"),(429,"rate_limited"),
                              (503,"http_rejected")):
            r=self.inspect(status=status)
            self.assertEqual(r["reason"],reason)
            self.assertIsNone(r["cost_credits"])
            self.assertFalse(r["fixture_pass"])
        d=self.good();d["error"]={"message":"PRIVATE_ID_NOT_FOR_OUTPUT"}
        self.assertEqual(self.inspect(d)["reason"],"provider_error")

    def test_identity_and_finish_reason(self):
        for field in ("model","provider"):
            for value in (None,"PRIVATE_ID_NOT_FOR_OUTPUT"):
                d=self.good();d[field]=value
                self.assertEqual(self.inspect(d)["reason"],"response_identity_mismatch")
        for reason in ("length","tool_calls","content_filter"):
            d=self.good();d["choices"][0]["finish_reason"]=reason
            self.assertEqual(self.inspect(d)["reason"],"incomplete_or_unsupported_finish")
        d=self.good();d["choices"][0]["message"]["content"]="PRIVATE_ID_NOT_FOR_OUTPUT"
        self.assertEqual(self.inspect(d)["reason"],"synthetic_answer_mismatch")
        d=self.good();d["choices"][0]["message"]["tool_calls"]=[]
        self.assertEqual(self.inspect(d)["reason"],"unsupported_message")

    def test_usage_null_nonzero_and_over_budget(self):
        d=self.good();del d["usage"]
        r=self.inspect(d);self.assertEqual(r["reason"],"usage_missing")
        self.assertIsNone(r["total_tokens"]);self.assertIsNone(r["cost_credits"])
        for cost,reason in ((None,"cost_unknown"),("0","cost_unknown"),(True,"cost_unknown"),
                            (0.0001,"nonzero_cost")):
            d=self.good();d["usage"]["cost"]=cost
            self.assertEqual(self.inspect(d)["reason"],reason)
        d=self.good();d["usage"]["total_tokens"]=50
        self.assertEqual(self.inspect(d)["reason"],"usage_invalid")
        d=self.good();d["usage"].update(completion_tokens=9,total_tokens=24)
        self.assertEqual(self.inspect(d)["reason"],"token_bound_exceeded")

    def test_malformed_and_oversized_receipts(self):
        for raw in (b"[]",b"not json",b'{"model":"a","model":"b"}',
                    b'{"x":NaN}',b" "*(self.wire.MAX_BODY+1)):
            self.assertEqual(self.inspect(raw=raw)["reason"],"malformed_response")
        self.assertIsNone(self.inspect(latency_s=float("inf"))["latency_s"])


class CloudPreflightTests(unittest.TestCase):
    def setUp(self):
        wire_fixture = WireFixtureTests()
        wire_fixture.setUp()
        endpoint_fixture = EndpointMetadataTests()
        endpoint_fixture.setUp()
        self.wire = wire_fixture.wire
        self.catalog = wire_fixture.catalog
        self.endpoint = endpoint_fixture.payload()
        self.account = ProviderQuotaReceiptTests().router_payload()

    def project(self, **kw):
        args = dict(catalog=self.catalog, catalog_at=NOW,
                    endpoint=json.dumps(self.endpoint).encode(), endpoint_at=NOW,
                    account_provider="openrouter", account=json.dumps(self.account).encode(),
                    account_at=NOW, now=NOW)
        args.update(kw)
        result = self.wire.project_cloud_preflight(**args)
        self.assertEqual(result["status"], "HOLD")
        self.assertFalse(result["dispatch_allowed"])
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(result["missing_prerequisites"], sorted(set(result["missing_prerequisites"])))
        self.assertNotIn("SECRET_NOT_FOR_OUTPUT", json.dumps(result))
        self.assertNotIn("PRIVATE_NOT_FOR_OUTPUT", json.dumps(result))
        return result

    def test_partial_observations_and_unresolved_scope_stay_hold(self):
        result = self.project()
        for field in ("catalog_exact_candidate", "endpoint_exact_fresh", "account_observation_fresh", "quota_rpd_positive_counter"):
            self.assertTrue(result[field])
        for field in ("endpoint_all_listed_prices_zero", "endpoint_request_limits"):
            self.assertFalse(result[field])
            self.assertIn(field, result["missing_prerequisites"])
        required = {"account_credential_scope", "account_privacy", "account_addons_disabled",
                    "free_entitlement", "conditional_pricing_absent", "quota_pool_binding", "quota_rpm_remaining",
                    "quota_rpm_reset", "quota_rpd_reset", "trusted_admission", "probe_authorization", "verified_egress"}
        self.assertTrue(required.issubset(result["missing_prerequisites"]))
        row = self.endpoint["data"]["endpoints"][0]
        row["pricing"] = dict.fromkeys(self.wire._PRICE_AXES, "0")
        row["max_prompt_tokens"] = 128
        result = self.project()
        self.assertTrue(result["endpoint_all_listed_prices_zero"])
        self.assertTrue(result["endpoint_request_limits"])
        self.assertEqual(set(result["missing_prerequisites"]), required)
        self.account["data"].update(reset_at=NOW.isoformat(), coverage_complete=True, scope="untrusted-assertion")
        self.assertEqual(self.project()["missing_prerequisites"], result["missing_prerequisites"])

    def test_fresh_catalog_and_endpoint_cannot_replace_stale_account(self):
        row = self.endpoint["data"]["endpoints"][0]
        row["pricing"] = dict.fromkeys(self.wire._PRICE_AXES, "0")
        row["max_prompt_tokens"] = 128
        # A fresh-looking, bounded free catalog and complete endpoint cannot
        # replace the account proof; exact missing bits remain attributable.
        result = self.project(account_at=NOW-timedelta(minutes=6))
        self.assertTrue(result["catalog_exact_candidate"])
        self.assertTrue(result["endpoint_exact_fresh"])
        self.assertTrue(result["endpoint_all_listed_prices_zero"])
        self.assertTrue(result["endpoint_request_limits"])
        self.assertFalse(result["account_observation_fresh"])
        self.assertFalse(result["quota_rpd_positive_counter"])
        self.assertTrue({"account_observation_fresh", "quota_rpd_positive_counter",
                         "quota_rpm_remaining", "quota_rpm_reset", "quota_rpd_reset",
                         "account_credential_scope", "quota_pool_binding",
                         "trusted_admission"}.issubset(result["missing_prerequisites"]))

    def test_mismatched_malformed_and_stale_observations(self):
        stale = NOW - timedelta(minutes=6)
        future = NOW + timedelta(seconds=1)
        for stamp in (stale, future):
            result = self.project(catalog_at=stamp, endpoint_at=stamp, account_at=stamp)
            self.assertTrue({"catalog_exact_candidate", "endpoint_exact_fresh", "account_observation_fresh", "quota_rpd_positive_counter"}.issubset(result["missing_prerequisites"]))
        result = self.project(catalog=b"{}", endpoint=b"{}", account=b"{}")
        self.assertFalse(result["catalog_exact_candidate"])
        self.assertFalse(result["endpoint_exact_fresh"])
        self.assertFalse(result["account_observation_fresh"])
        result = self.project(account_provider="pollinations-free")
        self.assertFalse(result["account_observation_fresh"])
        self.assertFalse(result["quota_rpd_positive_counter"])
        row = json.loads(self.catalog)["data"][0]
        for key, value in (("id", "wrong:model"), ("providerID", "groq"), ("package", "@opencode/ai/providers/openai-compatible")):
            self.assertFalse(self.project(catalog=json.dumps({"data":[dict(row, **{key:value})]}).encode())["catalog_exact_candidate"])
        self.endpoint["data"]["endpoints"][0]["provider_name"] = "wrong"
        self.assertFalse(self.project()["endpoint_exact_fresh"])
        self.account["data"]["free_model_daily_requests"] = {"limit":50,"used":50,"remaining":0}
        self.assertFalse(self.project()["quota_rpd_positive_counter"])


class CloudRegistryPresentationTests(unittest.TestCase):
    def test_normalized_registry_cannot_supply_actual_preflight_proof(self):
        from tools.ai_forge import provider_wire as wire
        stamp = NOW.astimezone(timezone(timedelta(hours=2))).isoformat()
        base = {"status": "HOLD", "dispatch_allowed": False, "observed_at": stamp}
        catalog = dict(base, schema_version=1, catalog_valid=True, trust="CALLER_SUPPLIED_UNVERIFIED", models=[
            {"provider": "openrouter", "model": wire.MODEL, "adapter": "openrouter", "active": True, "dispatch_allowed": False}])
        endpoint = dict(base, receipt_valid=True, trust="OBSERVATIONAL_ONLY", model=wire.MODEL,
                        endpoint_slug=wire.ENDPOINT_SLUG, source_url=wire.ENDPOINT_METADATA_URL)
        account = dict(base, schema_version=1, receipt_valid=True, trust="OBSERVATIONAL_ONLY", provider="openrouter", coverage_complete=False,
                       private="SECRET_NOT_FOR_OUTPUT")
        def present(**kw):
            args = dict(catalog_view=json.dumps(catalog).encode(), endpoint_view=json.dumps(endpoint).encode(),
                        account_views=json.dumps([account]).encode(), now=NOW)
            args.update(kw)
            result = wire.present_cloud_registry(**args)
            self.assertEqual(result["status"], "HOLD")
            self.assertFalse(result["dispatch_allowed"])
            self.assertFalse(result["coverage_complete"])
            self.assertNotIn("SECRET_NOT_FOR_OUTPUT", json.dumps(result))
            return result
        r = present()
        self.assertTrue(all(v["status"] == "RECENT_UNVERIFIED" for v in r["registry_receipts"].values()))
        self.assertIn("trusted_admission", r["missing_prerequisites"])
        self.assertIn("quota_rpm_remaining", r["missing_prerequisites"])
        self.assertFalse(r["catalog_exact_candidate"])
        optimistic = dict(account, windows=[{"axis": "rpm", "remaining": 10,
                                          "reset_at": (NOW+timedelta(seconds=30)).isoformat()},
                                         {"axis": "rpd", "remaining": 50,
                                          "reset_at": (NOW+timedelta(hours=1)).isoformat()}],
                          free_entitlement=True, account_credential_scope=True, quota_pool_binding=True,
                          trusted_admission=True, verified_egress=True, probe_authorization=True)
        endpoint_claim = dict(endpoint, listed_prices_all_zero=True, account_addons_disabled=True,
                              account_zdr_only=True, conditional_pricing_absent=True)
        self.assertEqual(present(account_views=json.dumps([optimistic]).encode(),
                                 endpoint_view=json.dumps(endpoint_claim).encode()), r)
        future = present(now=NOW-timedelta(seconds=1))
        self.assertTrue(all(v["status"] == "UNAVAILABLE_OR_INVALID"
                            for v in future["registry_receipts"].values()))
        stale = present(now=NOW+timedelta(minutes=6))
        self.assertTrue(all(v["status"] == "HISTORICAL_STALE" for v in stale["registry_receipts"].values()))
        self.assertEqual(stale["missing_prerequisites"], r["missing_prerequisites"])
        bad = present(account_views=json.dumps([account, account]).encode(), endpoint_view=b"bad",
                      catalog_view=json.dumps(dict(catalog, dispatch_allowed=True)).encode())
        self.assertTrue(all(v["status"] == "UNAVAILABLE_OR_INVALID" for v in bad["registry_receipts"].values()))
        unpinned = dict(catalog, models=[dict(catalog["models"][0], dispatch_allowed=True)])
        self.assertEqual(present(catalog_view=json.dumps(unpinned).encode())["registry_receipts"]["catalog"]["status"],
                         "UNAVAILABLE_OR_INVALID")
        unknown = present(catalog_view=json.dumps(dict(catalog, schema_version=True)).encode(),
                          account_views=json.dumps([dict(account, schema_version=2)]).encode())
        self.assertEqual(unknown["registry_receipts"]["catalog"]["status"], "UNAVAILABLE_OR_INVALID")
        self.assertEqual(unknown["registry_receipts"]["account"]["status"], "UNAVAILABLE_OR_INVALID")


class EndpointMetadataTests(unittest.TestCase):
    def setUp(self):
        from tools.ai_forge import provider_wire as wire
        self.wire = wire

    def payload(self):
        return {"data":{"id":self.wire.MODEL,"endpoints":[{
            "tag":self.wire.ENDPOINT_SLUG,"model_id":self.wire.MODEL,
            "provider_name":self.wire.RESPONSE_PROVIDER,
            "pricing":{"prompt":"0","completion":"0","discount":0},
            "context_length":262144,"max_prompt_tokens":None,"max_completion_tokens":32768,
            "supported_parameters":["max_tokens"],"private":"PRIVATE_NOT_FOR_OUTPUT"}]}}

    def project(self,d=None,**kw):
        raw=kw.get("raw",json.dumps(self.payload() if d is None else d).encode())
        r=self.wire.project_endpoint_metadata(raw,observed_at=kw.get("stamp",NOW),now=NOW)
        self.assertFalse(r["dispatch_allowed"])
        self.assertEqual(r["status"],"HOLD")
        self.assertNotIn("PRIVATE_NOT_FOR_OUTPUT",json.dumps(r))
        return r

    def test_public_zero_prices_not_proof(self):
        r=self.project()
        self.assertTrue(r["receipt_valid"])
        self.assertTrue(r["listed_prices_all_zero"])
        self.assertTrue(r["max_tokens_supported"])
        self.assertIsNone(r["reported_prices"]["request"])
        self.assertIsNone(r["reported_prices"]["internal_reasoning"])
        self.assertIsNone(r["max_prompt_tokens"])
        self.assertFalse(r["quota_coverage_complete"])
        self.assertIsNone(r["account_zdr_only"])

    def test_wrong_and_duplicate_bindings_hold(self):
        d=self.payload();d["data"]["id"]="other"
        self.assertEqual(self.project(d)["reason"],"metadata_model_mismatch")
        d=self.payload();d["data"]["endpoints"]*=2
        self.assertEqual(self.project(d)["reason"],"endpoint_binding_missing_or_ambiguous")
        d=self.payload();d["data"]["endpoints"][0]["provider_name"]="other"
        self.assertFalse(self.project(d)["receipt_valid"])

    def test_nonzero_unmapped_and_missing_prices(self):
        d=self.payload();d["data"]["endpoints"][0]["pricing"]["request"]="0.01"
        self.assertEqual(self.project(d)["reason"],"nonzero_listed_price")
        d=self.payload();d["data"]["endpoints"][0]["pricing"]["future_charge"]="0"
        self.assertEqual(self.project(d)["reason"],"unmapped_price_dimensions")
        self.assertIsNone(self.project(d)["listed_prices_all_zero"])
        d=self.payload();del d["data"]["endpoints"][0]["pricing"]["prompt"]
        self.assertFalse(self.project(d)["receipt_valid"])

    def test_stale_malformed_and_oversized(self):
        self.assertEqual(self.project(stamp=NOW-timedelta(minutes=6))["reason"],"stale_endpoint_metadata")
        for raw in (b"[]",b"not json",b'{"data":{},"data":{}}',b" "*(self.wire.MAX_BODY+1)):
            self.assertFalse(self.project(raw=raw)["receipt_valid"])


class OpenCodeOAuthPreflightTests(unittest.TestCase):
    def setUp(self):
        from tools.ai_forge import provider_wire as wire
        self.wire = wire
        self.scope = "a" * 64
        row = dict(CatalogContractTests().row(), providerID="openai", id=wire.OAUTH_PILOT_MODEL,
                   package="@opencode/ai/providers/openai/responses", variants=[{"id": "low"}])
        self.catalog = json.dumps({"data": [row]}).encode()
        self.data = {"provider": "openai", "app": "opencode", "auth_mode": "chatgpt_oauth",
                     "scope": self.scope, "model": wire.OAUTH_PILOT_MODEL, "effort": "low",
                     "service_tier": "standard", "purpose": "synthetic_smoke_only",
                     "credential_expires_at": (NOW + timedelta(hours=1)).isoformat(),
                     "app_credits_enabled": False, "automatic_credit_purchase": False,
                     "synthetic_only": True, "windows": [
                         {"scope": key, "window": "weekly", "unit": "tokens", "remaining": 256,
                          "limit": 1024, "reset_at": (NOW + timedelta(days=1)).isoformat()}
                         for key in ("plan", "app")]}

    def project(self, **kw):
        args = dict(catalog=self.catalog, catalog_at=NOW, catalog_scope=self.scope,
                    usage=json.dumps(self.data).encode(), usage_at=NOW, now=NOW)
        args.update(kw)
        result = self.wire.project_opencode_oauth_preflight(**args)
        self.assertEqual(result["status"], "HOLD")
        self.assertFalse(result["dispatch_allowed"])
        self.assertTrue(result["missing_prerequisites"])
        self.assertNotIn(self.scope, json.dumps(result))
        self.assertNotIn("body", result)
        return result

    def test_exact_fresh_observations_never_authorize(self):
        result = self.project()
        self.assertEqual(result["reason"], "observations_match_only")
        self.assertTrue(result["catalog_contract_match"])
        self.assertTrue(result["window_bounds_match"])
        self.assertTrue(result["credential_expiration_reported_valid"])
        self.assertIs(result["coverage_complete"], False)
        for key in ("credential_expiration_verified", "account_scope_verified", "model_entitlement_verified",
                    "quota_allowance_verified", "credit_policy_verified", "provider_privacy_verified",
                    "native_transport_verified", "trusted_admission_verified", "purpose_bound_egress_verified",
                    "exact_request_authorized"):
            self.assertIs(result[key], False)
        self.assertEqual(result["trust"], "CALLER_SUPPLIED_UNVERIFIED")
        self.assertEqual(self.project(catalog_at=NOW-timedelta(minutes=6))["reason"],
                         "catalog_contract_unproven")
        self.assertEqual(self.project(usage_at=NOW-timedelta(minutes=6))["reason"],
                         "stale_or_invalid_usage")

    def test_exact_account_binding_and_data_scope(self):
        self.assertEqual(self.project(catalog_scope="b"*64)["reason"], "account_scope_mismatch")
        for key in ("app_credits_enabled", "automatic_credit_purchase"):
            data = dict(self.data, **{key: True})
            self.assertEqual(self.project(usage=json.dumps(data).encode())["reason"],
                             "credit_controls_unproven")
        self.assertEqual(self.project(usage=json.dumps(dict(self.data, synthetic_only=False)).encode())
                         ["reason"], "synthetic_scope_unproven")
        for key, value in (("app", "other"), ("auth_mode", "api_key"), ("effort", "high"),
                           ("model", self.wire.OAUTH_PILOT_MODEL+"-fast")):
            self.assertEqual(self.project(usage=json.dumps(dict(self.data, **{key: value})).encode())
                             ["reason"], "route_scope_mismatch")

    def test_window_specific_horizons_and_undefined_durations(self):
        import copy
        for window, days in (("daily", 1), ("weekly", 7), ("monthly", 32)):
            data = copy.deepcopy(self.data)
            data["windows"][0].update(window=window,
                reset_at=(NOW + timedelta(days=days, seconds=1)).isoformat())
            self.assertEqual(self.project(usage=json.dumps(data).encode())["reason"],
                             "window_reset_unproven")
            data["windows"][0]["reset_at"] = (NOW + timedelta(days=days)).isoformat()
            self.assertTrue(self.project(usage=json.dumps(data).encode())["window_bounds_match"])
        for window in ("session", "rolling"):
            data = copy.deepcopy(self.data)
            data["windows"][0]["window"] = window
            result = self.project(usage=json.dumps(data).encode())
            self.assertTrue(result["observation_shape_valid"])
            self.assertFalse(result["window_bounds_match"])
            self.assertEqual(result["reason"], "window_bounds_unproven")

    def test_no_summed_or_invented_quota_windows(self):
        import copy
        data = copy.deepcopy(self.data)
        data["windows"][0]["remaining"] = 255
        data["windows"][1]["remaining"] = 1000
        self.assertEqual(self.project(usage=json.dumps(data).encode())["reason"], "window_bounds_unproven")
        data = copy.deepcopy(self.data)
        data["windows"][0]["reset_at"] = NOW.isoformat()
        self.assertEqual(self.project(usage=json.dumps(data).encode())["reason"], "window_reset_unproven")
        for change in ({"unit": "percent"}, {"remaining": True}, {"remaining": None}, {"scope": "unknown"}):
            data = copy.deepcopy(self.data)
            data["windows"][0].update(change)
            self.assertFalse(self.project(usage=json.dumps(data).encode())["observation_shape_valid"])
        data = copy.deepcopy(self.data)
        data["windows"][1] = data["windows"][0]
        self.assertFalse(self.project(usage=json.dumps(data).encode())["window_bounds_match"])
        for raw in (b"{}", b" "*8193, b'{"a":1,"a":2}', b'{"a":NaN}'):
            self.assertFalse(self.project(usage=raw)["observation_shape_valid"])


    def test_expiration_independent_of_quota_and_scope(self):
        for value in (None, NOW.isoformat(), (NOW - timedelta(seconds=1)).isoformat()):
            result = self.project(usage=json.dumps(dict(self.data, credential_expires_at=value)).encode())
            self.assertEqual(result["reason"], "credential_expiration_unproven")
            self.assertTrue(result["window_bounds_match"])
            self.assertFalse(result["credential_expiration_reported_valid"])
        for value in (True, "invalid", "2026-12-29T17:00:00", 1):
            result = self.project(usage=json.dumps(dict(self.data, credential_expires_at=value)).encode())
            self.assertFalse(result["credential_expiration_reported_valid"])
            self.assertFalse(result["observation_shape_valid"])

    def test_exact_tier_purpose_and_nonzero_scope(self):
        for key, value in (("service_tier", "fast"), ("service_tier", "auto"),
                           ("purpose", "repository_code"), ("purpose", None)):
            self.assertEqual(self.project(usage=json.dumps(dict(self.data, **{key: value})).encode())
                             ["reason"], "route_scope_mismatch")
        data = dict(self.data, scope="0"*64)
        self.assertEqual(self.project(usage=json.dumps(data).encode(), catalog_scope="0"*64)
                         ["reason"], "account_scope_mismatch")

    def test_synthetic_declaration_is_not_privacy_or_transport_proof(self):
        result = self.project()
        self.assertIs(result["synthetic_scope_reported"], True)
        self.assertIs(result["provider_privacy_verified"], False)
        self.assertIs(result["native_transport_verified"], False)
        self.assertIs(result["exact_request_authorized"], False)
        for key in ("provider_privacy_verified", "trusted_admission_verified",
                    "exact_request_authorized", "credential_expiration_verified"):
            data = dict(self.data, **{key: True})
            self.assertFalse(self.project(usage=json.dumps(data).encode())["observation_shape_valid"])

if __name__ == "__main__":
    unittest.main()
