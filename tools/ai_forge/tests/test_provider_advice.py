"""Deterministic, fixture-only provider advice regression checks."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import unittest
import json
from unittest.mock import patch, Mock
from tools.ai_forge.provider_quota import collect_account, project_account, project_groq_headers, _get_account

from tools.ai_forge.provider_advice import (PoolObservation, RouteObservation, advise, project_snapshot,
    project_catalog, advise_catalog_request, RequestRequirements, QuotaKey, QuotaWindow,
    FreeRouteContract, LocalRouteHint, advise_multi_quota, plan_free_first)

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

    def plan(self, free=None, local=None, windows=None, requests=None, raw=None):
        result = plan_free_first(self.raw if raw is None else raw, observed_at=NOW, now=NOW,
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
        self.assertEqual(self.plan(free=(), raw=b"invalid")[0].kind, "hold")
        self.assertEqual(self.plan(free=(), requests=(RequestRequirements(300,100,structured_output=True),))[0].kind, "hold")
        self.assertEqual(self.plan(windows=self.windows+self.windows[:1])[0].reason, "invalid_quota_inventory")
        self.assertEqual(self.plan(requests=(self.requirements,)*65)[0].reason, "invalid_plan")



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
        with patch.dict("os.environ", {"OPENROUTER_API_KEY":"fixture-only-key"}, clear=True):
            self.assertEqual(collect_account("openrouter",transport=transport)["reason"], "manual_read_only_opt_in_required")
            transport.assert_not_called()
            view = collect_account("openrouter",allow_read_only=True,transport=transport)
            self.assertTrue(view["receipt_valid"])
            transport.assert_called_once_with("openrouter.ai","/api/v1/key","fixture-only-key")
            self.assertNotIn("fixture-only-key", json.dumps(view))
            self.assertEqual(collect_account("https://other.invalid",allow_read_only=True,transport=transport)["provider"],"unknown")
        with patch.dict("os.environ", {},clear=True):
            self.assertEqual(collect_account("openrouter",allow_read_only=True,transport=transport)["reason"],"credential_missing_or_invalid")

    def test_rejections_do_not_follow_redirect_or_expose_errors(self):
        with patch.dict("os.environ", {"OPENROUTER_API_KEY":"fixture-only-key"},clear=True):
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


if __name__ == "__main__":
    unittest.main()
