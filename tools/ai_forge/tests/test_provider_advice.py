"""Deterministic, fixture-only provider advice regression checks."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import unittest
import json

from tools.ai_forge.provider_advice import (PoolObservation, RouteObservation, advise, project_snapshot,
    project_catalog, advise_catalog_request, RequestRequirements)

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



if __name__ == "__main__":
    unittest.main()
