"""Deterministic, fixture-only provider advice regression checks."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import unittest

from tools.ai_forge.provider_advice import PoolObservation, RouteObservation, advise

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


if __name__ == "__main__":
    unittest.main()
