"""Offline two-lane conflict and quota simulations with real pinned Git fixtures."""
import copy
import json
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from scripts import test_eaa_task_manifest
from scripts.eaa_lanes import LaneBudget, simulate_lanes
from tools.ai_forge.provider_advice import FreeRouteContract, QuotaKey, QuotaWindow, RouteObservation


class LaneTests(unittest.TestCase):
    def setUp(self):
        fixture = test_eaa_task_manifest.ManifestTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture = fixture
        self.manifest = copy.deepcopy(fixture.manifest)
        self.manifest["tasks"][0]["depends_on"] = []
        self.now = datetime(2026, 12, 29, tzinfo=timezone.utc)
        self.keys = (QuotaKey("openrouter", "shared", "rpm"),
                     QuotaKey("openrouter", "shared", "tpm"),
                     QuotaKey("openrouter", "shared", "rpd"))
        self.route = RouteObservation("openrouter", "fixture/model:free", "shared", self.now,
                                      "ready", None, True, True, True)
        self.free = (FreeRouteContract(self.route, self.keys, True, True),)
        self.windows = (QuotaWindow(self.keys[0], 2, 2, self.now, self.now + timedelta(seconds=30)),
                        QuotaWindow(self.keys[1], 8192, 8192, self.now, self.now + timedelta(seconds=30)),
                        QuotaWindow(self.keys[2], 50, 50, self.now, self.now + timedelta(hours=4)))
        self.catalog = json.dumps({"data": [{
            "providerID": "openrouter", "id": self.route.model,
            "package": "@opencode/ai/providers/openrouter", "type": "chat",
            "status": "active", "enabled": True,
            "capabilities": {"input": ["text"], "output": ["text"], "tools": True},
            "limit": {"context": 8192, "input": 6144, "output": 2048},
        }]}).encode()
        self.budgets = (LaneBudget("a", 1536, 2048), LaneBudget("b", 1536, 2048))

    def run_plan(self, **kw):
        args = dict(catalog=self.catalog, observed_at=self.now, now=self.now,
                    free=self.free, windows=self.windows)
        args.update(kw)
        return simulate_lanes(self.fixture.cto, self.manifest, self.budgets, **args)

    def test_two_independent_lanes_distinct_slots_no_authority(self):
        result = self.run_plan()
        self.assertEqual([r["status"] for r in result["lanes"]], ["SHADOW_CANDIDATE"] * 2)
        self.assertEqual(len({r["worktree_slot"] for r in result["lanes"]}), 2)
        self.assertEqual(len({tuple(r["allowed_files"]) for r in result["lanes"]}), 2)
        for key in ("dispatch_allowed", "worktrees_created", "credentials_isolated", "quota_reserved"):
            self.assertFalse(result[key])
        self.assertEqual(result["decision"], "HOLD")
        self.assertTrue(result["integrator_required"])
        self.assertEqual(result, self.run_plan())

    def test_shared_quota_consumed_once_for_both_lanes(self):
        for windows in ((replace(self.windows[0], remaining=1), *self.windows[1:]),
                        (self.windows[0], replace(self.windows[1], remaining=3584), self.windows[2]),
                        (*self.windows[:2], replace(self.windows[2], remaining=1))):
            with self.subTest(windows=windows):
                result = self.run_plan(windows=windows)
                self.assertEqual([r["status"] for r in result["lanes"]], ["SHADOW_CANDIDATE", "HOLD"])
                self.assertIsNone(result["lanes"][1]["provider"])
                self.assertFalse(result["quota_reserved"])

    def test_daily_counter_alone_cannot_qualify_openrouter_lanes(self):
        partial = replace(self.free[0], required_windows=(self.keys[2],))
        result = self.run_plan(free=(partial,), windows=(self.windows[2],))
        self.assertTrue(all(r["status"] == "HOLD" for r in result["lanes"]))
        self.assertFalse(result["quota_reserved"])
        self.assertFalse(result["dispatch_allowed"])

    def test_stale_missing_quota_or_paid_fallback_holds(self):
        for kwargs in ({"windows": self.windows[:1]},
                       {"windows": (replace(self.windows[0], observed_at=self.now-timedelta(seconds=16)),
                                    self.windows[1], self.windows[2])},
                       {"free": (replace(self.free[0], route=replace(self.route, paid_fallback_disabled=False)),)},
                       {"catalog": b"{}"},
                       {"catalog": self.catalog.replace(b'"tools": true', b'"tools": false')}):
            with self.subTest(kwargs=kwargs):
                result = self.run_plan(**kwargs)
                self.assertTrue(all(r["status"] == "HOLD" for r in result["lanes"]))

    def test_dependency_waits_and_unknown_budget_holds(self):
        self.manifest["tasks"][0]["depends_on"] = ["a"]
        result = self.run_plan()
        self.assertEqual(result["lanes"][1]["reason"], "dependency_requires_new_integrated_revision")
        self.budgets = (LaneBudget("a", True, 2048), self.budgets[1])
        result = self.run_plan()
        self.assertEqual(result["lanes"][0]["reason"], "missing_or_invalid_explicit_budget")

    def test_overlap_stale_revision_or_duplicate_budget_rejected(self):
        fixture = self.fixture
        self.budgets = (self.budgets[0], self.budgets[0])
        with self.assertRaises(ValueError):
            self.run_plan()
        self.budgets = (LaneBudget("a", 1536, 2048), LaneBudget("b", 1536, 2048))
        fixture.rows[1]["target_files"] = fixture.rows[0]["target_files"]
        fixture.commit()
        with self.assertRaises(ValueError):
            self.run_plan()
        self.manifest["revision"] = fixture.rev
        with self.assertRaises(ValueError):
            self.run_plan()

    def test_two_lane_limit_and_no_worktree_creation(self):
        fixture = self.fixture
        row = dict(fixture.rows[0], id="c", target_files=["scripts/c.py"])
        fixture.rows.append(row)
        (fixture.root / "scripts/c.py").write_bytes((fixture.root / "scripts/a.py").read_bytes())
        fixture.commit()
        self.manifest["revision"] = fixture.rev
        self.manifest["tasks"].append({"ticket_id":"c","required_symbols":["work"],"depends_on":[],"evidence_ids":[]})
        self.budgets += (LaneBudget("c", 1536, 2048),)
        result = self.run_plan()
        self.assertEqual(result["lanes"][2]["reason"], "two_lane_limit")
        self.assertEqual(fixture.git("worktree", "list", "--porcelain").count("worktree "), 1)
