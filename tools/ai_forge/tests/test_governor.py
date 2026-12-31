from scripts.ci_test_env import patched_environment
import json
import io
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from tools.ai_forge.backends import _lease_file_is_stale
from tools.ai_forge.governor import ShadowGovernor, Snapshot, Workload, cli_main, live_snapshot, linux_memory, observed_resource_shortfalls


class GovernorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "governor.db"
        self.gov = ShadowGovernor(self.db)
        self.job = Workload("model", "q4", "runtime1", 4096, "cline", "coding", "cold", 100, 50)
        self.snapshot = Snapshot(100, 10000, 3000, 4000, 4000, "internal", True)

    def test_shadow_fit_and_policy_limits(self):
        result = self.gov.recommend(self.job, self.snapshot, now=101)
        self.assertEqual(result["recommendation"], "WOULD_FIT")
        self.assertFalse(result["authorizes_dispatch"])
        for snap in (replace(self.snapshot, ram_used_mib=13400),
                     replace(self.snapshot, ram_available_mib=10),
                     replace(self.snapshot, commit_headroom_mib=10),
                     replace(self.snapshot, vram_used_mib=4750, display="external")):
            self.assertEqual(self.gov.recommend(self.job, snap, now=101)["recommendation"], "HOLD")

    def test_pilot_shortfall_is_exact_and_non_authorizing(self):
        snapshot = Snapshot(100, 11028.47265625, 4993.2265625, 17122.26, 778, "external", False)
        result = observed_resource_shortfalls(snapshot, ram_mib=2816, vram_mib=0, now=101)
        self.assertEqual(result["shortfalls_mib"], {
            "ram_policy_mib": 345, "ram_available_mib": 0,
            "commit_headroom_mib": 0, "vram_policy_mib": 0})
        self.assertFalse(result["observed_budget_fit"])
        self.assertFalse(result["active_jobs_known"])
        self.assertFalse(result["authorizes_dispatch"])

    def test_shortfalls_keep_physical_commit_and_vram_separate(self):
        snapshot = Snapshot(100, 13499, 60, 25, 4799, "external", True)
        result = observed_resource_shortfalls(snapshot, ram_mib=100, vram_mib=50, now=105)
        self.assertEqual(result["shortfalls_mib"], {
            "ram_policy_mib": 99, "ram_available_mib": 40,
            "commit_headroom_mib": 75, "vram_policy_mib": 49})
        self.assertFalse(result["observed_budget_fit"])
        self.assertFalse(result["authorizes_dispatch"])

    def test_shortfall_unknown_stale_and_boundary(self):
        for now in (99, 105.001, float("nan")):
            result = observed_resource_shortfalls(self.snapshot, ram_mib=100, vram_mib=50, now=now)
            self.assertTrue(all(v is None for v in result["shortfalls_mib"].values()))
            self.assertIsNone(result["observed_budget_fit"])
        for snapshot in (replace(self.snapshot, display=[]), replace(self.snapshot, vram_used_mib=None)):
            result = observed_resource_shortfalls(snapshot, ram_mib=100, vram_mib=0, now=101)
            self.assertIsNone(result["shortfalls_mib"]["vram_policy_mib"])
            self.assertIsNone(result["observed_budget_fit"])
        snapshot = Snapshot(100, 13400, 100, 100, 4800, "external", False)
        result = observed_resource_shortfalls(snapshot, ram_mib=100, vram_mib=0, now=105)
        self.assertTrue(result["observed_budget_fit"])
        self.assertFalse(result["authorizes_dispatch"])

    def test_budget_observation_persisted_without_changing_hold(self):
        result = self.gov.recommend(self.job, replace(self.snapshot, active_jobs_known=False), now=101)
        self.assertTrue(result["budget_observation"]["observed_budget_fit"])
        self.assertEqual(result["recommendation"], "HOLD")
        self.assertFalse(result["authorizes_dispatch"])
        with closing(sqlite3.connect(self.db)) as db:
            stored = json.loads(db.execute("SELECT result_json FROM governor_predictions").fetchone()[0])
        self.assertEqual(stored["budget_observation"], result["budget_observation"])

    def test_missing_stale_and_invalid_are_hold(self):
        for snap in (replace(self.snapshot, vram_used_mib=None),
                     replace(self.snapshot, ram_used_mib=float("nan")),
                     replace(self.snapshot, display=None),
                     replace(self.snapshot, active_jobs_known=False),
                     replace(self.snapshot, captured_at=90),
                     replace(self.snapshot, captured_at=102)):
            self.assertEqual(self.gov.recommend(self.job, snap, now=101)["recommendation"], "HOLD")
        result = self.gov.recommend(self.job, replace(self.snapshot, display=None, ram_used_mib=13500), now=101)
        self.assertIn("host RAM ceiling", result["reasons"])

    def test_unrepresentable_numbers_fail_closed(self):
        for invalid in (10**1000, -(10**1000), 2**63, 1e308):
            with self.subTest(invalid_type=type(invalid).__name__):
                snapshot = replace(self.snapshot, ram_used_mib=invalid)
                result = self.gov.recommend(self.job, snapshot, now=101)
                self.assertEqual(result["recommendation"], "HOLD")
                self.assertFalse(result["authorizes_dispatch"])
                with closing(sqlite3.connect(self.db)) as db:
                    stored = db.execute("SELECT snapshot_json FROM governor_predictions ORDER BY id DESC LIMIT 1").fetchone()[0]
                    self.assertIsNone(json.loads(stored)["ram_used_mib"])
                with self.assertRaises(ValueError):
                    self.gov.forecast(replace(self.job, static_ram_mib=invalid))
                with self.assertRaises(ValueError):
                    self.gov.record_outcome(self.job, ram_mib=invalid, vram_mib=0,
                                            outcome="success", complete=True)
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM governor_outcomes").fetchone()[0], 0)

    def test_history_is_grouped_and_oom_is_lower_bound(self):
        for _ in range(30):
            self.gov.record_outcome(self.job, ram_mib=200, vram_mib=100, outcome="failed", complete=True)
        self.gov.record_outcome(self.job, ram_mib=900, vram_mib=None, outcome="oom", complete=False)
        forecast = self.gov.forecast(self.job)
        self.assertEqual(forecast["ram_mib"], 1080)
        self.assertEqual(forecast["vram_mib"], 120)
        self.assertEqual(self.gov.forecast(replace(self.job, residency="warm"))["ram_mib"], 120)
        self.assertEqual(self.gov.forecast(replace(self.job, runtime="runtime2"))["comparable_complete_runs"], 0)
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM governor_outcomes").fetchone()[0], 31)

    def test_old_live_owner_not_stale(self):
        path = Path(self.tmp.name) / "lease"
        path.write_text(json.dumps({"pid": os.getpid(), "acquired_at": 1}), encoding="utf-8")
        self.assertFalse(_lease_file_is_stale(path, ttl_s=1))
        with patch("tools.ai_forge.backends._pid_is_alive", return_value=False):
            self.assertTrue(_lease_file_is_stale(path, ttl_s=1))

    def test_live_snapshot_never_invents_topology_or_jobs(self):
        with patch("tools.ai_forge.governor.windows_memory", return_value=(10000, 3000, 4000)), \
             patch("tools.ai_forge.governor.linux_memory", return_value=(10000, 3000, 4000)), \
             patch("tools.ai_forge.governor_telemetry.linux_display", return_value=None), \
             patch("tools.ai_forge.governor_telemetry.windows_display", return_value=None), \
             patch("tools.ai_forge.bench_telemetry.WindowsResourceMonitor.sample_gpu", return_value=(4000, 0)):
            sample = live_snapshot()
        self.assertEqual((sample.ram_used_mib, sample.vram_used_mib), (10000, 4000))
        self.assertIsNone(sample.display)
        self.assertFalse(sample.active_jobs_known)
        self.assertEqual(self.gov.recommend(self.job, sample)["recommendation"], "HOLD")

    def test_known_display_does_not_make_jobs_authoritative(self):
        with patch("tools.ai_forge.governor.sys.platform", "linux"), \
             patch("tools.ai_forge.governor.windows_memory", return_value=(10000, 3000, 4000)), \
             patch("tools.ai_forge.governor.linux_memory", return_value=(10000, 3000, 4000)), \
             patch("tools.ai_forge.governor_telemetry.linux_display", return_value="internal"), \
             patch("tools.ai_forge.governor_telemetry.windows_display", return_value="internal"), \
             patch("tools.ai_forge.bench_telemetry.WindowsResourceMonitor.sample_gpu", return_value=(4000, 0)):
            sample = live_snapshot()
        self.assertEqual(sample.display, "internal")
        self.assertFalse(sample.active_jobs_known)
        self.assertEqual(self.gov.recommend(self.job, sample)["recommendation"], "HOLD")

    def test_cli_writes_advisory_only_and_missing_sensors_hold(self):
        args = ["--model", "m", "--quantization", "q4", "--runtime", "r",
                "--context", "4096", "--agent", "cline", "--job-type", "coding",
                "--residency", "cold", "--ram-mib", "100", "--vram-mib", "50"]
        with patched_environment({"AIOS_STATE_DIR": self.tmp.name}), \
             patch("tools.ai_forge.governor.live_snapshot", return_value=self.snapshot), \
             redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli_main(args), 0)
        result = json.loads(out.getvalue())
        self.assertFalse(result["authorizes_dispatch"])
        self.assertEqual(result["observed_budgets"]["ram_policy_remaining_mib"], 3500)
        with closing(sqlite3.connect(Path(self.tmp.name) / "governor-shadow.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM governor_predictions").fetchone()[0], 1)

    def test_history_thresholds_and_incomplete_failed_runs(self):
        for _ in range(9):
            self.gov.record_outcome(self.job, ram_mib=300, vram_mib=40, outcome="failed", complete=True)
        self.assertEqual(self.gov.forecast(self.job)["ram_mib"], 120)
        self.gov.record_outcome(self.job, ram_mib=300, vram_mib=40, outcome="failed", complete=True)
        self.assertEqual(self.gov.forecast(self.job)["ram_mib"], 360)
        self.gov.record_outcome(self.job, ram_mib=10000, vram_mib=None, outcome="failed", complete=False)
        self.assertEqual(self.gov.forecast(self.job)["ram_mib"], 360)

    def test_linux_memory_rejects_duplicate_and_unrepresentable_fields(self):
        sample = "MemTotal: 16384 kB\nMemAvailable: 4096 kB\nCommitLimit: 20000 kB\nCommitted_AS: 8000 kB\n"
        for malformed in (
                sample + "MemAvailable: 16000 kB\n",
                sample + "MemTotal: bogus\n",
                sample.replace("4096 kB", "4_096 kB"),
                sample.replace("4096 kB", "+4096 kB"),
                sample.replace("16384 kB", "1" + "0" * 400 + " kB"),
                sample.replace("20000 kB", str(2**53) + " kB")):
            with self.subTest(malformed=malformed[:100]), patch("pathlib.Path.read_text", return_value=malformed):
                self.assertEqual(linux_memory(), (None, None, None))
        with patch("pathlib.Path.read_text", return_value=sample + "HugePages_Total: 0\n"):
            self.assertEqual(linux_memory(), (12, 4, 12000 / 1024))

    def test_linux_memory_missing_and_malformed_fail_closed(self):
        sample = "MemTotal: 16384 kB\nMemAvailable: 4096 kB\nCommitLimit: 20000 kB\nCommitted_AS: 8000 kB\n"
        with patch("pathlib.Path.read_text", return_value=sample):
            self.assertEqual(linux_memory(), (12, 4, 12000 / 1024))
        for text in ("", sample.replace("4096 kB", "invalid kB"),
                     sample.replace("4096 kB", "99999 kB"),
                     sample.replace("20000 kB", "1 kB")):
            with patch("pathlib.Path.read_text", return_value=text):
                self.assertEqual(linux_memory(), (None, None, None))


if __name__ == "__main__":
    unittest.main()
