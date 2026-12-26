import sqlite3
import unittest
from unittest.mock import patch,MagicMock
from tools.ai_forge.bench_db import init_bench_db
from tools.ai_forge.bench_gatekeeper import evaluate_gatekeeper,run_isolated_verify,SandboxUnavailableError
from tools.ai_forge.bench_combinations import schedule_modes

IMAGE="example/python@sha256:"+"a"*64
class GatekeeperTests(unittest.TestCase):
    def setUp(self):
        self.c=init_bench_db(":memory:")
    def tearDown(self):
        self.c.close()
    def fill(self,display="internal"):
        self.c.execute("INSERT INTO benchmark_batches(run_batch_id,display_mode,expected_episodes,trials_per_episode,expected_total_runs,completed_runs,status) VALUES ('b',?,20,2,120,120,'completed')",(display,))
        for i in range(20):
            for t in (1,2):
                for pos,m in enumerate(schedule_modes(i,t)):
                    row=dict(run_batch_id="b",episode_id=str(i),trial_num=t,execution_order_pos=pos,
                        model_residency_state="warm_resident",kv_cache_state="cold_kv",target_file="a.py",context_bytes=20,
                        invariant_count=1,ast_complexity=1,mode=m,verified_pass=1,first_pass=1,recovered_pass=0,
                        latency_s=5 if m=="gpu_only" else 4,gpu_active_seconds=4 if m=="gpu_only" else 1,
                        prompt_tokens=10,completion_tokens=5,total_tokens=15,peak_ram_mb=8000,peak_vram_mb=4100,avg_gpu_util_pct=40)
                    self.c.execute("INSERT INTO three_way_benchmarks ("+",".join(row)+") VALUES ("+",".join("?" for _ in row)+")",tuple(row.values()))
    def decisions(self,display="internal"):
        return evaluate_gatekeeper(self.c,"b",display)
    def all_hold(self,display="internal"):
        self.assertTrue(all(v[0]=="HOLD" for v in self.decisions(display).values()))
    def test_missing_batch(self):
        self.all_hold()
    def test_partial(self):
        self.fill()
        self.c.execute("DELETE FROM three_way_benchmarks WHERE id=1")
        self.all_hold()
    def test_interrupted(self):
        self.fill(); self.c.execute("UPDATE benchmark_batches SET status='interrupted'");self.all_hold()
    def test_wrong_coverage_same_count(self):
        self.fill(); self.c.execute("UPDATE three_way_benchmarks SET episode_id='bogus' WHERE id=1");self.all_hold()
    def test_duplicate_order(self):
        self.fill(); self.c.execute("UPDATE three_way_benchmarks SET execution_order_pos=1 WHERE id=1");self.all_hold()
    def test_null_telemetry(self):
        self.fill(); self.c.execute("UPDATE three_way_benchmarks SET gpu_active_seconds=NULL WHERE id=1");self.all_hold()
    def test_policy(self):
        self.fill(); self.c.execute("UPDATE three_way_benchmarks SET policy_violation=1 WHERE id=1");self.all_hold()
    def test_breach(self):
        self.fill(); self.c.execute("UPDATE three_way_benchmarks SET memory_ceiling_breached=1,generation_cancelled_cleanly=1 WHERE id=1");self.all_hold()
    def test_external(self):
        self.fill("external"); self.c.execute("UPDATE three_way_benchmarks SET peak_vram_mb=4801 WHERE id=1");self.all_hold("external")
    def test_quality(self):
        self.fill();self.c.execute("UPDATE three_way_benchmarks SET verified_pass=0,first_pass=0 WHERE id=(SELECT MIN(id) FROM three_way_benchmarks WHERE mode='cpu_only')")
        self.assertEqual(self.decisions()["cpu_only"][0],"HOLD")
    def test_zero_baseline(self):
        self.fill();self.c.execute("UPDATE three_way_benchmarks SET verified_pass=0,first_pass=0 WHERE mode='gpu_only'");self.all_hold()
    def test_latency_promotion(self):
        self.fill();self.assertEqual(self.decisions()["cpu_to_gpu"][0],"PROMOTE")
    def test_gpu_seconds_promotion(self):
        self.fill();self.c.execute("UPDATE three_way_benchmarks SET latency_s=5 WHERE mode='cpu_to_gpu'");self.assertEqual(self.decisions()["cpu_to_gpu"][0],"PROMOTE")
    def test_latency_regression(self):
        self.fill();self.c.execute("UPDATE three_way_benchmarks SET latency_s=6 WHERE mode='cpu_to_gpu'");self.assertEqual(self.decisions()["cpu_to_gpu"][0],"HOLD")
    def test_unknown_residency(self):
        self.fill();self.c.execute("UPDATE three_way_benchmarks SET model_residency_state='unknown' WHERE id=1");self.all_hold()
    def test_sandbox_missing(self):
        with patch("tools.ai_forge.bench_gatekeeper.detect_sandbox_backend",return_value=None),patch("subprocess.run") as run:
            with self.assertRaises(SandboxUnavailableError):
                run_isolated_verify("a.py","x=1","python -c 'assert True'",{},IMAGE)
            run.assert_not_called()
    def test_unsafe_path(self):
        with patch("subprocess.run") as run:
            with self.assertRaises(SandboxUnavailableError):
                run_isolated_verify("../a.py","x=1","x",{},IMAGE)
            run.assert_not_called()
    def test_unpinned(self):
        with patch("subprocess.run") as run:
            with self.assertRaises(SandboxUnavailableError):
                run_isolated_verify("a.py","x=1","x",{},"python:latest")
            run.assert_not_called()
    def test_container_flags_and_no_host_fallback(self):
        inspect=MagicMock(stdout='["'+IMAGE+'"]')
        result=MagicMock(returncode=1,stderr="assertion failed",stdout="")
        with patch("tools.ai_forge.bench_gatekeeper.detect_sandbox_backend",return_value="docker"),patch("subprocess.run",side_effect=[inspect,result]) as run:
            ok,reason=run_isolated_verify("a.py","x=1","python -c 'assert False'",{},IMAGE)
            self.assertFalse(ok);self.assertEqual(reason,"assertion failed")
            cmd=run.call_args.args[0]
            self.assertEqual(cmd[:2],["docker","run"])
            for pair in (["--network","none"],["--cap-drop","ALL"],["--pull","never"],["--user","65534:65534"]):
                self.assertEqual(cmd[cmd.index(pair[0]):cmd.index(pair[0])+2],pair)
            self.assertIn("--read-only",cmd)
            self.assertTrue(cmd[cmd.index("--mount")+1].endswith(",readonly"))
