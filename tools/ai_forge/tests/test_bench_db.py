import sqlite3
import tempfile
from pathlib import Path
import unittest
from tools.ai_forge.bench_db import init_bench_db,open_bench_db

class BenchDBTests(unittest.TestCase):
    def setUp(self):
        self.c=init_bench_db(":memory:")
        self.c.execute("INSERT INTO benchmark_batches(run_batch_id,display_mode,expected_episodes,trials_per_episode,expected_total_runs,status) VALUES ('b','internal',20,2,120,'running')")
    def tearDown(self):
        self.c.close()
    def row(self,**changes):
        row=dict(run_batch_id="b",episode_id="e",trial_num=1,execution_order_pos=0,
                 model_residency_state="warm_resident",kv_cache_state="cold_kv",target_file="a.py",
                 context_bytes=4,invariant_count=1,ast_complexity=1,mode="gpu_only",
                 verified_pass=1,first_pass=1,recovered_pass=0,latency_s=1,prompt_tokens=2,
                 completion_tokens=1,total_tokens=3)
        row.update(changes)
        self.c.execute("INSERT INTO three_way_benchmarks ("+",".join(row)+") VALUES ("+",".join("?" for _ in row)+")",tuple(row.values()))
    def rejects(self,**kwargs):
        with self.assertRaises(sqlite3.IntegrityError):
            self.row(**kwargs)
    def test_valid(self):
        self.row()
        self.assertEqual(self.c.execute("SELECT COUNT(*) FROM three_way_benchmarks").fetchone()[0],1)
    def test_duplicate(self):
        self.row()
        self.rejects(execution_order_pos=1)
    def test_orphan(self):
        self.rejects(run_batch_id="missing")
    def test_restrict_delete(self):
        self.row()
        with self.assertRaises(sqlite3.IntegrityError):
            self.c.execute("DELETE FROM benchmark_batches WHERE run_batch_id='b'")
    def test_breach_null_cancel(self):
        self.rejects(memory_ceiling_breached=1)
    def test_nonbreach_nonnull_cancel(self):
        self.rejects(generation_cancelled_cleanly=1)
    def test_breach_with_confirmed_cancel(self):
        self.row(memory_ceiling_breached=1,generation_cancelled_cleanly=1)
    def test_pass_sum(self):
        self.rejects(first_pass=0)
        self.rejects(recovered_pass=1)
    def test_token_sum(self):
        self.rejects(total_tokens=5)
    def test_invalid_mode(self):
        self.rejects(mode="race")
    def test_negative(self):
        self.rejects(latency_s=-1)
        self.rejects(context_bytes=-1)
    def test_null_telemetry(self):
        self.row()
        self.assertEqual(self.c.execute("SELECT peak_ram_mb,peak_vram_mb FROM three_way_benchmarks").fetchone(),(None,None))
    def test_wal_fk_each_connection(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=str(Path(tmp)/"test.db")
            c=init_bench_db(p)
            try:
                self.assertEqual(c.execute("PRAGMA journal_mode").fetchone(),("wal",))
            finally:
                c.close()
            c=open_bench_db(p)
            try:
                self.assertEqual(c.execute("PRAGMA foreign_keys").fetchone(),(1,))
            finally:
                c.close()
    def test_memory_mode(self):
        self.assertEqual(self.c.execute("PRAGMA journal_mode").fetchone(),("memory",))
    def test_batch_total(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.c.execute("UPDATE benchmark_batches SET expected_total_runs=121")
