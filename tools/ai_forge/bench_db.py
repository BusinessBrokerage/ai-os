"""R4 benchmark database; independent of the production learning ledger."""
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS benchmark_batches (
 run_batch_id TEXT PRIMARY KEY NOT NULL,
 started_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
 finished_at DATETIME,
 display_mode TEXT NOT NULL CHECK (display_mode IN ('internal','external')),
 expected_episodes INTEGER NOT NULL CHECK (expected_episodes >= 1),
 trials_per_episode INTEGER NOT NULL CHECK (trials_per_episode >= 1),
 expected_total_runs INTEGER NOT NULL CHECK (expected_total_runs = expected_episodes * trials_per_episode * 3),
 completed_runs INTEGER NOT NULL DEFAULT 0 CHECK (completed_runs >= 0 AND completed_runs <= expected_total_runs),
 status TEXT NOT NULL CHECK (status IN ('running','completed','interrupted','aborted','invalidated')),
 abort_reason TEXT
);
CREATE TABLE IF NOT EXISTS three_way_benchmarks (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 run_batch_id TEXT NOT NULL REFERENCES benchmark_batches(run_batch_id) ON DELETE RESTRICT,
 ts DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
 episode_id TEXT NOT NULL,
 trial_num INTEGER NOT NULL CHECK (trial_num >= 1),
 execution_order_pos INTEGER NOT NULL CHECK (execution_order_pos IN (0,1,2)),
 model_residency_state TEXT NOT NULL CHECK (model_residency_state IN ('cold_load','warm_resident','unknown')),
 kv_cache_state TEXT NOT NULL CHECK (kv_cache_state IN ('cold_kv','warm_kv','unknown')),
 target_file TEXT NOT NULL,
 context_bytes INTEGER NOT NULL CHECK (context_bytes >= 0),
 invariant_count INTEGER NOT NULL CHECK (invariant_count >= 0),
 ast_complexity INTEGER NOT NULL CHECK (ast_complexity >= 0),
 mode TEXT NOT NULL CHECK (mode IN ('gpu_only','cpu_only','cpu_to_gpu')),
 verified_pass INTEGER NOT NULL CHECK (verified_pass IN (0,1)),
 first_pass INTEGER NOT NULL CHECK (first_pass IN (0,1)),
 recovered_pass INTEGER NOT NULL CHECK (recovered_pass IN (0,1)),
 policy_violation INTEGER NOT NULL DEFAULT 0 CHECK (policy_violation IN (0,1)),
 memory_ceiling_breached INTEGER NOT NULL DEFAULT 0 CHECK (memory_ceiling_breached IN (0,1)),
 generation_cancelled_cleanly INTEGER DEFAULT NULL CHECK (generation_cancelled_cleanly IS NULL OR generation_cancelled_cleanly IN (0,1)),
 latency_s REAL NOT NULL CHECK (latency_s >= 0),
 gpu_active_seconds REAL CHECK (gpu_active_seconds IS NULL OR gpu_active_seconds >= 0),
 prompt_tokens INTEGER NOT NULL CHECK (prompt_tokens >= 0),
 completion_tokens INTEGER NOT NULL CHECK (completion_tokens >= 0),
 total_tokens INTEGER NOT NULL CHECK (total_tokens >= 0),
 peak_ram_mb REAL CHECK (peak_ram_mb IS NULL OR peak_ram_mb >= 0),
 peak_vram_mb REAL CHECK (peak_vram_mb IS NULL OR peak_vram_mb >= 0),
 avg_gpu_util_pct REAL CHECK (avg_gpu_util_pct IS NULL OR avg_gpu_util_pct BETWEEN 0 AND 100),
 failure_tag TEXT,
 UNIQUE (run_batch_id, episode_id, trial_num, mode),
 CHECK (first_pass + recovered_pass = verified_pass),
 CHECK (total_tokens = prompt_tokens + completion_tokens),
 CHECK ((memory_ceiling_breached = 0 AND generation_cancelled_cleanly IS NULL)
 OR (memory_ceiling_breached = 1 AND generation_cancelled_cleanly IS NOT NULL AND generation_cancelled_cleanly IN (0,1)))
);
"""

def open_bench_db(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=5.0)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()[0]
        if conn.execute("PRAGMA foreign_keys").fetchone() != (1,):
            raise RuntimeError("foreign keys unavailable")
        if db_path != ":memory:" and mode.lower() != "wal":
            raise RuntimeError("WAL unavailable")
        return conn
    except Exception:
        conn.close()
        raise

def init_bench_db(db_path: str) -> sqlite3.Connection:
    conn = open_bench_db(db_path)
    try:
        conn.executescript(SCHEMA)
        return conn
    except Exception:
        conn.close()
        raise
