"""SQLite execution and token-savings ledger for ai-forge."""

from __future__ import annotations

import contextlib
import pathlib
import sqlite3
import time
from typing import Any


class Ledger:
    def __init__(self, db_path: pathlib.Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self):
        return contextlib.closing(sqlite3.connect(self.db_path))

    def _init_schema(self) -> None:
        with self._connect() as conn:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS runs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts REAL NOT NULL,
                        ticket_id TEXT NOT NULL,
                        tier TEXT NOT NULL,
                        backend TEXT NOT NULL,
                        model TEXT NOT NULL,
                        attempt INTEGER NOT NULL,
                        status TEXT NOT NULL,
                        prompt_tokens INTEGER NOT NULL,
                        output_tokens INTEGER NOT NULL,
                        cloud_tokens_saved INTEGER NOT NULL,
                        duration_ms INTEGER NOT NULL
                    )
                    """
                )

    def record_run(
        self,
        *,
        ticket_id: str,
        tier: str,
        backend: str,
        model: str,
        attempt: int,
        status: str,
        prompt_tokens: int,
        output_tokens: int,
        cloud_tokens_saved: int,
        duration_ms: int,
    ) -> None:
        with self._connect() as conn:
            with conn:
                conn.execute(
                    """
                    INSERT INTO runs (
                        ts, ticket_id, tier, backend, model, attempt, status,
                        prompt_tokens, output_tokens, cloud_tokens_saved, duration_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        time.time(),
                        ticket_id,
                        tier,
                        backend,
                        model,
                        attempt,
                        status,
                        prompt_tokens,
                        output_tokens,
                        cloud_tokens_saved,
                        duration_ms,
                    ),
                )

    def summary(self) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*),
                    SUM(CASE WHEN status = 'passed' THEN 1 ELSE 0 END),
                    SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END),
                    SUM(CASE WHEN status = 'escalated' THEN 1 ELSE 0 END),
                    COALESCE(SUM(prompt_tokens + output_tokens), 0),
                    COALESCE(SUM(cloud_tokens_saved), 0)
                FROM runs
                """
            ).fetchone()
        return {
            "total_runs": int(row[0] or 0),
            "passed": int(row[1] or 0),
            "failed": int(row[2] or 0),
            "escalated": int(row[3] or 0),
            "total_local_tokens": int(row[4] or 0),
            "total_cloud_tokens_saved": int(row[5] or 0),
        }
