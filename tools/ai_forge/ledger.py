"""SQLite execution, learning-signal, and token-savings ledger for ai-forge."""

from __future__ import annotations

import contextlib
import json
import math
import pathlib
import sqlite3
import time
from typing import Any


def compute_ucb1_score(
    mean_reward: float,
    route_runs: int,
    total_runs: int,
    c: float = 0.6,
) -> float:
    """UCB1 exploration-exploitation route score."""
    return float(mean_reward) + float(c) * math.sqrt(
        math.log(max(1, int(total_runs)) + 1.0) / (max(0, int(route_runs)) + 1.0)
    )


def compute_efficiency_metrics(
    cloud_tokens_saved: int,
    local_tokens: int,
    escalated_count: int,
    wasted_local_tokens: int = 0,
    productive_local_tokens: int = 0,
) -> dict[str, Any]:
    """Token-savings efficiency, local leverage, and local waste metrics."""
    saved = max(0, int(cloud_tokens_saved))
    local = max(0, int(local_tokens))
    esc = max(0, int(escalated_count))
    wasted = max(0, int(wasted_local_tokens))
    productive = max(0, int(productive_local_tokens))
    savings_efficiency_pct = round((saved / max(1, saved + esc * 2500)) * 100.0, 2)
    local_leverage_ratio = round(saved / max(1, local), 4)
    local_total = wasted + productive
    local_token_waste_pct = (
        round((wasted / local_total) * 100.0, 2) if local_total > 0 else 0.0
    )
    return {
        "cloud_tokens_saved": saved,
        "local_tokens": local,
        "escalated_count": esc,
        "savings_efficiency_pct": savings_efficiency_pct,
        "local_leverage_ratio": local_leverage_ratio,
        "wasted_local_tokens": wasted,
        "productive_local_tokens": productive,
        "local_token_waste_pct": local_token_waste_pct,
        "net_saved_tokens_estimate": max(0, saved - wasted),
    }


_MATH_FORMULAS: dict[str, str] = {
    "ema": "EMA_t = α · r_t + (1 - α) · EMA_{t-1}  (α = 0.30)",
    "ucb1": "UCB1(a) = μ_a + c · sqrt(ln(N + 1) / (n_a + 1))  (c = 0.60)",
    "efficiency": "Eff = cloud_saved / max(1, cloud_saved + escalated · 2500) × 100%",
    "waste": "Waste% = wasted_local / max(1, wasted_local + productive_local) × 100%",
    "net_saved": "NetSaved = max(0, cloud_saved - wasted_local)",
    "vram_margin": "Margin = vram_cap_mb - peak_vram_mb  (5,300 internal / 4,800 external)",
}


class Ledger:
    def __init__(self, db_path: pathlib.Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.execute("PRAGMA busy_timeout=10000;")
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return contextlib.closing(conn)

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
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS learning_signals (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts REAL NOT NULL,
                        ticket_id TEXT NOT NULL,
                        route TEXT NOT NULL,
                        model TEXT NOT NULL,
                        tier TEXT NOT NULL,
                        outcome TEXT NOT NULL,
                        reward REAL NOT NULL,
                        prompt_tokens INTEGER NOT NULL,
                        output_tokens INTEGER NOT NULL,
                        duration_ms INTEGER NOT NULL,
                        error_kind TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS plan_episodes (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts REAL NOT NULL,
                        ticket_id TEXT NOT NULL,
                        goal TEXT NOT NULL,
                        route_chosen TEXT NOT NULL,
                        steps_json TEXT NOT NULL,
                        confidence REAL NOT NULL,
                        status TEXT NOT NULL,
                        notes TEXT NOT NULL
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

    def record_learning_signal(
        self,
        ticket_id: str,
        route: str,
        model: str,
        tier: str,
        outcome: str,
        reward: float,
        prompt_tokens: int = 0,
        output_tokens: int = 0,
        duration_ms: int = 0,
        error_kind: str = "",
    ) -> int:
        with self._connect() as conn:
            with conn:
                cur = conn.execute(
                    """
                    INSERT INTO learning_signals (
                        ts, ticket_id, route, model, tier, outcome, reward,
                        prompt_tokens, output_tokens, duration_ms, error_kind
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        time.time(),
                        ticket_id,
                        route,
                        model,
                        tier,
                        outcome,
                        float(reward),
                        int(prompt_tokens),
                        int(output_tokens),
                        int(duration_ms),
                        error_kind,
                    ),
                )
                return int(cur.lastrowid or 0)

    def record_plan_episode(
        self,
        ticket_id: str,
        goal: str,
        route_chosen: str,
        steps: list[Any] | str,
        confidence: float,
        status: str = "planned",
        notes: str = "",
    ) -> int:
        steps_payload = steps if isinstance(steps, str) else json.dumps(steps)
        with self._connect() as conn:
            with conn:
                cur = conn.execute(
                    """
                    INSERT INTO plan_episodes (
                        ts, ticket_id, goal, route_chosen, steps_json, confidence, status, notes
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        time.time(),
                        ticket_id,
                        goal,
                        route_chosen,
                        steps_payload,
                        float(confidence),
                        status,
                        notes,
                    ),
                )
                return int(cur.lastrowid or 0)

    def update_latest_plan_status(
        self, ticket_id: str, status: str, notes: str = ""
    ) -> int:
        with self._connect() as conn:
            with conn:
                cur = conn.execute(
                    """
                    UPDATE plan_episodes
                    SET status = ?,
                        notes = CASE WHEN ? != '' THEN ? ELSE notes END
                    WHERE id = (
                        SELECT id FROM plan_episodes
                        WHERE ticket_id = ? AND status = 'planned'
                        ORDER BY id DESC
                        LIMIT 1
                    )
                    """,
                    (status, notes, notes, ticket_id),
                )
                return int(cur.rowcount or 0)

    def learning_summary(self) -> dict[str, Any]:
        with self._connect() as conn:
            sig_rows = conn.execute(
                """
                SELECT route, outcome, reward, duration_ms, error_kind, prompt_tokens, output_tokens
                FROM learning_signals
                ORDER BY id ASC
                """
            ).fetchall()
            ep_rows = conn.execute(
                """
                SELECT id, ts, ticket_id, goal, route_chosen, steps_json, confidence, status, notes
                FROM plan_episodes
                ORDER BY id DESC
                LIMIT 10
                """
            ).fetchall()

        recent_episodes: list[dict[str, Any]] = []
        for r in ep_rows:
            try:
                steps = json.loads(r[5]) if r[5] else []
            except json.JSONDecodeError:
                steps = []
            recent_episodes.append(
                {
                    "id": int(r[0]),
                    "ts": float(r[1]),
                    "ticket_id": r[2],
                    "goal": r[3],
                    "route_chosen": r[4],
                    "steps": steps,
                    "confidence": float(r[6]),
                    "status": r[7],
                    "notes": r[8],
                }
            )

        run_summary = self.summary()
        wasted_local_tokens = 0
        productive_local_tokens = 0
        for route, outcome, _reward, _dur, _err, p_tok, o_tok in sig_rows:
            if route not in ("gpu_gateway", "cpu_router"):
                continue
            tokens = int(p_tok or 0) + int(o_tok or 0)
            if outcome == "passed":
                productive_local_tokens += tokens
            else:
                wasted_local_tokens += tokens
        efficiency = compute_efficiency_metrics(
            run_summary["total_cloud_tokens_saved"],
            run_summary["total_local_tokens"],
            run_summary["escalated"],
            wasted_local_tokens,
            productive_local_tokens,
        )

        total_signals = len(sig_rows)
        if total_signals == 0:
            zero_ucb1 = {
                "gpu_gateway": round(compute_ucb1_score(0.0, 0, 0), 4),
                "cpu_router": round(compute_ucb1_score(0.0, 0, 0), 4),
            }
            return {
                "total_signals": 0,
                "first_pass_rate": 0.0,
                "avg_reward": 0.0,
                "ema_reward": 0.0,
                "preferred_route": "gpu_gateway",
                "ucb1_recommended_route": "gpu_gateway",
                "ucb1_scores": zero_ucb1,
                "efficiency": efficiency,
                "formulas": dict(_MATH_FORMULAS),
                "route_stats": {},
                "recent_route_stats": {},
                "failure_taxonomy": {},
                "adapted_hints": [],
                "recent_episodes": recent_episodes,
            }

        first_passes = 0
        total_reward = 0.0
        alpha = 0.3
        ema_reward = float(sig_rows[0][2])
        route_acc: dict[str, dict[str, Any]] = {}
        route_history: dict[str, list[tuple[str, float, int, int]]] = {}
        failure_taxonomy: dict[str, int] = {}

        for idx, row in enumerate(sig_rows):
            route, outcome, reward_val, duration_ms, error_kind, p_tok, o_tok = row
            reward = float(reward_val)
            dur = int(duration_ms or 0)
            tokens = int(p_tok or 0) + int(o_tok or 0)
            total_reward += reward
            if idx > 0:
                ema_reward = alpha * reward + (1.0 - alpha) * ema_reward
            if outcome == "passed" and reward >= 0.999:
                first_passes += 1

            bucket = route_acc.setdefault(
                route,
                {
                    "runs": 0,
                    "passes": 0,
                    "total_duration_ms": 0,
                    "total_reward": 0.0,
                    "total_tokens": 0,
                },
            )
            bucket["runs"] += 1
            if outcome == "passed":
                bucket["passes"] += 1
            bucket["total_duration_ms"] += dur
            bucket["total_reward"] += reward
            bucket["total_tokens"] += tokens
            route_history.setdefault(route, []).append((str(outcome), reward, dur, tokens))

            if error_kind:
                failure_taxonomy[error_kind] = failure_taxonomy.get(error_kind, 0) + 1

        recent_window = 20
        route_stats: dict[str, dict[str, Any]] = {}
        recent_route_stats: dict[str, dict[str, Any]] = {}
        for r_name, b in route_acc.items():
            runs = b["runs"]
            history = route_history.get(r_name, [])
            recent = history[-recent_window:]
            recent_runs = len(recent)
            recent_passes = sum(1 for item in recent if item[0] == "passed")
            recent_avg_reward = (
                round(sum(item[1] for item in recent) / recent_runs, 4) if recent_runs else 0.0
            )
            recent_pass_rate = (
                round(recent_passes / recent_runs, 4) if recent_runs else 0.0
            )
            route_stats[r_name] = {
                "runs": runs,
                "passes": b["passes"],
                "pass_rate": round(b["passes"] / runs, 4),
                "avg_duration_ms": round(b["total_duration_ms"] / runs, 1),
                "avg_reward": round(b["total_reward"] / runs, 4),
                "avg_local_tokens": round(b["total_tokens"] / runs, 1),
                "recent_runs": recent_runs,
                "recent_pass_rate": recent_pass_rate,
                "recent_avg_reward": recent_avg_reward,
            }
            recent_route_stats[r_name] = {
                "runs": recent_runs,
                "passes": recent_passes,
                "pass_rate": recent_pass_rate,
                "avg_duration_ms": (
                    round(sum(item[2] for item in recent) / recent_runs, 1)
                    if recent_runs
                    else 0.0
                ),
                "avg_reward": recent_avg_reward,
                "avg_local_tokens": (
                    round(sum(item[3] for item in recent) / recent_runs, 1)
                    if recent_runs
                    else 0.0
                ),
            }

        local_candidates = [r for r in ("gpu_gateway", "cpu_router") if r in route_stats]
        if local_candidates:
            preferred_route = max(
                local_candidates,
                key=lambda r: (
                    route_stats[r]["avg_reward"],
                    route_stats[r]["pass_rate"],
                    1 if r == "gpu_gateway" else 0,
                ),
            )
        else:
            preferred_route = "gpu_gateway"

        ucb1_scores: dict[str, float] = {}
        for r_name in sorted(set(route_stats.keys()) | {"gpu_gateway", "cpu_router"}):
            st = route_stats.get(r_name)
            mean_r = float(st["avg_reward"]) if st else 0.0
            n_r = int(st["runs"]) if st else 0
            ucb1_scores[r_name] = round(compute_ucb1_score(mean_r, n_r, total_signals), 4)

        ucb1_recommended_route = max(
            ("gpu_gateway", "cpu_router"),
            key=lambda r: (ucb1_scores.get(r, 0.0), 1 if r == "gpu_gateway" else 0),
        )

        return {
            "total_signals": total_signals,
            "first_pass_rate": round(first_passes / total_signals, 4),
            "avg_reward": round(total_reward / total_signals, 4),
            "ema_reward": round(ema_reward, 4),
            "preferred_route": preferred_route,
            "ucb1_recommended_route": ucb1_recommended_route,
            "ucb1_scores": ucb1_scores,
            "efficiency": efficiency,
            "formulas": dict(_MATH_FORMULAS),
            "route_stats": route_stats,
            "recent_route_stats": recent_route_stats,
            "failure_taxonomy": failure_taxonomy,
            "adapted_hints": [],
            "recent_episodes": recent_episodes,
        }
