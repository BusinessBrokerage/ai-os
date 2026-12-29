"""Advisory resource forecasts. This module never reserves or dispatches work."""
from __future__ import annotations

import json
import math
import os
import sqlite3
import sys
import time
import ctypes
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path

RAM_CAP_MIB = 13500
VRAM_CAPS_MIB = {"internal": 5300, "external": 4800}


class _PerformanceInformation(ctypes.Structure):
    _fields_ = [("cb", ctypes.c_uint32)] + [
        (name, ctypes.c_size_t) for name in (
            "CommitTotal", "CommitLimit", "CommitPeak", "PhysicalTotal",
            "PhysicalAvailable", "SystemCache", "KernelTotal", "KernelPaged",
            "KernelNonpaged", "PageSize")
    ] + [(name, ctypes.c_uint32) for name in ("HandleCount", "ProcessCount", "ThreadCount")]


def windows_memory() -> tuple[float | None, float | None, float | None]:
    """Return used physical, available physical and commit headroom in MiB."""
    if os.name != "nt":
        return None, None, None
    try:
        info = _PerformanceInformation()
        info.cb = ctypes.sizeof(info)
        func = ctypes.windll.psapi.GetPerformanceInfo
        func.argtypes = [ctypes.POINTER(_PerformanceInformation), ctypes.c_uint32]
        func.restype = ctypes.c_int
        if not func(ctypes.byref(info), info.cb):
            return None, None, None
        if (not info.PageSize or not info.PhysicalTotal
                or info.PhysicalAvailable > info.PhysicalTotal
                or info.CommitTotal > info.CommitLimit):
            return None, None, None
        factor = info.PageSize / 1048576
        return ((info.PhysicalTotal - info.PhysicalAvailable) * factor,
                info.PhysicalAvailable * factor,
                (info.CommitLimit - info.CommitTotal) * factor)
    except (AttributeError, OSError, ValueError):
        return None, None, None


def linux_memory() -> tuple[float | None, float | None, float | None]:
    """Read host physical and commit metrics without guessing unavailable data."""
    try:
        fields = {}
        required = {"MemTotal", "MemAvailable", "CommitLimit", "Committed_AS"}
        for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
            name, sep, value = line.partition(":")
            if name not in required:
                continue
            parts = value.split()
            # Never let a duplicate overwrite a required reading. Validate raw
            # kB integers before converting them to floating-point MiB.
            if (not sep or name in fields or len(parts) != 2 or parts[1] != "kB"
                    or not parts[0].isascii() or not parts[0].isdigit()
                    or len(parts[0]) > 16):
                return None, None, None
            amount = int(parts[0])
            if not _number(amount):
                return None, None, None
            fields[name] = amount
        total, available, limit, committed = (fields[k] for k in
                                              ("MemTotal", "MemAvailable", "CommitLimit", "Committed_AS"))
        if total <= 0 or not 0 <= available <= total or committed < 0 or limit < committed:
            return None, None, None
        return (total - available) / 1024, available / 1024, (limit - committed) / 1024
    except (OSError, UnicodeError, KeyError, ValueError):
        return None, None, None


def live_snapshot() -> "Snapshot":
    """Collect available measurements; topology and job authority remain unknown."""
    from .bench_telemetry import WindowsResourceMonitor
    from .governor_telemetry import linux_display, windows_display

    started = time.time()
    used, available, commit = (windows_memory() if os.name == "nt" else
                               linux_memory() if sys.platform.startswith("linux") else (None, None, None))
    vram, _util = WindowsResourceMonitor().sample_gpu()
    display = (windows_display() if os.name == "nt" else
               linux_display() if sys.platform.startswith("linux") else None)
    return Snapshot(started, used, available, commit, vram, display, False)


def _number(value: object) -> bool:
    # Bound values before any float conversion or SQLite/JSON persistence.
    # This representability bound is not a resource ceiling or authorization.
    return type(value) in (int, float) and 0 <= value <= (1 << 53) - 1


@dataclass(frozen=True)
class Workload:
    model: str
    quantization: str
    runtime: str
    context: int
    agent: str
    job_type: str
    residency: str
    static_ram_mib: float
    static_vram_mib: float

    def key(self) -> str:
        fields = (self.model, self.quantization, self.runtime, self.agent, self.job_type)
        if any(not isinstance(x, str) or not x.strip() for x in fields):
            raise ValueError("workload identity must be complete")
        if type(self.context) is not int or self.context <= 0 or self.residency not in ("cold", "warm"):
            raise ValueError("invalid context or residency")
        if not _number(self.static_ram_mib) or not _number(self.static_vram_mib):
            raise ValueError("invalid static estimates")
        return json.dumps([*fields, self.context, self.residency], separators=(",", ":"))


@dataclass(frozen=True)
class Snapshot:
    captured_at: float
    ram_used_mib: float | None
    ram_available_mib: float | None
    commit_headroom_mib: float | None
    vram_used_mib: float | None
    display: str | None
    active_jobs_known: bool


def observed_resource_shortfalls(snapshot: Snapshot, *, ram_mib: float,
                                 vram_mib: float, now: float) -> dict:
    """Advisory incremental budget gaps; no reservation or inventory authority.

    Return whole MiB rounded upward, preserving unknown/stale observations as
    None. RAM policy, physical availability and commit are independent
    constraints: never add their deficits to estimate reclaimable memory.
    """
    fresh = (_number(now) and _number(snapshot.captured_at)
             and 0 <= now - snapshot.captured_at <= 5)
    display_cap = (VRAM_CAPS_MIB.get(snapshot.display)
                   if isinstance(snapshot.display, str) else None)

    def gap(required, available):
        if not fresh or not _number(required) or available is None:
            return None
        return max(0, math.ceil(required - available))

    policy_ram = (RAM_CAP_MIB - snapshot.ram_used_mib
                  if _number(snapshot.ram_used_mib) else None)
    available_ram = snapshot.ram_available_mib if _number(snapshot.ram_available_mib) else None
    commit = snapshot.commit_headroom_mib if _number(snapshot.commit_headroom_mib) else None
    policy_vram = (display_cap - snapshot.vram_used_mib
                   if display_cap is not None and _number(snapshot.vram_used_mib) else None)
    gaps = {
        "ram_policy_mib": gap(ram_mib, policy_ram),
        "ram_available_mib": gap(ram_mib, available_ram),
        "commit_headroom_mib": gap(ram_mib, commit),
        "vram_policy_mib": gap(vram_mib, policy_vram),
    }
    return {"scope": "observational_only", "snapshot_fresh": bool(fresh),
            "active_jobs_known": snapshot.active_jobs_known is True,
            "shortfalls_mib": gaps,
            "observed_budget_fit": (None if None in gaps.values() else not any(gaps.values())),
            "authorizes_dispatch": False}


class ShadowGovernor:
    """Local SQLite evidence store; all decisions are explicitly non-authoritative."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS governor_outcomes (
                id INTEGER PRIMARY KEY, ts REAL NOT NULL, workload_key TEXT NOT NULL,
                ram_mib REAL, vram_mib REAL, outcome TEXT NOT NULL,
                complete INTEGER NOT NULL CHECK(complete IN (0,1)))""")
            db.execute("""CREATE TABLE IF NOT EXISTS governor_predictions (
                id INTEGER PRIMARY KEY, ts REAL NOT NULL, workload_key TEXT NOT NULL,
                snapshot_json TEXT NOT NULL, result_json TEXT NOT NULL)""")

    def _connect(self):
        return sqlite3.connect(self.path, timeout=10)

    def record_outcome(self, workload: Workload, *, ram_mib: float | None,
                       vram_mib: float | None, outcome: str, complete: bool) -> None:
        key = workload.key()
        if outcome not in ("success", "failed", "oom") or type(complete) is not bool:
            raise ValueError("invalid outcome")
        if any(v is not None and not _number(v) for v in (ram_mib, vram_mib)):
            raise ValueError("invalid observed peak")
        if complete and (ram_mib is None or vram_mib is None):
            raise ValueError("complete outcome requires both peaks")
        with closing(self._connect()) as db, db:
            db.execute("INSERT INTO governor_outcomes(ts,workload_key,ram_mib,vram_mib,outcome,complete) VALUES(?,?,?,?,?,?)",
                       (time.time(), key, ram_mib, vram_mib, outcome, int(complete)))

    def forecast(self, workload: Workload) -> dict:
        key = workload.key()
        with closing(self._connect()) as db:
            rows = db.execute("SELECT ram_mib,vram_mib,outcome,complete FROM governor_outcomes WHERE workload_key=? ORDER BY id", (key,)).fetchall()
        complete = [r for r in rows if r[3]]

        def estimate(index: int, static: float) -> float:
            values = sorted(r[index] for r in complete)
            if len(values) < 10:
                base = static
            elif len(values) < 30:
                base = max(static, values[-1])
            else:
                base = max(static, values[math.ceil(0.95 * len(values)) - 1])
            # OOM readings are censored lower bounds, even if sampling was incomplete.
            oom = [r[index] for r in rows if r[2] == "oom" and r[index] is not None]
            return math.ceil(max([base, *oom]) * 1.2)

        return {"ram_mib": estimate(0, workload.static_ram_mib),
                "vram_mib": estimate(1, workload.static_vram_mib),
                "comparable_complete_runs": len(complete),
                "oom_runs": sum(r[2] == "oom" for r in rows)}

    def recommend(self, workload: Workload, snapshot: Snapshot, *, now: float | None = None) -> dict:
        key = workload.key()
        now = time.time() if now is None else now
        forecast = self.forecast(workload)
        budget = observed_resource_shortfalls(snapshot, ram_mib=forecast["ram_mib"],
                                               vram_mib=forecast["vram_mib"], now=now)
        reasons = []
        if budget["observed_budget_fit"] is None or not budget["active_jobs_known"]:
            reasons.append("missing, invalid or stale required telemetry")
        for field, reason in (("ram_policy_mib", "host RAM ceiling"),
                              ("ram_available_mib", "available RAM"),
                              ("commit_headroom_mib", "commit headroom"),
                              ("vram_policy_mib", "VRAM ceiling")):
            if budget["shortfalls_mib"][field]:
                reasons.append(reason)
        result = {"mode": "shadow", "authorizes_dispatch": False,
                  "recommendation": "HOLD" if reasons else "WOULD_FIT",
                  "reasons": reasons, "forecast": forecast, "budget_observation": budget}
        safe_snapshot = asdict(snapshot)
        for field in ("captured_at", "ram_used_mib", "ram_available_mib",
                      "commit_headroom_mib", "vram_used_mib"):
            if not _number(safe_snapshot[field]):
                safe_snapshot[field] = None
        with closing(self._connect()) as db, db:
            db.execute("INSERT INTO governor_predictions(ts,workload_key,snapshot_json,result_json) VALUES(?,?,?,?)",
                       (time.time(), key, json.dumps(safe_snapshot, allow_nan=False),
                        json.dumps(result, allow_nan=False)))
        return result


def cli_main(argv: list[str] | None = None) -> int:
    """Read-only live shadow assessment; no model, process, or service control."""
    import argparse
    from .backends import state_dir
    from .governor_telemetry import live_processes

    parser = argparse.ArgumentParser(prog="ai-forge governor")
    parser.add_argument("--model", required=True)
    parser.add_argument("--quantization", required=True)
    parser.add_argument("--runtime", required=True)
    parser.add_argument("--context", required=True, type=int)
    parser.add_argument("--agent", required=True)
    parser.add_argument("--job-type", required=True)
    parser.add_argument("--residency", choices=("cold", "warm"), required=True)
    parser.add_argument("--ram-mib", type=float, required=True, help="conservative incremental peak estimate")
    parser.add_argument("--vram-mib", type=float, required=True, help="conservative incremental peak estimate")
    args = parser.parse_args(argv)
    job = Workload(args.model, args.quantization, args.runtime, args.context,
                   args.agent, args.job_type, args.residency, args.ram_mib, args.vram_mib)
    try:
        job.key()
        snapshot = live_snapshot()
        result = ShadowGovernor(state_dir() / "governor-shadow.sqlite3").recommend(job, snapshot)
        budgets = {
            "ram_policy_remaining_mib": max(0, RAM_CAP_MIB - snapshot.ram_used_mib)
            if _number(snapshot.ram_used_mib) else None,
            "vram_remaining_if_external_mib": max(0, VRAM_CAPS_MIB["external"] - snapshot.vram_used_mib)
            if _number(snapshot.vram_used_mib) else None,
        }
        print(json.dumps({"snapshot": asdict(snapshot), "observed_budgets": budgets,
                          "process_observations": live_processes(), **result},
                         indent=2, allow_nan=False))
    except (ValueError, sqlite3.Error, OSError) as exc:
        print(json.dumps({"mode": "shadow", "authorizes_dispatch": False,
                          "recommendation": "HOLD", "error": str(exc)}))
        return 2
    return 0
