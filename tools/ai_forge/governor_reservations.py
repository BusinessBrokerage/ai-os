"""Fixture-only reservation transaction candidate. Never authorizes real work."""
from __future__ import annotations

import math
import sqlite3
import time
import uuid
from contextlib import closing
from pathlib import Path
from typing import Callable

from .governor import RAM_CAP_MIB, VRAM_CAPS_MIB, Snapshot, _number


class ShadowReservations:
    """Conservative durable accounting for cooperating test clients of one DB.

    The caller-selected database and supplied readings are not authenticated.
    Nothing here is an OS resource lock or dispatch authorization.
    """

    def __init__(self, path: Path):
        self.path = Path(path).resolve()

    @classmethod
    def create_fixture(cls, path: Path) -> "ShadowReservations":
        """Create a new fixture store only; never silently recreate lost state."""
        instance = cls(path)
        fd = instance.path.open("xb")
        fd.close()
        with closing(sqlite3.connect(instance.path)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE reservations (
                token TEXT PRIMARY KEY, job_id TEXT UNIQUE NOT NULL,
                ram_mib INTEGER NOT NULL CHECK(ram_mib >= 0),
                vram_mib INTEGER NOT NULL CHECK(vram_mib >= 0),
                gpu INTEGER NOT NULL CHECK(gpu IN (0,1)),
                created REAL NOT NULL)""")
            db.execute("PRAGMA user_version=1")
        return instance

    def _connect(self):
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=10,
                             isolation_level=None)
        try:
            db.execute("PRAGMA synchronous=FULL")
            if db.execute("PRAGMA user_version").fetchone()[0] != 1:
                raise sqlite3.DatabaseError("unknown or uninitialized reservation store")
            return db
        except BaseException:
            db.close()
            raise

    def try_reserve(self, *, job_id: str, ram_mib: float, vram_mib: float,
                    gpu: bool, sample: Callable[[], Snapshot]) -> dict:
        if not isinstance(job_id, str) or not job_id.strip() or len(job_id) > 200:
            raise ValueError("invalid job identity")
        if not _number(ram_mib) or not _number(vram_mib) or type(gpu) is not bool:
            raise ValueError("invalid reservation")
        if (not gpu and vram_mib != 0) or ram_mib > RAM_CAP_MIB or vram_mib > 5300:
            raise ValueError("invalid reservation requirements")
        ram, vram = math.ceil(ram_mib), math.ceil(vram_mib)
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                if db.execute("SELECT 1 FROM reservations WHERE job_id=?", (job_id,)).fetchone():
                    db.rollback()
                    return {"decision": "HOLD", "reason": "duplicate job", "authorizes_dispatch": False}
                snap = sample()
                now = time.time()
                values = (snap.captured_at, snap.ram_used_mib, snap.ram_available_mib,
                          snap.commit_headroom_mib, snap.vram_used_mib)
                if (any(not _number(x) for x in values) or not 0 <= now - snap.captured_at <= 5
                        or snap.display not in VRAM_CAPS_MIB or snap.active_jobs_known is not True):
                    db.rollback()
                    return {"decision": "HOLD", "reason": "telemetry unavailable or stale", "authorizes_dispatch": False}
                reserved_ram, reserved_vram, gpu_count = db.execute(
                    "SELECT COALESCE(SUM(ram_mib),0), COALESCE(SUM(vram_mib),0), COALESCE(SUM(gpu),0) FROM reservations"
                ).fetchone()
                total_ram = reserved_ram + ram
                total_vram = reserved_vram + vram
                if (snap.ram_used_mib + total_ram > RAM_CAP_MIB
                        or total_ram > snap.ram_available_mib
                        or total_ram > snap.commit_headroom_mib
                        or snap.vram_used_mib + total_vram > VRAM_CAPS_MIB[snap.display]
                        or (gpu and gpu_count)):
                    db.rollback()
                    return {"decision": "HOLD", "reason": "insufficient budget or GPU slot", "authorizes_dispatch": False}
                token = uuid.uuid4().hex
                db.execute("INSERT INTO reservations VALUES(?,?,?,?,?,?)",
                           (token, job_id, ram, vram, int(gpu), now))
                db.commit()
                return {"decision": "SHADOW_RESERVED", "token": token, "authorizes_dispatch": False}
            except BaseException:
                db.rollback()
                raise

    def release_fixture(self, token: str) -> bool:
        """Explicit test release only; no PID/timeout-based automatic cleanup."""
        if not isinstance(token, str) or not token:
            raise ValueError("invalid token")
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                cursor = db.execute("DELETE FROM reservations WHERE token=?", (token,))
                db.commit()
                return cursor.rowcount == 1
            except BaseException:
                db.rollback()
                raise
