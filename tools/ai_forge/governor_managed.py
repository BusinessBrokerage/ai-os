"""Fixture-only atomic managed-job/reservation store, never an admission gate."""
from __future__ import annotations

import math
import re
import stat
import sqlite3
import time
import uuid
from contextlib import closing
from pathlib import Path
from typing import Callable

from .governor import RAM_CAP_MIB, VRAM_CAPS_MIB, Snapshot, _number
from .governor_jobs import ProcessIdentity, process_identity

_APP_ID = 0x41494F53


def _insert_job(db: sqlite3.Connection, values: tuple) -> None:
    db.execute("""INSERT INTO managed_jobs
        (job_id,token,state,ram_mib,vram_mib,gpu,created,updated)
        VALUES(?,?,'PENDING',?,?,?,?,?)""", values)


def _validate_journal(db: sqlite3.Connection) -> None:
    """Check semantic consistency inside the caller's existing transaction.

    This detects inconsistent fixture records, not malicious deletion of a
    complete job and its history or proof of a real workload's ownership.
    """
    def invalid():
        raise sqlite3.DatabaseError("inconsistent managed-job journal")

    events = {}
    for job_id, state, reason, ts in db.execute(
            "SELECT job_id,state,reason,ts FROM events ORDER BY id"):
        if not isinstance(job_id, str) or not _number(ts):
            invalid()
        history = events.setdefault(job_id, [])
        history.append((state, reason, ts))
        if len(history) > 3:
            invalid()

    tokens = set()
    total_ram = total_vram = total_gpu = 0
    for row in db.execute("""SELECT job_id,token,state,ram_mib,vram_mib,gpu,
                            platform,pid,epoch,birth,created,updated FROM managed_jobs"""):
        job_id, token, state, ram, vram, gpu, platform, pid, epoch, birth, created, updated = row
        if (not isinstance(job_id, str) or not job_id.strip() or len(job_id) > 200
                or not isinstance(token, str) or not token or token in tokens
                or type(ram) is not int or not 0 <= ram <= RAM_CAP_MIB
                or type(vram) is not int or not 0 <= vram <= VRAM_CAPS_MIB["internal"]
                or type(gpu) is not int or gpu not in (0, 1) or (not gpu and vram)
                or not _number(created) or not _number(updated)):
            invalid()
        tokens.add(token)
        total_ram += ram
        total_vram += vram
        total_gpu += gpu
        if total_ram > RAM_CAP_MIB or total_vram > VRAM_CAPS_MIB["internal"] or total_gpu > 1:
            invalid()

        history = events.pop(job_id, [])
        if (not history or history[0] != ("PENDING", "created", created)
                or history[-1][0] != state or history[-1][2] != updated):
            invalid()
        transitions = [(event_state, reason) for event_state, reason, _ts in history[1:]]
        observed = ("OBSERVED", "identity_observed")
        unknown = ("UNCERTAIN", "identity_unknown")
        restart = ("UNCERTAIN", "restart_or_identity_unverified")
        if transitions not in ([], [observed], [unknown], [restart], [observed, restart]):
            invalid()

        if observed in transitions:
            if (platform not in ("windows", "linux") or type(pid) is not int or pid <= 0
                    or not isinstance(epoch, str) or not epoch
                    or not isinstance(birth, str) or not birth.isascii()
                    or not birth.isdigit() or not birth.lstrip("0")):
                invalid()
        elif unknown in transitions:
            if (platform is not None or epoch is not None or birth is not None
                    or type(pid) is not int or pid <= 0):
                invalid()
        elif any(value is not None for value in (platform, pid, epoch, birth)):
            invalid()

    if events:
        invalid()


class ShadowManagedStore:
    """One fixture DB row is both the job and its indivisible reservation."""

    def __init__(self, path: Path, *, expected_store_id: str | None = None):
        # A path-only open is a fixture convenience, not a trusted restart.
        # The controller can independently retain expected_store_id.
        self.path = Path(path).resolve()
        self._file_id = self._path_identity()
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True,
                                     timeout=1, isolation_level=None)) as db:
            db.execute("BEGIN")
            self._store_id = self._read_store_id(db)
            self._check_path()
        if expected_store_id is not None and expected_store_id != self._store_id:
            raise sqlite3.DatabaseError("managed store identity mismatch")

    @property
    def store_id(self) -> str:
        return self._store_id

    def _path_identity(self):
        try:
            info = self.path.lstat()
        except OSError as exc:
            raise sqlite3.OperationalError("managed store unavailable") from exc
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not info.st_ino:
            raise sqlite3.DatabaseError("managed store file identity unavailable")
        return info.st_dev, info.st_ino

    def _check_path(self):
        if self._path_identity() != self._file_id:
            raise sqlite3.DatabaseError("managed store file replaced")

    @staticmethod
    def _read_store_id(db):
        if (db.execute("PRAGMA application_id").fetchone()[0] != _APP_ID
                or db.execute("PRAGMA user_version").fetchone()[0] != 2):
            raise sqlite3.DatabaseError("unknown managed-job store")
        rows = db.execute("SELECT singleton,store_id FROM fixture_identity LIMIT 2").fetchall()
        if (len(rows) != 1 or rows[0][0] != 1 or
                not isinstance(rows[0][1], str) or
                not re.fullmatch(r"[0-9a-f]{32}", rows[0][1])):
            raise sqlite3.DatabaseError("invalid managed store identity")
        return rows[0][1]

    def _check_store(self, db):
        self._check_path()
        if self._read_store_id(db) != self._store_id:
            raise sqlite3.DatabaseError("managed store identity mismatch")
        self._check_path()

    @classmethod
    def create_fixture(cls, path: Path) -> "ShadowManagedStore":
        path = Path(path).resolve()
        store_id = uuid.uuid4().hex
        with path.open("xb"):
            pass
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE fixture_identity (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                store_id TEXT NOT NULL)""")
            db.execute("INSERT INTO fixture_identity VALUES(1,?)", (store_id,))
            db.execute("""CREATE TABLE managed_jobs (
                job_id TEXT PRIMARY KEY, token TEXT UNIQUE NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('PENDING','OBSERVED','UNCERTAIN')),
                ram_mib INTEGER NOT NULL CHECK(ram_mib>=0),
                vram_mib INTEGER NOT NULL CHECK(vram_mib>=0),
                gpu INTEGER NOT NULL CHECK(gpu IN (0,1)),
                platform TEXT, pid INTEGER, epoch TEXT, birth TEXT,
                created REAL NOT NULL, updated REAL NOT NULL)""")
            db.execute("""CREATE TABLE events (
                id INTEGER PRIMARY KEY, job_id TEXT NOT NULL REFERENCES managed_jobs(job_id),
                state TEXT NOT NULL, reason TEXT NOT NULL, ts REAL NOT NULL)""")
            db.execute(f"PRAGMA application_id={_APP_ID}")
            db.execute("PRAGMA user_version=2")
        return cls(path, expected_store_id=store_id)

    def _connect(self):
        self._check_path()
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=10,
                             isolation_level=None)
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA foreign_keys=ON")
            self._check_store(db)
            return db
        except BaseException:
            db.close()
            raise

    def preview_fixture(self, *, ram_mib: float, vram_mib: float, gpu: bool,
                        sample: Callable[[], Snapshot]) -> dict:
        """Read-only advisory snapshot; no reservation or dispatch permission."""
        if (not _number(ram_mib) or not _number(vram_mib) or type(gpu) is not bool
                or (not gpu and vram_mib != 0) or ram_mib > RAM_CAP_MIB or vram_mib > 5300):
            raise ValueError("invalid resource requirements")
        ram, vram = math.ceil(ram_mib), math.ceil(vram_mib)
        self._check_path()
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True,
                                     timeout=1, isolation_level=None)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            self._check_store(db)
            _validate_journal(db)
            old_ram, old_vram, old_gpu = db.execute(
                "SELECT COALESCE(SUM(ram_mib),0),COALESCE(SUM(vram_mib),0),COALESCE(SUM(gpu),0) FROM managed_jobs"
            ).fetchone()
            snap = sample()
            now = time.time()
            values = (snap.captured_at, snap.ram_used_mib, snap.ram_available_mib,
                      snap.commit_headroom_mib, snap.vram_used_mib)
            reason = ""
            if (any(not _number(x) for x in values) or not 0 <= now - snap.captured_at <= 5
                    or snap.display not in VRAM_CAPS_MIB or snap.active_jobs_known is not True):
                reason = "telemetry unavailable or stale"
            elif (snap.ram_used_mib + old_ram + ram > RAM_CAP_MIB
                  or old_ram + ram > snap.ram_available_mib
                  or old_ram + ram > snap.commit_headroom_mib
                  or snap.vram_used_mib + old_vram + vram > VRAM_CAPS_MIB[snap.display]
                  or (gpu and old_gpu)):
                reason = "insufficient budget or GPU slot"
            self._check_store(db)
            return {"mode": "shadow_preview", "decision": "HOLD" if reason else "WOULD_FIT",
                    "reason": reason, "authorizes_dispatch": False, "releases_resources": False}

    def begin_fixture(self, *, job_id: str, ram_mib: float, vram_mib: float,
                      gpu: bool, sample: Callable[[], Snapshot]) -> dict:
        if not isinstance(job_id, str) or not job_id.strip() or len(job_id) > 200:
            raise ValueError("invalid job identity")
        if not _number(ram_mib) or not _number(vram_mib) or type(gpu) is not bool:
            raise ValueError("invalid reservation")
        if (not gpu and vram_mib != 0) or ram_mib > RAM_CAP_MIB or vram_mib > 5300:
            raise ValueError("invalid resource requirements")
        ram, vram = math.ceil(ram_mib), math.ceil(vram_mib)
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                self._check_store(db)
                _validate_journal(db)
                if db.execute("SELECT 1 FROM managed_jobs WHERE job_id=?", (job_id,)).fetchone():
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
                old_ram, old_vram, old_gpu = db.execute(
                    "SELECT COALESCE(SUM(ram_mib),0),COALESCE(SUM(vram_mib),0),COALESCE(SUM(gpu),0) FROM managed_jobs"
                ).fetchone()
                total_ram, total_vram = old_ram + ram, old_vram + vram
                if (snap.ram_used_mib + total_ram > RAM_CAP_MIB
                        or total_ram > snap.ram_available_mib or total_ram > snap.commit_headroom_mib
                        or snap.vram_used_mib + total_vram > VRAM_CAPS_MIB[snap.display]
                        or (gpu and old_gpu)):
                    db.rollback()
                    return {"decision": "HOLD", "reason": "insufficient budget or GPU slot", "authorizes_dispatch": False}
                token = uuid.uuid4().hex
                _insert_job(db, (job_id, token, ram, vram, int(gpu), now, now))
                db.execute("INSERT INTO events(job_id,state,reason,ts) VALUES(?,'PENDING','created',?)", (job_id, now))
                self._check_store(db)
                db.commit()
                return {"decision": "SHADOW_RESERVED", "token": token,
                        "authorizes_dispatch": False, "releases_resources": False}
            except BaseException:
                db.rollback()
                raise

    def bind_fixture(self, job_id: str, pid: int, *, probe: Callable = process_identity) -> dict:
        if type(pid) is not int or pid <= 0:
            raise ValueError("invalid PID")
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                self._check_store(db)
                _validate_journal(db)
                if db.execute("SELECT state FROM managed_jobs WHERE job_id=?", (job_id,)).fetchone() != ("PENDING",):
                    raise ValueError("job not pending")
                first, second = probe(pid), probe(pid)
                valid = (isinstance(first, ProcessIdentity) and first == second and first.pid == pid
                         and first.platform in ("windows", "linux")
                         and isinstance(first.epoch, str) and bool(first.epoch)
                         and isinstance(first.birth, str) and first.birth.isascii()
                         and first.birth.isdigit() and int(first.birth) > 0)
                state, now = ("OBSERVED" if valid else "UNCERTAIN"), time.time()
                db.execute("""UPDATE managed_jobs SET state=?,platform=?,pid=?,epoch=?,birth=?,updated=?
                              WHERE job_id=?""", (state, first.platform if valid else None, pid,
                                                   first.epoch if valid else None,
                                                   first.birth if valid else None, now, job_id))
                db.execute("INSERT INTO events(job_id,state,reason,ts) VALUES(?,?,?,?)",
                           (job_id, state, "identity_observed" if valid else "identity_unknown", now))
                self._check_store(db)
                db.commit()
                return {"state": state, "authorizes_dispatch": False, "releases_resources": False}
            except BaseException:
                db.rollback()
                raise

    def reconcile_fixture(self, *, probe: Callable = process_identity) -> list[dict]:
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                self._check_store(db)
                _validate_journal(db)
                rows = db.execute("SELECT job_id,state,platform,pid,epoch,birth FROM managed_jobs ORDER BY job_id").fetchall()
                result = []
                for job_id, state, platform, pid, epoch, birth in rows:
                    new_state = state
                    if state == "PENDING" or (state == "OBSERVED" and probe(pid) != ProcessIdentity(platform, pid, epoch, birth)):
                        new_state = "UNCERTAIN"
                    if new_state != state:
                        now = time.time()
                        db.execute("UPDATE managed_jobs SET state=?,updated=? WHERE job_id=?", (new_state, now, job_id))
                        db.execute("INSERT INTO events(job_id,state,reason,ts) VALUES(?,?,?,?)",
                                   (job_id, new_state, "restart_or_identity_unverified", now))
                    result.append({"job_id": job_id, "state": new_state,
                                   "authorizes_dispatch": False, "releases_resources": False})
                self._check_store(db)
                db.commit()
                return result
            except BaseException:
                db.rollback()
                raise
