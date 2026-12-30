"""Fixture-only atomic managed-job/reservation store, never an admission gate."""
from __future__ import annotations

import hashlib
import json
import math
import re
import stat
import sqlite3
import time
import uuid
from contextlib import closing
from pathlib import Path
from typing import Callable

from .governor import RAM_CAP_MIB, VRAM_CAPS_MIB, Snapshot, _number, observed_resource_shortfalls
from .governor_jobs import ProcessIdentity, process_identity

_APP_ID = 0x41494F53


def _insert_job(db: sqlite3.Connection, values: tuple) -> None:
    db.execute("""INSERT INTO managed_jobs
        (job_id,token,state,ram_mib,vram_mib,gpu,created,updated,
         owner_platform,owner_pid,owner_epoch,owner_birth)
        VALUES(?,?,'PENDING',?,?,?,?,?,?,?,?,?)""", values)


def _valid_owner(owner: ProcessIdentity | None) -> bool:
    return (isinstance(owner, ProcessIdentity) and owner.platform in ("windows", "linux")
            and type(owner.pid) is int and 0 < owner.pid <= 0xffffffff
            and isinstance(owner.epoch, str) and 0 < len(owner.epoch) <= 64
            and isinstance(owner.birth, str) and 0 < len(owner.birth) <= 32
            and owner.birth.isascii() and owner.birth.isdigit() and bool(owner.birth.lstrip("0")))


def _check_owner(expected: ProcessIdentity | None, verify_owner: Callable | None) -> None:
    if expected is None:
        if verify_owner is not None:
            raise PermissionError("unexpected owner verification for unowned fixture")
    elif not _valid_owner(expected) or not callable(verify_owner) or verify_owner() != expected:
        raise PermissionError("fixture reservation owner identity mismatch")


def _owner_from_row(row: tuple) -> ProcessIdentity | None:
    return None if all(value is None for value in row) else ProcessIdentity(*row)


def _created_reason(owner: ProcessIdentity | None) -> str:
    if owner is None:
        return "created"
    identity = json.dumps([owner.platform, owner.pid, owner.epoch, owner.birth],
                          separators=(",", ":")).encode("utf-8")
    return "owned_created:" + hashlib.sha256(identity).hexdigest()


def _has_uncertain_job(db: sqlite3.Connection) -> bool:
    return db.execute("SELECT 1 FROM managed_jobs WHERE state='UNCERTAIN' LIMIT 1").fetchone() is not None


def _budget_hold_reason(snap: Snapshot, *, ram: int, vram: int,
                        gpu: bool, reserved_gpu: int, now: float) -> str:
    """Use shared observational arithmetic; fixture inventory is still required."""
    observation = observed_resource_shortfalls(snap, ram_mib=ram, vram_mib=vram, now=now)
    if observation["observed_budget_fit"] is None or not observation["active_jobs_known"]:
        return "telemetry unavailable or stale"
    if not observation["observed_budget_fit"] or (gpu and reserved_gpu):
        return "insufficient budget or GPU slot"
    return ""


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
                            platform,pid,epoch,birth,created,updated,
                            owner_platform,owner_pid,owner_epoch,owner_birth FROM managed_jobs"""):
        job_id, token, state, ram, vram, gpu, platform, pid, epoch, birth, created, updated = row[:12]
        owner = _owner_from_row(row[12:])
        if owner is not None and not _valid_owner(owner):
            invalid()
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
        if (not history or history[0] != ("PENDING", _created_reason(owner), created)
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


def _inventory_rows(db: sqlite3.Connection) -> list[tuple]:
    """Bound and validate the inventory in the caller's current transaction."""
    if (db.execute("SELECT 1 FROM managed_jobs LIMIT 1 OFFSET 4096").fetchone()
            or db.execute("SELECT 1 FROM events LIMIT 1 OFFSET 12288").fetchone()):
        raise sqlite3.DatabaseError("inventory exceeds fixture bounds")
    _validate_journal(db)
    return db.execute("""SELECT job_id,state,gpu,owner_platform,owner_pid,
        owner_epoch,owner_birth,platform,pid,epoch,birth FROM managed_jobs
        LIMIT 4096""").fetchall()

def _initialize_managed_schema(db, store_id):
    """Shared fresh-schema statements; caller owns transaction."""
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
        owner_platform TEXT, owner_pid INTEGER, owner_epoch TEXT, owner_birth TEXT,
        created REAL NOT NULL, updated REAL NOT NULL)""")
    db.execute("""CREATE TABLE events (
        id INTEGER PRIMARY KEY, job_id TEXT NOT NULL REFERENCES managed_jobs(job_id),
        state TEXT NOT NULL, reason TEXT NOT NULL, ts REAL NOT NULL)""")
    db.execute(f"PRAGMA application_id={_APP_ID}")
    db.execute("PRAGMA user_version=3")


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
                or db.execute("PRAGMA user_version").fetchone()[0] != 3):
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
            _initialize_managed_schema(db, store_id)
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

    def inventory_rows_fixture(self) -> list[tuple]:
        """One validated, read-only snapshot; never return reservation tokens."""
        self._check_path()
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True,
                                     timeout=1, isolation_level=None)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            self._check_store(db)
            rows = _inventory_rows(db)
            self._check_store(db)
            return rows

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
            if _has_uncertain_job(db):
                return {"mode": "shadow_preview", "decision": "HOLD", "reason": "unresolved job",
                        "authorizes_dispatch": False, "releases_resources": False}
            old_ram, old_vram, old_gpu = db.execute(
                "SELECT COALESCE(SUM(ram_mib),0),COALESCE(SUM(vram_mib),0),COALESCE(SUM(gpu),0) FROM managed_jobs"
            ).fetchone()
            snap = sample()
            now = time.time()
            reason = _budget_hold_reason(snap, ram=old_ram + ram, vram=old_vram + vram,
                                         gpu=gpu, reserved_gpu=old_gpu, now=now)
            self._check_store(db)
            return {"mode": "shadow_preview", "decision": "HOLD" if reason else "WOULD_FIT",
                    "reason": reason, "authorizes_dispatch": False, "releases_resources": False}

    def begin_fixture(self, *, job_id: str, ram_mib: float, vram_mib: float,
                      gpu: bool, sample: Callable[[], Snapshot], owner: ProcessIdentity | None = None,
                      verify_owner: Callable | None = None) -> dict:
        return self._begin_fixture(job_id=job_id, ram_mib=ram_mib, vram_mib=vram_mib,
                                   gpu=gpu, sample=sample, owner=owner, verify_owner=verify_owner)

    def begin_inventory_fixture(self, *, job_id: str, ram_mib: float, vram_mib: float,
                                gpu: bool, expected_store_id: str, reports, scan,
                                snapshot: Snapshot, generation, started_at, source_pins,
                                source_owner_pins, candidate_source, owner: ProcessIdentity,
                                verify_owner: Callable) -> dict:
        """Compare controller-pinned fixture inventory and reserve atomically.

        This deliberately accepts only fixture observations, not live authority,
        and performs no collector I/O or dispatch under the write lock.
        """
        from .governor_inventory import SOURCES, _compare, _compare_owner_pins

        def hold(reason):
            return {"decision": "HOLD", "reason": reason, "authorizes_dispatch": False,
                    "releases_resources": False, "inventory_verified": False}

        if type(expected_store_id) is not str or expected_store_id != self.store_id:
            return hold("unavailable or unpinned journal")
        if (type(source_pins) is not dict or len(source_pins) > 4096
                or type(source_owner_pins) is not dict or len(source_owner_pins) != len(SOURCES)):
            return hold("missing source pins")
        # Freeze the independent controller maps before taking the write lock.
        source_pins, source_owner_pins = source_pins.copy(), source_owner_pins.copy()
        if not _valid_owner(owner) or not callable(verify_owner):
            return hold("candidate owner identity unavailable")

        def inventory_check(rows, snap, now):
            reason = _compare(rows, reports, scan, snap, generation, started_at, now, source_pins)
            if reason:
                return reason
            return _compare_owner_pins(reports, source_owner_pins, candidate_source, owner)

        try:
            result = self._begin_fixture(job_id=job_id, ram_mib=ram_mib, vram_mib=vram_mib,
                                         gpu=gpu, sample=lambda: snapshot, owner=owner,
                                         verify_owner=verify_owner, inventory_check=inventory_check)
        except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError,
                RuntimeError, LookupError, AttributeError):
            return hold("inventory reservation rejected")
        return {**result, "releases_resources": False, "inventory_verified": False}

    def _begin_fixture(self, *, job_id: str, ram_mib: float, vram_mib: float,
                       gpu: bool, sample: Callable[[], Snapshot], owner: ProcessIdentity | None,
                       verify_owner: Callable | None, inventory_check: Callable | None = None,
                       record_claim: Callable | None = None,
                       before_commit: Callable | None = None) -> dict:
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
                rows = _inventory_rows(db) if inventory_check is not None else None
                if rows is None:
                    _validate_journal(db)
                elif len(rows) >= 4096:
                    db.rollback()
                    return {"decision": "HOLD", "reason": "inventory exceeds fixture bounds", "authorizes_dispatch": False}
                if _has_uncertain_job(db):
                    db.rollback()
                    return {"decision": "HOLD", "reason": "unresolved job", "authorizes_dispatch": False}
                if db.execute("SELECT 1 FROM managed_jobs WHERE job_id=?", (job_id,)).fetchone():
                    db.rollback()
                    return {"decision": "HOLD", "reason": "duplicate job", "authorizes_dispatch": False}
                _check_owner(owner, verify_owner)
                snap = sample()
                now = time.time()
                if inventory_check is not None:
                    reason = inventory_check(rows, snap, now)
                    if reason:
                        db.rollback()
                        return {"decision": "HOLD", "reason": reason, "authorizes_dispatch": False}
                old_ram, old_vram, old_gpu = db.execute(
                    "SELECT COALESCE(SUM(ram_mib),0),COALESCE(SUM(vram_mib),0),COALESCE(SUM(gpu),0) FROM managed_jobs"
                ).fetchone()
                reason = _budget_hold_reason(snap, ram=old_ram + ram, vram=old_vram + vram,
                                             gpu=gpu, reserved_gpu=old_gpu, now=now)
                if reason:
                    db.rollback()
                    return {"decision": "HOLD", "reason": reason, "authorizes_dispatch": False}
                token = uuid.uuid4().hex
                owner_values = (owner.platform, owner.pid, owner.epoch, owner.birth) if owner else (None,) * 4
                _insert_job(db, (job_id, token, ram, vram, int(gpu), now, now, *owner_values))
                db.execute("INSERT INTO events(job_id,state,reason,ts) VALUES(?,'PENDING',?,?)",
                           (job_id, _created_reason(owner), now))
                # Internal service-owned storage hook only; never accepts wire
                # callbacks. Protected v4 draft binds the request in this same
                # transaction. Existing fixture callers leave it unset.
                if record_claim is not None:
                    record_claim(db)
                _check_owner(owner, verify_owner)
                self._check_store(db)
                if inventory_check is not None:
                    # Compare the same pre-insert rows under this write lock;
                    # never report a fresh inventory statement for a new job.
                    commit_now = time.time()
                    reason = (inventory_check(rows, snap, commit_now)
                              or _budget_hold_reason(snap, ram=old_ram + ram, vram=old_vram + vram,
                                                     gpu=gpu, reserved_gpu=old_gpu, now=commit_now))
                    if reason:
                        db.rollback()
                        return {"decision": "HOLD", "reason": reason, "authorizes_dispatch": False}
                    self._check_store(db)
                # Private fixture callback only: final monotonic deadline check
                # after all storage verification, immediately before commit.
                if before_commit is not None:
                    before_commit()
                db.commit()
                return {"decision": "SHADOW_RESERVED", "token": token,
                        "authorizes_dispatch": False, "releases_resources": False}
            except BaseException:
                db.rollback()
                raise

    def bind_fixture(self, job_id: str, pid: int, *, probe: Callable = process_identity,
                     verify_owner: Callable | None = None) -> dict:
        if type(pid) is not int or pid <= 0:
            raise ValueError("invalid PID")
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                self._check_store(db)
                _validate_journal(db)
                if db.execute("SELECT state FROM managed_jobs WHERE job_id=?", (job_id,)).fetchone() != ("PENDING",):
                    raise ValueError("job not pending")
                owner = _owner_from_row(db.execute("SELECT owner_platform,owner_pid,owner_epoch,owner_birth "
                                                  "FROM managed_jobs WHERE job_id=?", (job_id,)).fetchone())
                _check_owner(owner, verify_owner)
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
                _check_owner(owner, verify_owner)
                self._check_store(db)
                db.commit()
                return {"state": state, "authorizes_dispatch": False, "releases_resources": False}
            except BaseException:
                db.rollback()
                raise

    @staticmethod
    def _reconcile_rows(db, probe):
        """Reconcile within caller-owned transaction; never commit or release."""
        _validate_journal(db)
        rows = db.execute("SELECT job_id,state,platform,pid,epoch,birth,owner_platform,owner_pid,owner_epoch,owner_birth FROM managed_jobs ORDER BY job_id").fetchall()
        result = []
        for row in rows:
            job_id, state, platform, pid, epoch, birth = row[:6]
            owner = _owner_from_row(row[6:])
            new_state = state
            if state == "PENDING" or (state == "OBSERVED" and (
                    probe(pid) != ProcessIdentity(platform, pid, epoch, birth)
                    or (owner is not None and probe(owner.pid) != owner))):
                new_state = "UNCERTAIN"
            if new_state != state:
                now = time.time()
                db.execute("UPDATE managed_jobs SET state=?,updated=? WHERE job_id=?", (new_state, now, job_id))
                db.execute("INSERT INTO events(job_id,state,reason,ts) VALUES(?,?,?,?)",
                           (job_id, new_state, "restart_or_identity_unverified", now))
            result.append({"job_id": job_id, "state": new_state,
                           "authorizes_dispatch": False, "releases_resources": False})
        return result

    def reconcile_fixture(self, *, probe: Callable = process_identity) -> list[dict]:
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                self._check_store(db)
                result = self._reconcile_rows(db, probe)
                self._check_store(db)
                db.commit()
                return result
            except BaseException:
                db.rollback()
                raise
