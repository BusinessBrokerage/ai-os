"""Fixture-only durable job identities and fail-closed reconciliation."""
from __future__ import annotations

import ctypes
import os
import sqlite3
import sys
import time
import uuid
from contextlib import closing
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


@dataclass(frozen=True)
class ProcessIdentity:
    platform: str
    pid: int
    epoch: str
    birth: str


def linux_identity(pid: int, proc: Path = Path("/proc")) -> ProcessIdentity | None:
    """PID, boot UUID and kernel start ticks; unavailable/dead is unknown."""
    if type(pid) is not int or pid <= 0:
        return None
    try:
        boot_file = proc / "sys/kernel/random/boot_id"
        boot = str(uuid.UUID(boot_file.read_text(encoding="ascii").strip()))
        def start_ticks():
            raw = (proc / str(pid) / "stat").read_text(encoding="utf-8")
            if not raw.startswith(f"{pid} (") or ") " not in raw:
                raise ValueError("invalid proc stat")
            fields = raw[raw.rfind(")") + 2:].split()
            if len(fields) <= 19 or fields[0] not in ("R", "S", "D", "T", "t", "W", "K", "P", "I"):
                raise ValueError("exited or incomplete process")
            ticks = int(fields[19])
            if ticks <= 0:
                raise ValueError("invalid process start ticks")
            return ticks
        first = start_ticks()
        second = start_ticks()
        if first != second or str(uuid.UUID(boot_file.read_text(encoding="ascii").strip())) != boot:
            return None
        return ProcessIdentity("linux", pid, boot, str(first))
    except (OSError, UnicodeError, ValueError, IndexError):
        return None


class _FileTime(ctypes.Structure):
    _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]


def windows_identity(pid: int) -> ProcessIdentity | None:
    """Query creation FILETIME through a process handle; unknown is not exit."""
    if os.name != "nt" or type(pid) is not int or not 0 < pid <= 0xffffffff:
        return None
    try:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(_FileTime)] * 4
        kernel.GetProcessTimes.restype = wintypes.BOOL
        kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel.WaitForSingleObject.restype = wintypes.DWORD
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel.CloseHandle.restype = wintypes.BOOL
        handle = kernel.OpenProcess(0x1000 | 0x100000, False, pid)
        if not handle:
            return None
        try:
            creation, exit_time, kernel_time, user_time = (_FileTime() for _ in range(4))
            if (not kernel.GetProcessTimes(handle, ctypes.byref(creation), ctypes.byref(exit_time),
                                           ctypes.byref(kernel_time), ctypes.byref(user_time))
                    or kernel.WaitForSingleObject(handle, 0) != 258):
                return None
            birth = (creation.high << 32) | creation.low
            if not birth:
                return None
            return ProcessIdentity("windows", pid, "windows-filetime-v1", str(birth))
        finally:
            kernel.CloseHandle(handle)
    except (AttributeError, OSError, ValueError):
        return None


def process_identity(pid: int) -> ProcessIdentity | None:
    if os.name == "nt":
        return windows_identity(pid)
    if sys.platform.startswith("linux"):
        return linux_identity(pid)
    return None


class ShadowJobJournal:
    """Crash-persistent fixture, with no release, launch or dispatch authority."""

    def __init__(self, path: Path):
        self.path = Path(path).resolve()

    @classmethod
    def create_fixture(cls, path: Path) -> "ShadowJobJournal":
        journal = cls(path)
        with journal.path.open("xb"):
            pass
        with closing(sqlite3.connect(journal.path)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE jobs(
                job_id TEXT PRIMARY KEY, reservation TEXT UNIQUE NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('PENDING','OBSERVED','UNCERTAIN')),
                platform TEXT, pid INTEGER, epoch TEXT, birth TEXT, updated REAL NOT NULL)""")
            db.execute("""CREATE TABLE events(
                id INTEGER PRIMARY KEY, job_id TEXT NOT NULL, state TEXT NOT NULL,
                reason TEXT NOT NULL, ts REAL NOT NULL)""")
            db.execute("PRAGMA user_version=1")
        return journal

    def _connect(self):
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=10,
                             isolation_level=None)
        try:
            db.execute("PRAGMA synchronous=FULL")
            if db.execute("PRAGMA user_version").fetchone()[0] != 1:
                raise sqlite3.DatabaseError("unknown job journal")
            return db
        except BaseException:
            db.close()
            raise

    def begin_fixture(self, job_id: str, reservation: str) -> None:
        if (not isinstance(job_id, str) or not job_id.strip() or len(job_id) > 200
                or not isinstance(reservation, str) or not reservation.strip() or len(reservation) > 200):
            raise ValueError("invalid job or reservation")
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                now = time.time()
                db.execute("INSERT INTO jobs(job_id,reservation,state,updated) VALUES(?,?,'PENDING',?)",
                           (job_id, reservation, now))
                db.execute("INSERT INTO events(job_id,state,reason,ts) VALUES(?,'PENDING','created',?)", (job_id, now))
                db.commit()
            except BaseException:
                db.rollback()
                raise

    def bind_fixture(self, job_id: str, pid: int, *, probe: Callable = process_identity) -> dict:
        if type(pid) is not int or pid <= 0:
            raise ValueError("invalid PID")
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("SELECT state FROM jobs WHERE job_id=?", (job_id,)).fetchone()
                if row != ("PENDING",):
                    raise ValueError("job not pending")
                first, second = probe(pid), probe(pid)
                valid = (isinstance(first, ProcessIdentity) and first == second and first.pid == pid
                         and first.platform in ("windows", "linux")
                         and isinstance(first.epoch, str) and bool(first.epoch)
                         and isinstance(first.birth, str) and first.birth.isascii()
                         and first.birth.isdigit() and int(first.birth) > 0)
                state = "OBSERVED" if valid else "UNCERTAIN"
                now = time.time()
                db.execute("UPDATE jobs SET state=?,platform=?,pid=?,epoch=?,birth=?,updated=? WHERE job_id=?",
                           (state, first.platform if valid else None, pid,
                            first.epoch if valid else None, first.birth if valid else None, now, job_id))
                db.execute("INSERT INTO events(job_id,state,reason,ts) VALUES(?,?,?,?)",
                           (job_id, state, "identity_observed" if valid else "identity_unknown", now))
                db.commit()
                return {"state": state, "authorizes_dispatch": False, "releases_resources": False}
            except BaseException:
                db.rollback()
                raise

    def reconcile_fixture(self, *, probe: Callable = process_identity) -> list[dict]:
        """Never delete entries or clear uncertainty, even when a PID disappears."""
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                rows = db.execute("SELECT job_id,state,platform,pid,epoch,birth FROM jobs ORDER BY job_id").fetchall()
                result = []
                for job_id, state, platform, pid, epoch, birth in rows:
                    new_state = state
                    if state == "PENDING":
                        new_state = "UNCERTAIN"
                    elif state == "OBSERVED":
                        expected = ProcessIdentity(platform, pid, epoch, birth)
                        if probe(pid) != expected:
                            new_state = "UNCERTAIN"
                    if new_state != state:
                        now = time.time()
                        db.execute("UPDATE jobs SET state=?,updated=? WHERE job_id=?", (new_state, now, job_id))
                        db.execute("INSERT INTO events(job_id,state,reason,ts) VALUES(?,?,?,?)",
                                   (job_id, new_state, "restart_or_identity_unverified", now))
                    result.append({"job_id": job_id, "state": new_state,
                                   "authorizes_dispatch": False, "releases_resources": False})
                db.commit()
                return result
            except BaseException:
                db.rollback()
                raise
