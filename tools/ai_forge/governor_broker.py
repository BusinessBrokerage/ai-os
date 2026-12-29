"""Unshipped Linux shadow listener; never grants permission to run workloads."""
from __future__ import annotations

import os
import re
import socket
import stat
import sys
from contextlib import closing
from pathlib import Path
from typing import BinaryIO

from .governor import live_snapshot
from .governor_ipc import handle_shadow_connection
from .governor_managed import ShadowManagedStore


def _validate_metadata(info: os.stat_result, *, directory: bool, private: bool) -> None:
    """Reject symlinks, non-root ownership and untrusted writable paths."""
    expected = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not expected or info.st_uid != 0:
        raise PermissionError("root-owned directory or regular file required")
    forbidden = 0o077 if private else 0o022
    if stat.S_IMODE(info.st_mode) & forbidden:
        raise PermissionError("insecure path permissions")
    if not directory and info.st_nlink != 1:
        raise PermissionError("hard-linked state file rejected")


def _validate_directory(path: Path) -> None:
    if not path.is_absolute():
        raise ValueError("absolute paths required")
    if ".." in path.parts:
        raise ValueError("parent traversal rejected")
    if path == Path(path.anchor):
        raise ValueError("private leaf directory required")
    current = Path(path.anchor)
    _validate_metadata(current.lstat(), directory=True, private=False)
    for index, part in enumerate(path.parts[1:]):
        current = current / part
        _validate_metadata(current.lstat(), directory=True, private=index == len(path.parts) - 2)


def _validate_database(path: Path) -> None:
    _validate_directory(path.parent)
    _validate_metadata(path.lstat(), directory=False, private=True)
    for suffix in ("-journal", "-wal", "-shm"):
        sidecar = Path(str(path) + suffix)
        try:
            info = sidecar.lstat()
        except FileNotFoundError:
            continue
        _validate_metadata(info, directory=False, private=True)


def _acquire_database_lock(path: Path) -> BinaryIO:
    """Hold an advisory Linux inode lock distinct from SQLite's record locks."""
    import fcntl

    handle = open(path, "rb", opener=lambda name, flags: os.open(
        name, flags | os.O_NOFOLLOW | os.O_CLOEXEC))
    try:
        opened = os.fstat(handle.fileno())
        _validate_metadata(opened, directory=False, private=True)
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = path.lstat()
        _validate_metadata(current, directory=False, private=True)
        if (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
            raise PermissionError("database inode changed during lock acquisition")
        return handle
    except BaseException:
        handle.close()
        raise


def _verify_locked_store(store: ShadowManagedStore, handle: BinaryIO) -> None:
    """The retained lock must protect the same inode as the pinned store."""
    store._check_path()
    opened = os.fstat(handle.fileno())
    if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1
            or (opened.st_dev, opened.st_ino) != store._file_id):
        raise PermissionError("locked database does not match pinned fixture store")
    store._check_path()


class ShadowBroker:
    """Root-only pre-provisioned Linux listener, not installed or production-ready."""

    def __init__(self, listener: socket.socket, store: ShadowManagedStore, database_lock: BinaryIO):
        self.listener = listener
        self.store = store
        self._database_lock = database_lock

    @classmethod
    def open(cls, *, socket_path: Path, database_path: Path, expected_store_id: str) -> "ShadowBroker":
        if not sys.platform.startswith("linux") or not hasattr(socket, "SO_PEERCRED"):
            raise RuntimeError("Linux SO_PEERCRED required")
        if os.geteuid() != 0:
            raise PermissionError("root-owned broker required")
        if type(expected_store_id) is not str or not re.fullmatch(r"[0-9a-f]{32}", expected_store_id):
            raise ValueError("controller-pinned store identity required")
        socket_path, database_path = Path(socket_path), Path(database_path)
        if not socket_path.is_absolute() or not database_path.is_absolute():
            raise ValueError("absolute paths required")
        _validate_directory(socket_path.parent)
        _validate_database(database_path)
        database_lock = _acquire_database_lock(database_path)
        listener = None
        try:
            # Recheck protected state after obtaining the single-broker lock.
            _validate_database(database_path)
            store = ShadowManagedStore(database_path, expected_store_id=expected_store_id)
            _verify_locked_store(store, database_lock)
            with closing(store._connect()) as db:
                if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                    raise RuntimeError("reservation database integrity failure")
                if db.execute("PRAGMA foreign_key_check").fetchall():
                    raise RuntimeError("managed-job database relationship failure")
                db.execute("SELECT token,job_id,state,ram_mib,vram_mib,gpu FROM managed_jobs LIMIT 1").fetchall()
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            # Never unlink a pre-existing endpoint, including stale sockets.
            listener.bind(str(socket_path))
            os.chmod(socket_path, 0o600)
            # Only the lock holder with a successfully bound private endpoint
            # may reconcile. No connection is accepted until this commits.
            store.reconcile_fixture()
            _verify_locked_store(store, database_lock)
            listener.listen(8)
            return cls(listener, store, database_lock)
        except BaseException:
            try:
                if listener is not None:
                    listener.close()
            finally:
                database_lock.close()
            raise

    def serve_once(self) -> None:
        _verify_locked_store(self.store, self._database_lock)
        conn, _address = self.listener.accept()
        with conn:
            _verify_locked_store(self.store, self._database_lock)
            handle_shadow_connection(conn, allowed_uids=frozenset({0}),
                                     store=self.store, sample=live_snapshot)

    def close(self) -> None:
        # Deliberately retain the socket path; operators must reconcile it.
        try:
            self.listener.close()
        finally:
            self._database_lock.close()
