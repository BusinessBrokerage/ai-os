"""Disposable non-elevated Windows broker rehearsal. Never grants admission."""
import ctypes
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from ctypes import wintypes as w
from pathlib import Path

from .governor_jobs import ProcessIdentity, windows_identity
from .governor_managed import ShadowManagedStore
from .governor_windows_fixture import (
    _Api, _INVALID, create_private_fixture_store, fixture_connected, fixture_name,
    fixture_peer, fixture_server, fixture_status_client, fixture_status_server,
)
from .governor_windows_principal import _current_token_groups


def _ordinary_user(api):
    # TokenElevation; reject impersonation, service groups and shared accounts.
    token = w.HANDLE()
    api.check(api.OpenProcessToken(api.GetCurrentProcess(), 8, ctypes.byref(token)))
    try:
        elevated, size = w.DWORD(), w.DWORD()
        api.check(api.GetTokenInformation(token, 20, ctypes.byref(elevated),
                                          ctypes.sizeof(elevated), ctypes.byref(size)))
        if size.value != ctypes.sizeof(elevated) or elevated.value or _current_token_groups() != ():
            raise PermissionError("requires an ordinary non-elevated process")
    finally:
        api.CloseHandle(token)
    sid = api.user_sid()
    if not sid.startswith("S-1-5-21-"):
        raise PermissionError("requires a user account")
    return sid


def _check_process(api, identity, sid):
    if not identity or windows_identity(identity.pid) != identity:
        raise PermissionError("process identity unavailable or changed")
    handle = api.OpenProcess(0x1000, False, identity.pid)
    api.check(handle)
    try:
        if api.user_sid(handle) != sid or windows_identity(identity.pid) != identity:
            raise PermissionError("process token or birth mismatch")
    finally:
        api.CloseHandle(handle)


def _check_acl(api, path, sid, *, directory=False):
    info = path.lstat()
    if (info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or not (stat.S_ISDIR(info.st_mode) if directory else
                    stat.S_ISREG(info.st_mode) and info.st_nlink == 1)):
        raise PermissionError("unexpected store object")
    # READ_CONTROL, share all, OPEN_EXISTING, open reparse point itself.
    handle = api.CreateFileW(str(path), 0x20000, 7, None, 3, 0x02200000, None)
    if handle == _INVALID:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        descriptor = ctypes.c_void_p()
        # SE_FILE_OBJECT; OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
        error = api.GetSecurityInfo(handle, 1, 5, None, None, None, None, ctypes.byref(descriptor))
        if error:
            raise ctypes.WinError(error)
        try:
            text = ctypes.c_void_p()
            api.check(api.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor, 1, 5, ctypes.byref(text), None))
            try:
                acl = "P(A;OICI;FA;;;" if directory else "(A;ID;FA;;;"
                if ctypes.wstring_at(text) != f"O:{sid}D:{acl}{sid})":
                    raise PermissionError("store owner or DACL mismatch")
            finally:
                api.LocalFree(text)
        finally:
            api.LocalFree(descriptor)
    finally:
        api.CloseHandle(handle)


def _check_store(api, store, sid):
    path = store.path
    _check_acl(api, path.parent, sid, directory=True)
    _check_acl(api, path, sid)
    with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as db:
        if db.execute("PRAGMA journal_mode").fetchone() != ("delete",):
            raise PermissionError("unexpected journal mode")
        # Exercise the actual rollback journal without committing probe data.
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute("CREATE TABLE rehearsal_probe (id INTEGER)")
            _check_acl(api, Path(str(path) + "-journal"), sid)
        finally:
            db.rollback()
    if set(path.parent.iterdir()) != {path}:
        raise PermissionError("unexpected SQLite sidecar")
    ShadowManagedStore(path, expected_store_id=store.store_id)


def _client(name, pid, epoch, birth):
    api = _Api()
    server = ProcessIdentity("windows", int(pid), epoch, birth)
    _check_process(api, server, _ordinary_user(api))
    print(json.dumps(fixture_status_client(name, server)))


def _exchange(api, sid):
    parent = windows_identity(os.getpid())
    _check_process(api, parent, sid)
    name = fixture_name()
    script = "import sys; from tools.ai_forge.governor_windows_harness import _client; _client(*sys.argv[1:])"
    with fixture_server(name) as pipe:
        with subprocess.Popen([sys.executable, "-B", "-c", script, name, str(parent.pid),
                               parent.epoch, parent.birth], cwd=Path(__file__).resolve().parents[2],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                peer = windows_identity(child.pid)
                _check_process(api, peer, sid)
                deadline = time.monotonic() + 5
                while not fixture_connected(pipe):
                    if child.poll() is not None or time.monotonic() >= deadline:
                        raise TimeoutError("fixture client did not connect")
                    time.sleep(0.01)
                fixture_peer(pipe, peer, server_end=True)
                _check_process(api, peer, sid)
                fixture_status_server(pipe, peer)
                output, _ = child.communicate(timeout=5)
                if child.returncode or json.loads(output) != {
                    "decision": "HOLD", "reason": "fixture-only",
                    "authorizes_dispatch": False, "releases_resources": False,
                }:
                    raise PermissionError("unexpected client result")
            finally:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=5)
    # First-instance creation fails if the previous server handle leaked.
    with fixture_server(name):
        pass


def rehearse():
    api = _Api()
    sid = _ordinary_user(api)
    with tempfile.TemporaryDirectory(prefix="aios-broker-") as root:
        store = create_private_fixture_store(Path(root))
        _check_store(api, store, sid)
        _exchange(api, sid)
        _check_store(api, store, sid)
    if os.path.lexists(root):
        raise RuntimeError("fixture cleanup incomplete")
    return {"scope": "same-user rehearsal", "owner_and_dacl": ["directory", "sqlite", "journal"],
            "peer_checks": ["process SID", "pipe PID", "creation FILETIME"],
            "cleanup": True, "dedicated_service_verified": False, "inventory_verified": False,
            "decision": "HOLD", "authorizes_dispatch": False}


if __name__ == "__main__":
    print(json.dumps(rehearse()))
