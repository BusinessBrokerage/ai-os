"""Linux peer-authenticated shadow IPC handler; never dispatches work."""
from __future__ import annotations

import json
import socket
import sqlite3
import struct
import sys
from typing import Callable

from .governor import Snapshot
from .governor_managed import ShadowManagedStore

MAX_FRAME = 4096


def _peer_credentials(conn: socket.socket) -> tuple[int, int, int]:
    """Obtain credentials from the kernel, never from request data."""
    if not sys.platform.startswith("linux") or not hasattr(socket, "SO_PEERCRED"):
        raise PermissionError("kernel peer credentials unavailable")
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    if len(raw) != struct.calcsize("3i"):
        raise PermissionError("invalid kernel peer credentials")
    pid, uid, gid = struct.unpack("3i", raw)
    if pid <= 0 or uid < 0 or gid < 0:
        raise PermissionError("invalid kernel peer credentials")
    return pid, uid, gid


def _object_no_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON field")
        obj[key] = value
    return obj


def handle_shadow_connection(conn: socket.socket, *, allowed_uids: frozenset[int],
                             store: ShadowManagedStore, sample: Callable[[], Snapshot]) -> None:
    """Handle one bounded request after peer auth; intended for fixture wiring only.

    The peer cannot supply telemetry or release a reservation. The caller must
    supply a trusted sampler; the handler is not a listener or security boundary.
    """
    try:
        _pid, uid, _gid = _peer_credentials(conn)
        if uid not in allowed_uids:
            return
        conn.settimeout(1.0)
        frame = bytearray()
        while b"\n" not in frame:
            chunk = conn.recv(min(1024, MAX_FRAME + 1 - len(frame)))
            if not chunk:
                return
            frame.extend(chunk)
            if len(frame) > MAX_FRAME:
                return
        if not frame.endswith(b"\n") or frame.count(b"\n") != 1:
            return
        request = json.loads(frame[:-1].decode("utf-8"), object_pairs_hook=_object_no_duplicates)
        if not isinstance(request, dict):
            return
        if request.get("method") == "shadow_preview" and set(request) == {"method", "ram_mib", "vram_mib", "gpu"}:
            result = store.preview_fixture(ram_mib=request["ram_mib"], vram_mib=request["vram_mib"],
                                           gpu=request["gpu"], sample=sample)
        elif (request.get("method") == "shadow_reserve"
              and set(request) == {"method", "job_id", "ram_mib", "vram_mib", "gpu"}
              and isinstance(request["job_id"], str)):
            # UID is kernel-derived; PID is intentionally not an ownership proof.
            job_id = f"{uid}:{request['job_id']}"
            result = store.begin_fixture(job_id=job_id, ram_mib=request["ram_mib"],
                                         vram_mib=request["vram_mib"], gpu=request["gpu"], sample=sample)
        else:
            return
        conn.sendall(json.dumps(result, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n")
    except (OSError, ValueError, UnicodeError, TypeError, sqlite3.Error):
        return
