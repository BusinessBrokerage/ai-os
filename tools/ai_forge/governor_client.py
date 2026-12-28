"""Explicit opt-in, read-only shadow broker preview; never launches work."""
from __future__ import annotations

import json
import socket
import stat
import sys
import time
from pathlib import Path

from .governor import RAM_CAP_MIB, _number
from .governor_broker import _validate_directory
from .governor_ipc import MAX_FRAME, _object_no_duplicates, _peer_credentials

SOCKET_PATH = Path("/run/ai-os/governor-shadow/broker.sock")
PREVIEW_DEADLINE_S = 1.0


def _hold(reason: str) -> dict:
    return {"mode": "shadow_preview", "decision": "HOLD", "reason": reason,
            "authorizes_dispatch": False, "releases_resources": False}


def _validate_endpoint(path: Path) -> None:
    _validate_directory(path.parent)
    info = path.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o077:
        raise PermissionError("untrusted broker endpoint")


def preview(*, enabled: bool, ram_mib: float, vram_mib: float, gpu: bool) -> dict:
    """Return a non-binding preview; no socket is opened without explicit opt-in."""
    if enabled is not True:
        return _hold("shadow broker preview not enabled")
    if (not _number(ram_mib) or not _number(vram_mib) or type(gpu) is not bool
            or ram_mib > RAM_CAP_MIB or vram_mib > 5300 or (not gpu and vram_mib != 0)):
        return _hold("invalid resource requirements")
    if not sys.platform.startswith("linux") or not hasattr(socket, "SO_PEERCRED"):
        return _hold("authenticated Linux IPC unavailable")
    try:
        _validate_endpoint(SOCKET_PATH)
        deadline = time.monotonic() + PREVIEW_DEADLINE_S

        def remaining() -> float:
            budget = deadline - time.monotonic()
            if budget <= 0:
                raise TimeoutError("shadow preview deadline exceeded")
            return budget

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(remaining())
            conn.connect(str(SOCKET_PATH))
            _pid, uid, _gid = _peer_credentials(conn)
            if uid != 0:
                return _hold("broker peer not trusted")
            request = {"method": "shadow_preview", "ram_mib": ram_mib, "vram_mib": vram_mib, "gpu": gpu}
            conn.settimeout(remaining())
            conn.sendall(json.dumps(request, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n")
            frame = bytearray()
            while b"\n" not in frame:
                conn.settimeout(remaining())
                data = conn.recv(min(1024, MAX_FRAME + 1 - len(frame)))
                remaining()
                if not data:
                    return _hold("broker response unavailable")
                frame.extend(data)
                if len(frame) > MAX_FRAME:
                    return _hold("broker response invalid")
            if not frame.endswith(b"\n") or frame.count(b"\n") != 1:
                return _hold("broker response invalid")
            reply = json.loads(frame[:-1].decode("utf-8"), object_pairs_hook=_object_no_duplicates)
            if (not isinstance(reply, dict)
                    or set(reply) != {"mode", "decision", "reason", "authorizes_dispatch", "releases_resources"}
                    or reply["mode"] != "shadow_preview"
                    or reply["decision"] not in ("HOLD", "WOULD_FIT")
                    or not isinstance(reply["reason"], str) or len(reply["reason"]) > 200
                    or (reply["decision"] == "HOLD" and not reply["reason"])
                    or (reply["decision"] == "WOULD_FIT" and reply["reason"])
                    or reply["authorizes_dispatch"] is not False
                    or reply["releases_resources"] is not False):
                return _hold("broker response invalid")
            remaining()
            return reply
    except (OSError, ValueError, UnicodeError, TypeError, RecursionError, OverflowError):
        return _hold("broker unavailable or untrusted")


def cli_main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="ai-forge governor-preview")
    parser.add_argument("--opt-in", action="store_true", help="explicitly request a read-only broker preview")
    parser.add_argument("--ram-mib", type=float, required=True)
    parser.add_argument("--vram-mib", type=float, required=True)
    parser.add_argument("--gpu", action="store_true")
    args = parser.parse_args(argv)
    result = preview(enabled=args.opt_in, ram_mib=args.ram_mib, vram_mib=args.vram_mib, gpu=args.gpu)
    print(json.dumps(result, indent=2))
    return 0 if result["decision"] == "WOULD_FIT" else 1
