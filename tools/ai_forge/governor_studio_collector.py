"""Windows Studio observer. Only the adapter signs; legacy HTTP is incomplete."""
import ctypes
from ctypes import wintypes as w
from dataclasses import asdict
import hmac
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time

from . import governor_windows_fixture as win
from .governor import _number
from .governor_collectors import Pin, _json, _tag
from .governor_ipc import _object_no_duplicates
from .governor_jobs import ProcessIdentity, windows_identity
from .governor_windows_harness import _ordinary_user, _check_process

_HOST = "127.0.0.1"
_PORT = 3000
_DOMAIN = "studio.http-observation.v1"
_HOLD = {"source": "studio", "decision": "HOLD", "complete": False,
         "inventory_verified": False, "authorizes_dispatch": False, "releases_resources": False,
         "report_accepted": False}


def _tcp_rows():
    # MIB_TCPTABLE2: count followed by rows of seven DWORDs. IPv4 only.
    get = ctypes.WinDLL("iphlpapi").GetTcpTable2
    get.argtypes = [ctypes.c_void_p, ctypes.POINTER(w.DWORD), w.BOOL]
    get.restype = w.DWORD
    size = w.DWORD()
    if get(None, ctypes.byref(size), False) != 122 or not 4 <= size.value <= 4 * 1024 * 1024:
        raise OSError("TCP table unavailable")
    buf = ctypes.create_string_buffer(size.value)
    if get(buf, ctypes.byref(size), False):
        raise OSError("TCP table changed")
    count = w.DWORD.from_buffer(buf).value
    row = w.DWORD * 7
    if 4 + count * ctypes.sizeof(row) > size.value:
        raise ValueError("invalid TCP table")
    return [tuple(entry) for entry in (row * count).from_buffer(buf, 4)]


def _check_target(target, client_port=0, *, port_number=_PORT):
    if windows_identity(target.pid) != target:
        raise PermissionError("Studio process changed")
    loopback = int.from_bytes(socket.inet_aton(_HOST), "little")
    state = 5 if client_port else 2  # ESTABLISHED / LISTEN
    owners = [(addr, pid) for st, addr, port, remote, rport, pid, _ in _tcp_rows()
              if st == state and port == socket.htons(port_number)
              and (not client_port or (remote == loopback and rport == socket.htons(client_port)))]
    if owners != [(loopback, target.pid)] or windows_identity(target.pid) != target:
        raise PermissionError("Studio socket owner mismatch")


def _sample(target):
    _check_target(target)
    conn = http.client.HTTPConnection(_HOST, _PORT, timeout=1)
    try:
        conn.connect()
        port = conn.sock.getsockname()[1]
        data = []
        for path in ("/api/jobs", "/api/sprint/live"):
            _check_target(target, port)
            conn.request("GET", path, headers={"Cache-Control": "no-store"})
            with conn.getresponse() as response:
                if (response.status != 200 or response.will_close
                        or response.headers.get_content_type() != "application/json"):
                    raise ValueError("unexpected Studio response")
                raw = response.read(65537)
                if len(raw) > 65536:
                    raise ValueError("oversized Studio response")
                data.append(json.loads(raw.decode("utf-8"), object_pairs_hook=_object_no_duplicates))
            _check_target(target, port)
        return _summary(*data)
    finally:
        conn.close()


def _summary(jobs, sprint):
    states = ("running", "cancelled", "passed", "needs_linux_toolchain")
    if (type(jobs) is not dict or type(jobs.get("jobs")) is not list
            or type(sprint) is not dict or type(sprint.get("running")) is not bool):
        raise ValueError("missing Studio workload state")
    seen = set()
    for job in jobs["jobs"]:
        if (type(job) is not dict or job.get("status") not in states
                or type(job.get("id")) is not str or not job["id"].strip() or job["id"] in seen):
            raise ValueError("unknown Studio workload state")
        seen.add(job["id"])
    return sum(j["status"] == "running" for j in jobs["jobs"]), sprint["running"]


def _worker(name, parent_pid, parent_birth, studio_pid, studio_birth):
    _ordinary_user(win._Api())
    parent = ProcessIdentity("windows", int(parent_pid), "windows-filetime-v1", parent_birth)
    target = ProcessIdentity("windows", int(studio_pid), "windows-filetime-v1", studio_birth)
    key = sys.stdin.buffer.read(32)
    if len(key) != 32:
        raise PermissionError("missing adapter key")
    pin = Pin(windows_identity(os.getpid()), key)
    with win.fixture_client(name, parent) as pipe:
        api, deadline = win._Api(), time.monotonic() + 5
        generation, challenge = win._read_message(api, pipe, deadline).decode("ascii").split()
        captured = time.time()
        count, running = _sample(target)
        payload = _json({"target": asdict(target), "captured_at": captured, "complete": False,
                         "active_jobs": count, "sprint_running": running})
        frame = _tag(pin, _DOMAIN, generation, challenge, payload) + payload
        win._write_message(api, pipe, frame, deadline)
        if win._read_message(api, pipe, deadline) != b"HOLD":
            raise PermissionError("unexpected reply")


def _verify(frame, pin, target, generation, challenge, issued):
    if type(frame) is not bytes or not 32 < len(frame) <= 256:
        raise ValueError("invalid observation length")
    payload = frame[32:]
    if not hmac.compare_digest(frame[:32], _tag(pin, _DOMAIN, generation, challenge, payload)):
        raise PermissionError("invalid adapter tag")
    data = json.loads(payload.decode("ascii"), object_pairs_hook=_object_no_duplicates)
    if (type(data) is not dict or set(data) != {"target", "captured_at", "active_jobs",
                                              "sprint_running", "complete"}
            or _json(data["target"]) != _json(asdict(target)) or data["complete"] is not False
            or type(data["active_jobs"]) is not int or not 0 <= data["active_jobs"] <= 65536
            or type(data["sprint_running"]) is not bool or not _number(data["captured_at"])
            or not issued <= data["captured_at"] <= time.time() <= issued + 5):
        raise ValueError("invalid or stale observation")
    return {**_HOLD, "adapter_authenticated": True, "studio_pid": target.pid,
            "active_jobs": data["active_jobs"], "sprint_running": data["sprint_running"],
            "reason": "Studio HTTP lacks authenticated job identities"}


def observe_studio(target):
    """Controller must supply an independent PID and creation FILETIME pin."""
    try:
        api = win._Api()
        sid = _ordinary_user(api)
        _check_process(api, target, sid)
        _check_target(target)
        parent = windows_identity(os.getpid())
        name = win.fixture_name()
        script = "import sys; from tools.ai_forge.governor_studio_collector import _worker; _worker(*sys.argv[1:])"
        with win.fixture_server(name) as pipe, subprocess.Popen(
                [sys.executable, "-B", "-c", script, name, str(parent.pid), parent.birth,
                 str(target.pid), target.birth], cwd=Path(__file__).resolve().parents[2],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
            try:
                deadline = time.monotonic() + 5
                pin = Pin(windows_identity(child.pid), secrets.token_bytes(32))
                _check_process(api, pin.process, sid)
                child.stdin.write(pin.key)
                child.stdin.close()
                while not win.fixture_connected(pipe):
                    if child.poll() is not None or time.monotonic() >= deadline:
                        raise TimeoutError("adapter unavailable")
                    time.sleep(0.01)
                win.fixture_peer(pipe, pin.process, server_end=True)
                generation, challenge = secrets.token_hex(16), secrets.token_hex(16)
                issued = time.time()
                win._write_message(api, pipe, f"{generation} {challenge}".encode(), deadline)
                frame = win._read_message(api, pipe, deadline)
                win.fixture_peer(pipe, pin.process, server_end=True)
                result = _verify(frame, pin, target, generation, challenge, issued)
                _check_target(target)
                win._write_message(api, pipe, b"HOLD", deadline)
                if child.wait(timeout=max(0, deadline - time.monotonic())) or time.monotonic() >= deadline:
                    raise TimeoutError("adapter exit failed")
                return result
            finally:
                if child.poll() is None:
                    child.kill()
    except Exception:
        return {**_HOLD, "adapter_authenticated": False, "reason": "Studio observation rejected"}


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--birth", required=True)
    args = parser.parse_args()
    print(json.dumps(observe_studio(ProcessIdentity("windows", args.pid, "windows-filetime-v1", args.birth))))
