"""Broker channels for isolated Forge instances. Always advisory HOLD."""
import base64
from contextlib import contextmanager
from dataclasses import asdict
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

from .governor_collectors import Pin, _decode, _json
from .governor_ipc import _object_no_duplicates
from .governor_inventory import Job, Report
from .governor_jobs import ProcessIdentity, windows_identity
from .governor_studio_collector import _check_target
from .governor_studio_native import _line
from .governor_windows_fixture import _Api
from .governor_windows_harness import _check_process, _ordinary_user

_SOURCE = "forge"
_PROBE_ID = "forge-probe"
_PROBE_CODE = "import time; time.sleep(30)"
_HOLD = {"source": _SOURCE, "decision": "HOLD", "inventory_verified": False,
         "authorizes_dispatch": False, "releases_resources": False, "report_accepted": False}
_BIRTH_RE = re.compile(r"^[1-9]\d{0,19}$")


def _valid_identity(value):
    return (type(value) is dict and set(value) == {"platform", "epoch", "pid", "birth"}
            and value["platform"] == "windows" and value["epoch"] == "windows-filetime-v1"
            and type(value["pid"]) is int and 0 < value["pid"] <= 0xffffffff
            and type(value["birth"]) is str and bool(_BIRTH_RE.fullmatch(value["birth"])))


def _snapshot(server, owner, bindings):
    if (not _valid_identity(owner)
            or owner != asdict(windows_identity(os.getpid()))
            or type(bindings) is not list or len(bindings) > 1):
        return None
    telemetry = server.telemetry_snapshot()
    schedule = server.schedule_snapshot()
    sprint = server.sprint_live_snapshot()
    if (type(telemetry) is not dict or telemetry.get("active_executions") != 0
            or type(schedule) is not dict or schedule.get("enabled") is not False
            or type(sprint) is not dict or sprint.get("running") is not False):
        return None
    with server.jobs._lock:
        active = server.jobs._active_id
        rows = list(server.jobs._jobs.values())
        running = [j for j in rows if j.status == "running"]
        if any(j.status not in ("running", "passed", "failed", "cancelled",
                                "needs_linux_toolchain") for j in rows):
            return None
        if active is None:
            return [] if not running and not bindings else None
        if len(running) != 1 or running[0].id != active or len(bindings) != 1:
            return None
        job = running[0]
        proc = job._proc
        if (proc is None or proc.poll() is not None or type(job.id) is not str
                or not re.fullmatch(r"[\w.-]{1,128}", job.id)):
            return None
        binding = bindings[0]
        if (type(binding) is not dict or set(binding) != {"job_id", "worker", "gpu"}
                or binding["job_id"] != job.id or binding["gpu"] is not False
                or not _valid_identity(binding["worker"])):
            return None
        live = windows_identity(proc.pid)
        if live is None or asdict(live) != binding["worker"] or live.pid == owner["pid"]:
            return None
        return [{"job_id": job.id, "owner": owner, "worker": binding["worker"], "gpu": False}]


def _cancel_probe(server):
    with server.jobs._lock:
        active = server.jobs._active_id
        job = server.jobs._jobs.get(active) if active else None
    if job is None or job.status != "running":
        return
    try:
        server.jobs.cancel(job.id)
    except KeyError:
        return
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        with server.jobs._lock:
            proc = job._proc
            done = job.status != "running" and proc is None
        if done:
            return
        time.sleep(0.01)
    with server.jobs._lock:
        proc = job._proc
    if proc is not None and proc.poll() is None:
        proc.kill()
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass
    deadline = time.monotonic() + 2
    while job.status == "running" and time.monotonic() < deadline:
        time.sleep(0.01)


def _start_probe(server):
    job = server.jobs.start_job("governor-probe", profile="default",
                                custom_cmd=[sys.executable, "-B", "-c", _PROBE_CODE],
                                job_id=_PROBE_ID)
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        with server.jobs._lock:
            proc = job._proc
            if job.status != "running":
                break
            if proc is not None and proc.poll() is None:
                return _json({"job_id": job.id, "pid": proc.pid})
        time.sleep(0.01)
    _cancel_probe(server)
    raise ValueError("probe did not start")


def _stop_probe(server):
    with server.jobs._lock:
        active = server.jobs._active_id
        job = server.jobs._jobs.get(active) if active else None
        running = job is not None and job.id == _PROBE_ID and job.status == "running"
    if not running:
        raise ValueError("no probe running")
    server.jobs.cancel(job.id)
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        with server.jobs._lock:
            done = job.status != "running" and job._proc is None
        if done:
            return _json({"stopped": True})
        time.sleep(0.01)
    raise ValueError("probe exit unconfirmed")


def _child(root):
    from .webapp import create_server
    server = create_server(Path(root), "127.0.0.1", 0)
    out, inp = sys.stdout.buffer, sys.stdin.buffer

    def reply(data):
        out.write(data + b"\n")
        out.flush()

    try:
        reply(str(server.server_address[1]).encode("ascii"))
        session = None
        session_owner = None
        seen = set()
        started = False
        idle = False
        while True:
            raw = inp.readline(4097)
            if not raw:
                return 0
            if len(raw) > 4096 or not raw.endswith(b"\n"):
                return 1
            try:
                request = json.loads(raw[:-1].decode("utf-8"), object_pairs_hook=_object_no_duplicates)
            except (UnicodeError, ValueError, RecursionError):
                return 1
            if request == "start-probe" and idle and not started and session_owner is not None:
                if _snapshot(server, session_owner, []) != []:
                    return 1
                idle = False
                started = True
                reply(_start_probe(server))
            elif request == "stop-probe" and started and session_owner is not None:
                try:
                    reply(_stop_probe(server))
                except (ValueError, KeyError):
                    return 1
                idle = False
            elif type(request) is dict:
                if set(request) != {"generation", "challenge", "process", "key", "bindings"}:
                    return 1
                generation, challenge = request["generation"], request["challenge"]
                owner, key, bindings = request["process"], request["key"], request["bindings"]
                if (not _valid_identity(owner) or type(key) is not str
                        or not re.fullmatch(r"[0-9a-f]{64}", key)
                        or not all(type(v) is str and re.fullmatch(r"[0-9a-f]{32}", v)
                                   for v in (generation, challenge))):
                    return 1
                current = (generation, key, json.dumps(owner, sort_keys=True))
                if ((session is not None and session != current) or challenge in seen
                        or len(seen) >= 128):
                    return 1
                session, session_owner = current, owner
                seen.add(challenge)
                rows = _snapshot(server, owner, bindings)
                complete = rows is not None
                jobs = tuple(Job(r["job_id"], ProcessIdentity(**r["owner"]),
                                 ProcessIdentity(**r["worker"]), r["gpu"]) for r in (rows or ()))
                report = Report(_SOURCE, generation, time.time(), complete, jobs)
                pin = Pin(ProcessIdentity(**owner), bytes.fromhex(key))
                from .governor_collectors import encode_report
                frame = encode_report(pin, challenge, report)
                idle = complete and not jobs
                reply(base64.b64encode(frame))
            else:
                return 1
    except Exception:
        return 1
    finally:
        _cancel_probe(server)
        server.server_close()


class ForgeChannel:
    """Only a controller-launched Forge child and controller-pinned worker qualify."""
    def __init__(self, child, pin, port):
        self._child, self.pin, self.port = child, pin, port
        self._bindings = ()
        self._generation = None
        self._seen = set()
        self._idle_confirmed = False

    def peer(self):
        if self._child.poll() is not None:
            raise PermissionError("Forge exited")
        _check_target(self.pin.process, port_number=self.port)
        return windows_identity(self._child.pid)

    def _check_workers(self):
        for job in self._bindings:
            if (type(job.worker) is not ProcessIdentity
                    or windows_identity(job.worker.pid) != job.worker
                    or job.owner != self.pin.process or job.gpu is not False):
                raise PermissionError("invalid Forge worker pin")

    def _send(self, payload):
        if len(payload) >= 4096:
            raise ValueError("invalid Forge request")
        self._child.stdin.write(payload + b"\n")
        self._child.stdin.flush()

    def exchange(self, generation, challenge, deadline):
        self._idle_confirmed = False
        if (len(self._seen) >= 128 or challenge in self._seen
                or (self._generation is not None and generation != self._generation)
                or self.peer() != self.pin.process):
            raise PermissionError("spent or invalid Forge channel")
        self._generation = generation
        self._seen.add(challenge)
        self._check_workers()
        request = _json({"generation": generation, "challenge": challenge,
                         "process": asdict(self.pin.process), "key": self.pin.key.hex(),
                         "bindings": [{"job_id": j.job_id, "worker": asdict(j.worker), "gpu": j.gpu}
                                      for j in self._bindings]})
        if len(request) >= 4096 or time.monotonic() >= deadline:
            raise ValueError("invalid Forge request")
        issued = time.time()
        self._send(request)
        frame = base64.b64decode(_line(self._child.stdout, deadline), validate=True)
        report = _decode(frame, self.pin, _SOURCE, generation, challenge, issued)
        self._check_workers()
        if (self.peer() != self.pin.process or time.monotonic() >= deadline
                or report.jobs != self._bindings):
            raise PermissionError("unattributed Forge report")
        self._idle_confirmed = not report.jobs
        return frame

    def start_probe(self):
        if self._bindings or not self._idle_confirmed:
            raise PermissionError("authenticated idle exchange required")
        self._idle_confirmed = False
        if self.peer() != self.pin.process:
            raise PermissionError("Forge identity changed")
        self._send(_json("start-probe"))
        line = _line(self._child.stdout, time.monotonic() + 5)
        try:
            data = json.loads(line.decode("ascii"), object_pairs_hook=_object_no_duplicates)
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise PermissionError("invalid Forge worker response") from exc
        if (type(data) is not dict or set(data) != {"job_id", "pid"}
                or data["job_id"] != _PROBE_ID or type(data["pid"]) is not int
                or not 0 < data["pid"] <= 0xffffffff):
            raise PermissionError("invalid Forge worker response")
        worker = windows_identity(data["pid"])
        if worker is None or worker.pid == self.pin.process.pid:
            raise PermissionError("worker unavailable")
        api = _Api()
        _check_process(api, worker, _ordinary_user(api))
        if self.peer() != self.pin.process:
            raise PermissionError("Forge identity changed")
        self._bindings = (Job(_PROBE_ID, self.pin.process, worker, False),)
        return self._bindings[0]

    def stop_probe(self):
        self._check_workers()
        if not self._bindings or self.peer() != self.pin.process:
            raise PermissionError("no active Forge probe")
        self._send(_json("stop-probe"))
        line = _line(self._child.stdout, time.monotonic() + 5)
        if line != _json({"stopped": True}):
            raise PermissionError("worker exit unconfirmed")
        worker = self._bindings[0].worker
        deadline = time.monotonic() + 1
        while windows_identity(worker.pid) == worker:
            if time.monotonic() >= deadline:
                raise PermissionError("worker still present")
            time.sleep(0.01)
        self._bindings = ()


@contextmanager
def launch_forge():
    api = _Api()
    sid = _ordinary_user(api)
    repo = Path(__file__).resolve().parents[2]
    env = {k: v for k, v in os.environ.items() if k.upper() in
           {"SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA"}}
    with tempfile.TemporaryDirectory(prefix="forge-broker-") as state:
        with subprocess.Popen(
                [sys.executable, "-B", "-m", "tools.ai_forge.governor_forge_native",
                 "--collector-child", state],
                cwd=repo, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL) as child:
            try:
                owner = windows_identity(child.pid)
                _check_process(api, owner, sid)
                port = int(_line(child.stdout, time.monotonic() + 5))
                if not 0 < port <= 65535:
                    raise ValueError("invalid Forge port")
                _check_target(owner, port_number=port)
                yield ForgeChannel(child, Pin(owner, secrets.token_bytes(32)), port)
            finally:
                try:
                    child.stdin.close()
                except OSError:
                    pass
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=2)


def observe_native():
    try:
        with launch_forge() as channel:
            gen, challenge = secrets.token_hex(16), secrets.token_hex(16)
            issued = time.time()
            frame = channel.exchange(gen, challenge, time.monotonic() + 5)
            report = _decode(frame, channel.pin, _SOURCE, gen, challenge, issued)
            pid = channel.pin.process.pid
        return {**_HOLD, "scope": "isolated_forge_process", "forge_pid": pid,
                "source_authenticated": True, "complete": report.complete,
                "report_accepted": True, "job_count": len(report.jobs)}
    except Exception:
        return {**_HOLD, "scope": "isolated_forge_process", "source_authenticated": False}


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--collector-child":
        raise SystemExit(_child(sys.argv[2]))
    print(_json(observe_native()).decode("ascii"))
