"""Broker channel for an isolated LM Studio CPU runtime. Always advisory HOLD."""
import base64
from contextlib import contextmanager
from dataclasses import asdict
import http.client
import json
import os
from pathlib import Path
import queue
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time

from .governor_collectors import Pin, _decode, _json, encode_report
from .governor_ipc import _object_no_duplicates
from .governor_inventory import Job, Report
from .governor_jobs import ProcessIdentity, windows_identity
from .governor_studio_collector import _check_target
from .governor_studio_native import _line
from .governor_windows_fixture import _Api, disposable_job_tree, fixture_job_members
from .governor_windows_harness import _check_process, _ordinary_user

_SOURCE = "lm-studio"
_PROBE_ID = "lmstudio-probe"
_HOLD = {"source": _SOURCE, "decision": "HOLD", "inventory_verified": False,
         "authorizes_dispatch": False, "releases_resources": False, "report_accepted": False}
_BIRTH_RE = re.compile(r"^[1-9]\d{0,19}$")
_LISTEN_MARKER = "listening on http://127.0.0.1:"
_START_TIMEOUT_SECONDS = 8.0
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_RESERVED_PORTS = {1234, 3000, 8080, 8081, 8795, 11434, 12349}


def _isolated_port(port):
    return type(port) is int and 0 < port <= 65535 and port not in _RESERVED_PORTS


def _valid_identity(value):
    return (type(value) is dict and set(value) == {"platform", "epoch", "pid", "birth"}
            and value["platform"] == "windows" and value["epoch"] == "windows-filetime-v1"
            and type(value["pid"]) is int and 0 < value["pid"] <= 0xffffffff
            and type(value["birth"]) is str and bool(_BIRTH_RE.fullmatch(value["birth"])))


def _find_runtime():
    base = Path.home() / ".lmstudio" / "extensions" / "backends"
    candidates = []
    for path in sorted(base.glob("llama.cpp-win-x86_64-avx2-*/llama-server.exe")):
        try:
            info = path.lstat()
        except OSError:
            continue
        if (stat.S_ISREG(info.st_mode)
                and not getattr(info, "st_file_attributes", 0) & _REPARSE):
            candidates.append(path)
    if not candidates:
        raise FileNotFoundError("LM Studio CPU llama-server runtime unavailable")
    return max(candidates, key=lambda p: p.parent.name)


def _runtime_env(worker_dir):
    env = {k: v for k, v in os.environ.items() if k.upper() in
           {"SYSTEMROOT", "WINDIR", "USERPROFILE", "LOCALAPPDATA"}}
    env.update(TEMP=str(worker_dir), TMP=str(worker_dir))
    return env


def _verify_empty_models(port):
    if not _isolated_port(port):
        raise ValueError("reserved runtime port")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request("GET", "/v1/models", headers={"Cache-Control": "no-store"})
        with conn.getresponse() as response:
            if (response.status != 200 or response.will_close
                    or response.headers.get_content_type() != "application/json"):
                raise ValueError("unexpected runtime model response")
            raw = response.read(65537)
            if len(raw) > 65536:
                raise ValueError("oversized runtime model response")
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=_object_no_duplicates)
    finally:
        conn.close()
    if (type(data) is not dict or set(data) != {"data", "object"}
            or data["object"] != "list" or type(data["data"]) is not list or data["data"]):
        raise ValueError("runtime has available models")


def _wait_port(proc, deadline):
    result = queue.Queue(maxsize=1)

    def read():
        try:
            while True:
                raw = proc.stdout.readline(8193)
                if not raw or len(raw) > 8192 or not raw.endswith(b"\n"):
                    result.put(None)
                    return
                text = raw.decode("utf-8", "replace").strip()
                if _LISTEN_MARKER in text:
                    tail = text.split(_LISTEN_MARKER, 1)[1].split()
                    result.put(int(tail[0]) if tail and tail[0].isdigit() else None)
                    while proc.stdout.readline(8193):
                        pass
                    return
        except (OSError, ValueError):
            try:
                result.put_nowait(None)
            except queue.Full:
                pass

    threading.Thread(target=read, daemon=True).start()
    try:
        port = result.get(timeout=max(0.0, deadline - time.monotonic()))
    except queue.Empty as exc:
        raise ValueError("runtime did not listen") from exc
    if not _isolated_port(port):
        raise ValueError("runtime did not report a valid port")
    return port


def _stop_process(proc):
    if proc.poll() is None:
        try:
            proc.terminate()
        except OSError:
            pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired as exc:
                raise ValueError("runtime exit unconfirmed") from exc
    if proc.stdout is not None:
        try:
            proc.stdout.close()
        except OSError:
            pass


def _cleanup_worker(state):
    try:
        _stop_process(state["proc"])
    finally:
        shutil.rmtree(state["dir"], ignore_errors=True)


def _start_worker(runtime, root):
    worker_dir = Path(tempfile.mkdtemp(prefix="runtime-", dir=root))
    proc = None
    try:
        models = worker_dir / "models"
        models.mkdir()
        proc = subprocess.Popen(
            [str(runtime), "--host", "127.0.0.1", "--port", "0",
             "--models-dir", str(models), "--no-ui", "--no-models-autoload",
             "--device", "none"],
            cwd=worker_dir, env=_runtime_env(worker_dir), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        port = _wait_port(proc, time.monotonic() + _START_TIMEOUT_SECONDS)
        worker = windows_identity(proc.pid)
        if proc.poll() is not None or worker is None:
            raise ValueError("runtime exited during startup")
        _check_target(worker, port_number=port)
        _verify_empty_models(port)
        _check_target(worker, port_number=port)
        if proc.poll() is not None or windows_identity(proc.pid) != worker:
            raise ValueError("runtime identity changed during startup")
        return {"proc": proc, "dir": worker_dir, "port": port}
    except Exception:
        if proc is not None:
            _stop_process(proc)
        shutil.rmtree(worker_dir, ignore_errors=True)
        raise


def _snapshot(state, owner, bindings):
    if (not _valid_identity(owner)
            or owner != asdict(windows_identity(os.getpid()))
            or type(bindings) is not list or len(bindings) > 1):
        return None
    if state is None:
        return [] if not bindings else None
    proc = state["proc"]
    if proc.poll() is not None or len(bindings) != 1:
        return None
    live = windows_identity(proc.pid)
    binding = bindings[0]
    if (live is None or type(binding) is not dict
            or set(binding) != {"job_id", "worker", "gpu"}
            or binding["job_id"] != _PROBE_ID or binding["gpu"] is not False
            or not _valid_identity(binding["worker"]) or asdict(live) != binding["worker"]
            or live.pid == owner["pid"]):
        return None
    try:
        _check_target(live, port_number=state["port"])
    except (PermissionError, OSError):
        return None
    return [{"job_id": _PROBE_ID, "owner": owner, "worker": binding["worker"], "gpu": False}]


def _child(root):
    runtime = _find_runtime()
    out, inp = sys.stdout.buffer, sys.stdin.buffer

    def reply(data):
        out.write(data + b"\n")
        out.flush()

    state = None
    try:
        reply(b"ready")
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
                request = json.loads(raw[:-1].decode("utf-8"),
                                     object_pairs_hook=_object_no_duplicates)
            except (UnicodeError, ValueError, RecursionError):
                return 1
            if request == "start-probe" and idle and not started and session_owner is not None:
                if _snapshot(state, session_owner, []) != []:
                    return 1
                idle = False
                started = True
                state = _start_worker(runtime, root)
                reply(_json({"job_id": _PROBE_ID, "pid": state["proc"].pid,
                             "port": state["port"]}))
            elif request == "stop-probe" and started and state is not None and session_owner is not None:
                _cleanup_worker(state)
                state = None
                idle = False
                reply(_json({"stopped": True}))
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
                rows = _snapshot(state, owner, bindings)
                complete = rows is not None
                jobs = tuple(Job(r["job_id"], ProcessIdentity(**r["owner"]),
                                 ProcessIdentity(**r["worker"]), r["gpu"]) for r in (rows or ()))
                report = Report(_SOURCE, generation, time.time(), complete, jobs)
                pin = Pin(ProcessIdentity(**owner), bytes.fromhex(key))
                frame = encode_report(pin, challenge, report)
                idle = complete and not jobs
                reply(base64.b64encode(frame))
            else:
                return 1
    except Exception:
        return 1
    finally:
        if state is not None:
            try:
                _cleanup_worker(state)
            except Exception:
                pass
        try:
            out.flush()
        except OSError:
            pass


class LmStudioChannel:
    """Only a controller-launched supervisor and its pinned CPU runtime qualify."""
    def __init__(self, child, pin, bindings, job_handle):
        self._child, self.pin = child, pin
        self._bindings = bindings
        self._job_handle = job_handle
        self._port = None
        self._generation = None
        self._seen = set()
        self._idle_confirmed = False

    def peer(self):
        if self._child.poll() is not None:
            raise PermissionError("LM Studio collector exited")
        return windows_identity(self._child.pid)

    def _check_workers(self):
        members = fixture_job_members(self._job_handle)
        expected = {self.pin.process, *(job.worker for job in self._bindings)}
        if members is None or set(members) != expected:
            raise PermissionError("unexpected disposable runtime tree")
        for job in self._bindings:
            if (type(job.worker) is not ProcessIdentity
                    or windows_identity(job.worker.pid) != job.worker
                    or job.owner != self.pin.process or job.gpu is not False
                    or job.job_id != _PROBE_ID or job.worker.pid == job.owner.pid):
                raise PermissionError("invalid LM Studio worker pin")
        if self._bindings:
            if not _isolated_port(self._port):
                raise PermissionError("invalid LM Studio worker listener")
            _check_target(self._bindings[0].worker, port_number=self._port)
        elif self._port is not None:
            raise PermissionError("unexpected LM Studio worker listener")

    def _send(self, payload):
        if len(payload) >= 4096:
            raise ValueError("invalid LM Studio request")
        self._child.stdin.write(payload + b"\n")
        self._child.stdin.flush()

    def exchange(self, generation, challenge, deadline):
        self._idle_confirmed = False
        if (len(self._seen) >= 128 or challenge in self._seen
                or (self._generation is not None and generation != self._generation)
                or self.peer() != self.pin.process):
            raise PermissionError("spent or invalid LM Studio channel")
        self._generation = generation
        self._seen.add(challenge)
        self._check_workers()
        request = _json({"generation": generation, "challenge": challenge,
                         "process": asdict(self.pin.process), "key": self.pin.key.hex(),
                         "bindings": [{"job_id": j.job_id, "worker": asdict(j.worker), "gpu": j.gpu}
                                      for j in self._bindings]})
        if len(request) >= 4096 or time.monotonic() >= deadline:
            raise ValueError("invalid LM Studio request")
        issued = time.time()
        self._send(request)
        frame = base64.b64decode(_line(self._child.stdout, deadline), validate=True)
        report = _decode(frame, self.pin, _SOURCE, generation, challenge, issued)
        self._check_workers()
        if (self.peer() != self.pin.process or time.monotonic() >= deadline
                or report.jobs != self._bindings):
            raise PermissionError("unattributed LM Studio report")
        self._idle_confirmed = not report.jobs
        return frame

    def start_probe(self):
        if self._bindings or not self._idle_confirmed:
            raise PermissionError("authenticated idle exchange required")
        self._idle_confirmed = False
        self._check_workers()
        if self.peer() != self.pin.process:
            raise PermissionError("LM Studio collector identity changed")
        self._send(_json("start-probe"))
        line = _line(self._child.stdout, time.monotonic() + 10)
        try:
            data = json.loads(line.decode("ascii"), object_pairs_hook=_object_no_duplicates)
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise PermissionError("invalid LM Studio worker response") from exc
        if (type(data) is not dict or set(data) != {"job_id", "pid", "port"}
                or data["job_id"] != _PROBE_ID or type(data["pid"]) is not int
                or not 0 < data["pid"] <= 0xffffffff or not _isolated_port(data["port"])):
            raise PermissionError("invalid LM Studio worker response")
        worker = windows_identity(data["pid"])
        if worker is None or worker.pid == self.pin.process.pid:
            raise PermissionError("worker unavailable")
        api = _Api()
        _check_process(api, worker, _ordinary_user(api))
        _check_target(worker, port_number=data["port"])
        if self.peer() != self.pin.process:
            raise PermissionError("LM Studio collector identity changed")
        self._port = data["port"]
        self._bindings = (Job(_PROBE_ID, self.pin.process, worker, False),)
        self._check_workers()
        return self._bindings[0]

    def stop_probe(self):
        self._check_workers()
        if not self._bindings or self.peer() != self.pin.process:
            raise PermissionError("no active LM Studio probe")
        self._send(_json("stop-probe"))
        line = _line(self._child.stdout, time.monotonic() + 5)
        if line != _json({"stopped": True}):
            raise PermissionError("worker exit unconfirmed")
        worker = self._bindings[0].worker
        deadline = time.monotonic() + 2
        while windows_identity(worker.pid) == worker:
            if time.monotonic() >= deadline:
                raise PermissionError("worker still present")
            time.sleep(0.01)
        self._bindings = ()
        self._port = None
        self._check_workers()


@contextmanager
def launch_lmstudio(*, bindings_for=lambda owner: ()):
    runtime = _find_runtime()
    if not runtime.is_file():
        raise FileNotFoundError("LM Studio CPU llama-server runtime unavailable")
    api = _Api()
    sid = _ordinary_user(api)
    repo = Path(__file__).resolve().parents[2]
    env = {k: v for k, v in os.environ.items() if k.upper() in
           {"SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA"}}
    with tempfile.TemporaryDirectory(prefix="lmstudio-broker-") as state:
        with subprocess.Popen(
                [sys.executable, "-B", "-m", "tools.ai_forge.governor_lmstudio_native",
                 "--collector-child", state],
                cwd=repo, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL) as child:
            try:
                with disposable_job_tree(child) as job_handle:
                    owner = windows_identity(child.pid)
                    _check_process(api, owner, sid)
                    if _line(child.stdout, time.monotonic() + 5) != b"ready":
                        raise ValueError("LM Studio collector unavailable")
                    bindings = bindings_for(owner)
                    if (type(bindings) is not tuple or len(bindings) > 12
                            or any(type(j) is not Job for j in bindings)):
                        raise ValueError("invalid broker bindings")
                    try:
                        yield LmStudioChannel(child, Pin(owner, secrets.token_bytes(32)), bindings,
                                              job_handle)
                    finally:
                        child.stdin.close()
                        try:
                            child.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            pass  # The job context reaps the entire owned tree.
            finally:
                if not child.stdin.closed:
                    child.stdin.close()
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=5)


def observe_native():
    try:
        with launch_lmstudio() as channel:
            gen, challenge = secrets.token_hex(16), secrets.token_hex(16)
            issued = time.time()
            frame = channel.exchange(gen, challenge, time.monotonic() + 5)
            report = _decode(frame, channel.pin, _SOURCE, gen, challenge, issued)
            pid = channel.pin.process.pid
        return {**_HOLD, "scope": "isolated_lmstudio_runtime", "collector_pid": pid,
                "source_authenticated": True, "complete": report.complete,
                "report_accepted": True, "job_count": len(report.jobs)}
    except Exception:
        return {**_HOLD, "scope": "isolated_lmstudio_runtime", "source_authenticated": False}


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--collector-child":
        raise SystemExit(_child(sys.argv[2]))
    print(_json(observe_native()).decode("ascii"))
