"""Broker channels for isolated reporting and managed Studio dashboard processes."""
import base64
from contextlib import contextmanager
from dataclasses import asdict
import os
from pathlib import Path
import queue
import secrets
import shutil
import subprocess
import threading
import tempfile
import time

from .governor_collectors import Pin, _decode, _json
from .governor_inventory import Job, _identity
from .governor_jobs import windows_identity
from .governor_studio_collector import _check_target, _HOLD
from .governor_windows_fixture import _Api
from .governor_windows_harness import _ordinary_user, _check_process


def _line(stream, deadline):
    results = queue.Queue(maxsize=1)

    def read():
        try:
            results.put(stream.readline(5500))
        except (ValueError, OSError):
            results.put(b"")

    threading.Thread(target=read, daemon=True).start()
    line = results.get(timeout=max(0, deadline - time.monotonic()))
    if not line.endswith(b"\n") or time.monotonic() >= deadline:
        raise ValueError("invalid or late Studio frame")
    return line[:-1]


class StudioChannel:
    """Only controller-launched children and controller-pinned workers are eligible."""
    def __init__(self, child, pin, port, bindings, *, dashboard=False):
        self._child, self.pin, self.port = child, pin, port
        self._bindings = bindings
        self._dashboard = dashboard
        self._generation = None
        self._seen = set()
        self._idle_confirmed = False

    def peer(self):
        if self._child.poll() is not None:
            raise PermissionError("Studio exited")
        _check_target(self.pin.process, port_number=self.port)
        return windows_identity(self._child.pid)

    def _check_workers(self):
        for job in self._bindings:
            if (not _identity(job.worker) or windows_identity(job.worker.pid) != job.worker
                    or job.owner != self.pin.process or type(job.gpu) is not bool):
                raise PermissionError("invalid worker pin")

    def exchange(self, generation, challenge, deadline):
        self._idle_confirmed = False
        if (len(self._seen) >= (128 if self._dashboard else 1) or challenge in self._seen
                or (self._generation is not None and generation != self._generation)
                or self.peer() != self.pin.process):
            raise PermissionError("spent or invalid Studio channel")
        self._generation = generation
        self._seen.add(challenge)
        self._check_workers()
        issued = time.time()
        request = _json({"generation": generation, "challenge": challenge,
                         "process": asdict(self.pin.process), "key": self.pin.key.hex(),
                         "bindings": [{"job_id": j.job_id, "worker": asdict(j.worker), "gpu": j.gpu}
                                      for j in self._bindings],
                         "not_before": issued})
        if len(request) >= 4096 or time.monotonic() >= deadline:
            raise ValueError("invalid Studio request")
        self._child.stdin.write(request + b"\n")
        self._child.stdin.flush()
        frame = base64.b64decode(_line(self._child.stdout, deadline), validate=True)
        report = _decode(frame, self.pin, "studio", generation, challenge, issued)
        self._check_workers()
        if (self.peer() != self.pin.process or time.monotonic() >= deadline
                or report.jobs != self._bindings):
            raise PermissionError("unattributed Studio report")
        self._idle_confirmed = not report.jobs
        return frame

    def _command(self, command):
        if not self._dashboard or self.peer() != self.pin.process:
            raise PermissionError("managed dashboard required")
        self._child.stdin.write(_json(command) + b"\n")
        self._child.stdin.flush()
        return _line(self._child.stdout, time.monotonic() + 5)

    def start_probe(self):
        if self._bindings or not self._idle_confirmed:
            raise PermissionError("authenticated idle exchange required")
        self._idle_confirmed = False
        worker = windows_identity(int(self._command("start-probe")))
        if not _identity(worker) or worker.pid == self.pin.process.pid:
            raise PermissionError("worker unavailable")
        api = _Api()
        _check_process(api, worker, _ordinary_user(api))
        job = Job("studio-probe", self.pin.process, worker, False)
        self._bindings = (job,)
        return job

    def stop_probe(self):
        self._check_workers()
        if not self._bindings or self._command("stop-probe") != b"stopped":
            raise PermissionError("worker exit unconfirmed")
        worker = self._bindings[0].worker
        if windows_identity(worker.pid) == worker:
            raise PermissionError("worker still present")
        self._bindings = ()


@contextmanager
def launch_studio(*, bindings_for=lambda owner: (), dashboard=False):
    api = _Api()
    sid = _ordinary_user(api)
    node = shutil.which("node.exe")
    if not node:
        raise FileNotFoundError("node.exe")
    root = Path(__file__).resolve().parents[2] / "studio"
    env = {k: v for k, v in os.environ.items() if k.upper() in
           {"SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA"}}
    if dashboard:
        env["PATH"] = os.environ.get("PATH", "")
    flag = "--managed-dashboard" if dashboard else "--collector-stdio"
    with tempfile.TemporaryDirectory(prefix="studio-broker-") as state:
        env.update(AIOS_DASHBOARD_STATE=state, AIOS_LANCEDB_DIR=str(Path(state) / "rag"))
        with _launch(api, sid, node, root, flag, env, bindings_for, dashboard) as channel:
            yield channel


@contextmanager
def _launch(api, sid, node, root, flag, env, bindings_for, dashboard):
    with subprocess.Popen([node, str(root / "server.js"), flag], cwd=root,
                          env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as child:
        try:
            owner = windows_identity(child.pid)
            _check_process(api, owner, sid)
            port = int(_line(child.stdout, time.monotonic() + 5))
            if not 0 < port <= 65535:
                raise ValueError("invalid Studio port")
            _check_target(owner, port_number=port)
            bindings = bindings_for(owner)
            if type(bindings) is not tuple or len(bindings) > 12 or any(type(j) is not Job for j in bindings):
                raise ValueError("invalid broker bindings")
            yield StudioChannel(child, Pin(owner, secrets.token_bytes(32)), port, bindings,
                                dashboard=dashboard)
        finally:
            try:
                child.stdin.close()
                child.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=2)


def observe_native():
    try:
        with launch_studio() as channel:
            gen, challenge = secrets.token_hex(16), secrets.token_hex(16)
            issued = time.time()
            frame = channel.exchange(gen, challenge, time.monotonic() + 5)
            report = _decode(frame, channel.pin, "studio", gen, challenge, issued)
            pid = channel.pin.process.pid
        return {**_HOLD, "scope": "isolated_studio_process", "studio_pid": pid,
                "source_authenticated": True, "complete": report.complete,
                "report_accepted": True, "job_count": len(report.jobs)}
    except Exception:
        return {**_HOLD, "scope": "isolated_studio_process", "source_authenticated": False}


if __name__ == "__main__":
    print(_json(observe_native()).decode("ascii"))
