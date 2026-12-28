"""Unload router models and verify GPU memory before returning to the game."""
import contextlib
import http.client
import json
import os
import signal
import subprocess
import sys
import threading
import time

try:
    import fcntl
except ImportError:
    fcntl = None

ROUTER_HOST = "127.0.0.1"
ROUTER_PORT = 8080
RUNTIME_DIR = "/run/ai-os"
NVIDIA_SMI_BIN = "/usr/bin/nvidia-smi"
SYSTEMCTL_BIN = "/usr/bin/systemctl"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_FALLBACK_LOCK = threading.Lock()


@contextlib.contextmanager
def _router_reconcile_lock(runtime_dir, timeout_s=2.0):
    if not runtime_dir or not os.path.isdir(runtime_dir):
        yield False
        return
    if fcntl is None:
        acquired = _FALLBACK_LOCK.acquire(timeout=timeout_s)
        if not acquired:
            raise TimeoutError(f"timed out acquiring fallback lock for {runtime_dir}")
        try:
            yield True
        finally:
            _FALLBACK_LOCK.release()
        return
    lock_path = os.path.join(runtime_dir, "router_reconcile.lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    deadline = time.monotonic() + timeout_s
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"timed out acquiring {lock_path}") from None
                time.sleep(0.01)
        yield True
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        with contextlib.suppress(OSError):
            os.close(fd)


def _set_gaming_marker(runtime_dir, active):
    marker_path = os.path.join(runtime_dir, "gaming_yield.active")
    if active:
        tmp_path = os.path.join(runtime_dir, f".gaming_yield.{os.getpid()}.tmp")
        fd = os.open(tmp_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        try:
            os.write(fd, b"1\n")
        finally:
            os.close(fd)
        try:
            os.replace(tmp_path, marker_path)
        except OSError:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)
            raise
    else:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(marker_path)


def _validate_injected_binary(path, default):
    if path == default:
        return default
    if not path or not os.path.isabs(path) or not os.path.isfile(path) or not os.access(path, os.X_OK):
        raise ValueError(f"Invalid executable path: {path!r}")
    return path


def _validate_loopback_endpoint(host, port):
    if host not in LOOPBACK_HOSTS:
        raise ValueError(f"Refusing non-loopback gaming-yield endpoint host: {host!r}")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError(f"Invalid gaming-yield endpoint port: {port!r}")
    return host, port


def _deadline_expired(_signum, _frame):
    raise TimeoutError("router deadline expired")


UNAVAILABLE_PROCESS_NAMES = frozenset({"", "[n/a]", "n/a", "[unknown]", "unknown", "[not supported]", "-"})


def _is_unavailable_process_name(name):
    return (name or "").strip().lower() in UNAVAILABLE_PROCESS_NAMES


def _query_router_cgroup_pids(router_pid):
    """Best-effort enumeration of PIDs sharing router_pid's cgroup (zero extra subprocess)."""
    pids = set()
    if router_pid is None:
        return pids
    try:
        with open(f"/proc/{router_pid}/cgroup", encoding="utf-8") as fh:
            cg_raw = fh.read()
    except OSError:
        return pids
    cg_path = None
    for line in cg_raw.splitlines():
        if line.startswith("0::"):
            cg_path = line[3:].strip()
            break
    if not cg_path:
        return pids
    procs_path = os.path.join("/sys/fs/cgroup", cg_path.lstrip("/"), "cgroup.procs")
    try:
        with open(procs_path, encoding="utf-8") as fh:
            for line in fh:
                tok = line.strip()
                if tok.isdigit() and int(tok) > 0:
                    pids.add(int(tok))
    except OSError:
        return pids
    return pids


def _is_non_router_cgroup(pid_str):
    """Return True only when /proc/<pid>/cgroup explicitly excludes AI router cgroups."""
    try:
        with open(f"/proc/{pid_str}/cgroup", encoding="utf-8") as fh:
            content = fh.read().lower()
    except OSError:
        return False
    return bool(content) and "ai-gpu-router" not in content and "ai-core.slice" not in content


def _query_router_main_pid(systemctl):
    """Return ('active', pid), ('inactive', None), or ('unknown', None)."""
    try:
        out = subprocess.check_output(
            [systemctl, "show", "-p", "MainPID", "--value", "ai-gpu-router.service"],
            text=True,
            timeout=0.3,
        ).strip()
    except (OSError, ValueError, subprocess.SubprocessError):
        return "unknown", None
    if not out.isdigit():
        return "unknown", None
    pid = int(out)
    if pid > 0:
        return "active", pid
    return "inactive", None


def unload(*, host=ROUTER_HOST, port=ROUTER_PORT):
    target_host, target_port = _validate_loopback_endpoint(host, port)
    deadline = time.monotonic() + 0.5

    def request(path, body=None):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("router deadline expired")
        conn = http.client.HTTPConnection(target_host, target_port, timeout=remaining)
        try:
            conn.request("GET" if body is None else "POST", path, body,
                         {"Content-Type": "application/json"})
            response = conn.getresponse()
            if not 200 <= response.status < 300:
                raise ValueError(f"{path}: HTTP {response.status}")
            return response.read(1024 * 1024) if body is None else None
        finally:
            conn.close()

    models = json.loads(request("/models"))["data"]
    if not isinstance(models, list):
        raise TypeError("invalid router inventory")
    for model in models:
        status = model["status"]
        state = status["value"] if isinstance(status, dict) else status
        if state == "unloaded":
            continue
        if state != "loaded" or not isinstance(model["id"], str) or not model["id"]:
            raise ValueError("unknown model state or id")
        request("/models/unload", json.dumps({"model": model["id"]}))


def clear(
    *,
    nvidia_smi=NVIDIA_SMI_BIN,
    systemctl=SYSTEMCTL_BIN,
    known_router_pid=None,
    initial_pid_state=None,
):
    smi_bin = _validate_injected_binary(nvidia_smi, NVIDIA_SMI_BIN)
    sc_bin = _validate_injected_binary(systemctl, SYSTEMCTL_BIN)
    if initial_pid_state is None:
        pid_status, queried_pid = _query_router_main_pid(sc_bin)
    else:
        pid_status, queried_pid = initial_pid_state
    router_pid = queried_pid if queried_pid is not None else known_router_pid
    router_pids = set()
    if router_pid is not None:
        router_pids.add(int(router_pid))
        router_pids |= _query_router_cgroup_pids(router_pid)
    deadline = time.monotonic() + 0.3
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            rows = subprocess.check_output(
                [smi_bin, "--query-compute-apps=pid,process_name,used_memory",
                 "--format=csv,noheader,nounits"], text=True, timeout=remaining)
            held = 0
            for row in rows.splitlines():
                if not row.strip():
                    continue
                parts = row.split(",")
                if len(parts) < 3:
                    return False
                pid_str = parts[0].strip()
                memory = parts[-1].strip()
                name = ",".join(parts[1:-1]).strip()
                if not pid_str.isdigit() or int(pid_str) <= 0:
                    return False
                pid_int = int(pid_str)
                is_router_pid = pid_int in router_pids
                is_llama_bin = os.path.basename(name).lower() == "llama-server"
                if _is_unavailable_process_name(name):
                    if not memory.isdigit():
                        return False
                    if int(memory) > 0 and (
                        pid_status == "unknown"
                        or is_router_pid
                        or not _is_non_router_cgroup(pid_str)
                    ):
                        return False
                if not is_llama_bin and not is_router_pid:
                    continue
                if not memory.isdigit():
                    return False
                held += int(memory)
            if held == 0:
                return True
        except (OSError, ValueError, subprocess.SubprocessError):
            return False
        time.sleep(min(0.025, max(0, deadline - time.monotonic())))
    return False


def main(
    mode,
    *,
    host=ROUTER_HOST,
    port=ROUTER_PORT,
    nvidia_smi=NVIDIA_SMI_BIN,
    systemctl=SYSTEMCTL_BIN,
    runtime_dir=RUNTIME_DIR,
):
    sc_bin = _validate_injected_binary(systemctl, SYSTEMCTL_BIN)
    smi_bin = _validate_injected_binary(nvidia_smi, NVIDIA_SMI_BIN)
    target_host, target_port = _validate_loopback_endpoint(host, port)
    if mode in ("restore", "end"):
        with _router_reconcile_lock(runtime_dir) as locked:
            if locked:
                _set_gaming_marker(runtime_dir, False)
            return subprocess.call([sc_bin, "start", "ai-gpu-router.service"])
    if mode not in ("unload", "start"):
        return 2
    with _router_reconcile_lock(runtime_dir) as locked:
        if locked:
            _set_gaming_marker(runtime_dir, True)
        initial_pid_status, initial_pid = _query_router_main_pid(sc_bin)
        try:
            if hasattr(signal, "setitimer"):
                signal.signal(signal.SIGALRM, _deadline_expired)
                signal.setitimer(signal.ITIMER_REAL, 0.5)
            try:
                unload(host=target_host, port=target_port)
            finally:
                if hasattr(signal, "setitimer"):
                    signal.setitimer(signal.ITIMER_REAL, 0)
        except (OSError, http.client.HTTPException, ValueError, TypeError, KeyError) as exc:
            print(f"Router unload failed: {exc}", file=sys.stderr)
        else:
            if clear(
                nvidia_smi=smi_bin,
                systemctl=sc_bin,
                known_router_pid=initial_pid,
                initial_pid_state=(initial_pid_status, initial_pid),
            ):
                return 0
        if subprocess.call([sc_bin, "stop", "ai-gpu-router.service"]):
            print("GPU router stop failed", file=sys.stderr)
            return 1
        if not clear(nvidia_smi=smi_bin, systemctl=sc_bin, known_router_pid=initial_pid):
            print("Cannot verify zero llama-server VRAM after stop", file=sys.stderr)
            return 1
        return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
