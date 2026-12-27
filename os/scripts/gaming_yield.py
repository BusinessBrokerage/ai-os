"""Unload router models and verify GPU memory before returning to the game."""
import http.client
import json
import os
import signal
import subprocess
import sys
import time

ROUTER_HOST = "127.0.0.1"
ROUTER_PORT = 8080
NVIDIA_SMI_BIN = "/usr/bin/nvidia-smi"
SYSTEMCTL_BIN = "/usr/bin/systemctl"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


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


def _query_router_main_pid(systemctl):
    try:
        out = subprocess.check_output(
            [systemctl, "show", "-p", "MainPID", "--value", "ai-gpu-router.service"],
            text=True,
            timeout=0.3,
        ).strip()
        if out.isdigit():
            pid = int(out)
            return pid if pid > 0 else None
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return None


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
        raise ValueError("invalid router inventory")
    for model in models:
        status = model["status"]
        state = status["value"] if isinstance(status, dict) else status
        if state == "unloaded":
            continue
        if state != "loaded" or not isinstance(model["id"], str) or not model["id"]:
            raise ValueError("unknown model state or id")
        request("/models/unload", json.dumps({"model": model["id"]}))


def clear(*, nvidia_smi=NVIDIA_SMI_BIN, systemctl=SYSTEMCTL_BIN):
    smi_bin = _validate_injected_binary(nvidia_smi, NVIDIA_SMI_BIN)
    sc_bin = _validate_injected_binary(systemctl, SYSTEMCTL_BIN)
    router_pid = _query_router_main_pid(sc_bin)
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
                is_router_pid = router_pid is not None and pid_str == str(router_pid)
                is_llama_bin = os.path.basename(name).lower() == "llama-server"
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


def main(mode, *, host=ROUTER_HOST, port=ROUTER_PORT, nvidia_smi=NVIDIA_SMI_BIN, systemctl=SYSTEMCTL_BIN):
    sc_bin = _validate_injected_binary(systemctl, SYSTEMCTL_BIN)
    smi_bin = _validate_injected_binary(nvidia_smi, NVIDIA_SMI_BIN)
    target_host, target_port = _validate_loopback_endpoint(host, port)
    if mode in ("restore", "end"):
        return subprocess.call([sc_bin, "start", "ai-gpu-router.service"])
    if mode not in ("unload", "start"):
        return 2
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
        if clear(nvidia_smi=smi_bin, systemctl=sc_bin):
            return 0
    if subprocess.call([sc_bin, "stop", "ai-gpu-router.service"]):
        print("GPU router stop failed", file=sys.stderr)
        return 1
    if not clear(nvidia_smi=smi_bin, systemctl=sc_bin):
        print("Cannot verify zero llama-server VRAM after stop", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
