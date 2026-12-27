"""Unload router models and verify GPU memory before returning to the game."""
import http.client
import json
import os
import signal
import subprocess
import sys
import time


def _bin_override(env_name, default):
    val = os.environ.get(env_name, "")
    if val and os.path.isabs(val) and os.path.isfile(val) and os.access(val, os.X_OK):
        return val
    return default


def _router_endpoint():
    host = os.environ.get("AI_OS_GAMING_YIELD_HOST", "127.0.0.1") or "127.0.0.1"
    raw_port = os.environ.get("AI_OS_GAMING_YIELD_PORT", "8080")
    try:
        port = int(raw_port)
    except ValueError:
        port = 8080
    if not 1 <= port <= 65535:
        port = 8080
    return host, port


def _deadline_expired(_signum, _frame):
    raise TimeoutError("router deadline expired")


def unload():
    deadline = time.monotonic() + 0.5
    host, port = _router_endpoint()

    def request(path, body=None):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("router deadline expired")
        conn = http.client.HTTPConnection(host, port, timeout=remaining)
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


def clear():
    deadline = time.monotonic() + 0.3
    nvidia_smi = _bin_override("AI_OS_NVIDIA_SMI_BIN", "/usr/bin/nvidia-smi")
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            rows = subprocess.check_output(
                [nvidia_smi, "--query-compute-apps=process_name,used_memory",
                 "--format=csv,noheader,nounits"], text=True, timeout=remaining)
            held = 0
            for row in rows.splitlines():
                if not row.strip():
                    continue
                if "," not in row:
                    return False
                name, memory = row.rsplit(",", 1)
                if os.path.basename(name.strip()).lower() != "llama-server":
                    continue
                if not memory.strip().isdigit():
                    return False
                held += int(memory.strip())
            if held == 0:
                return True
        except (OSError, ValueError, subprocess.SubprocessError):
            return False
        time.sleep(min(0.025, max(0, deadline - time.monotonic())))
    return False


def main(mode):
    systemctl = _bin_override("AI_OS_SYSTEMCTL_BIN", "/usr/bin/systemctl")
    if mode in ("restore", "end"):
        return subprocess.call([systemctl, "start", "ai-gpu-router.service"])
    if mode not in ("unload", "start"):
        return 2
    try:
        if hasattr(signal, "setitimer"):
            signal.signal(signal.SIGALRM, _deadline_expired)
            signal.setitimer(signal.ITIMER_REAL, 0.5)
        try:
            unload()
        finally:
            if hasattr(signal, "setitimer"):
                signal.setitimer(signal.ITIMER_REAL, 0)
    except (OSError, http.client.HTTPException, ValueError, TypeError, KeyError) as exc:
        print(f"Router unload failed: {exc}", file=sys.stderr)
    else:
        if clear():
            return 0
    if subprocess.call([systemctl, "stop", "ai-gpu-router.service"]):
        print("GPU router stop failed", file=sys.stderr)
        return 1
    if not clear():
        print("Cannot verify zero llama-server VRAM after stop", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
