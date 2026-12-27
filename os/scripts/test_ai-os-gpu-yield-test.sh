#!/usr/bin/env bash
# Only fixture commands are on the verifier's PATH. Never contact the real router or GPU.
set -euo pipefail
repo_scripts="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
script="$repo_scripts/ai-os-gpu-yield-test.sh"
prod_py="$repo_scripts/gaming_yield.py"
fixtures=$(mktemp -d)
trap 'rm -rf -- "$fixtures"' EXIT

cat > "$fixtures/date" <<'EOF'
#!/bin/bash
read -r ms < "$PATH/clock"
echo "$ms"
echo "$((ms + 50))" > "$PATH/clock"
EOF
cat > "$fixtures/sleep" <<'EOF'
#!/bin/bash
exit 0
EOF
cat > "$fixtures/ai-os-gaming-yield" <<'EOF'
#!/bin/bash
[[ "$1" == "unload" ]] || exit 2
case "$SCENARIO" in
    hook-fail) exit 1 ;;
    *) exit 0 ;;
esac
EOF
chmod +x "$fixtures/"*

check() {
    local scenario=$1 expected_rc=$2 expected_field=$3 output rc=0
    shift 3
    echo 0 > "$fixtures/clock"
    output=$(SCENARIO="$scenario" AI_OS_GAMING_YIELD_BIN="$fixtures/ai-os-gaming-yield" PATH="$fixtures" "$BASH" "$script" "$@") || rc=$?
    if [[ $rc != "$expected_rc" || "$output" != *"$expected_field"* ]]; then
        printf 'FAIL: %s exited %s: %s\n' "$scenario" "$rc" "$output" >&2
        exit 1
    fi
    printf 'PASS: %s\n' "$scenario"
}

check dry-run 0 '"dry_run":true' --dry-run
check missing 1 'nvidia-smi not found'

cat > "$fixtures/nvidia-smi" <<'EOF'
#!/bin/bash
read -r ms < "$PATH/clock"
if [[ "$1" == "--query-compute-apps=pid,process_name,used_memory" ]]; then
    case "$SCENARIO" in
        malformed) printf '101, /usr/bin/llama-server, [N/A]\n' ;;
        empty) exit 0 ;;
        held) printf '101, /usr/bin/llama-server, 2048\n' ;;
        unrelated-game)
            if [[ $ms == 0 ]]; then
                printf '101, /usr/bin/llama-server, 1024\n901, /usr/bin/game, 2048\n'
            else
                printf '901, /usr/bin/game, 2048\n'
            fi ;;
        unrelated-na)
            if [[ $ms == 0 ]]; then
                printf '901, /usr/bin/game, [N/A]\n902, /usr/bin/my-llama-server-helper, 2048\n101, /usr/bin/llama-server, 1024\n'
            else
                printf '901, /usr/bin/game, [N/A]\n902, /usr/bin/my-llama-server-helper, 2048\n101, /usr/bin/llama-server, 0\n'
            fi ;;
        *)
            if [[ $ms == 0 ]]; then
                printf '101, /usr/bin/llama-server, 1024\n102, /usr/bin/llama-server, 1024\n'
            elif [[ "$SCENARIO" == failed-sample ]]; then
                exit 1
            else
                printf '101, /usr/bin/llama-server, 0\n'
            fi ;;
    esac
    exit 0
fi
exit 2
EOF
chmod +x "$fixtures/nvidia-smi"
check released 0 '"ai_vram_mb":0,"peak_vram_mb":2048'
check unrelated-game 0 '"ai_vram_mb":0,"peak_vram_mb":1024'
check unrelated-na 0 '"ai_vram_mb":0,"peak_vram_mb":1024'
check held 1 '"ok":false'
check hook-fail 1 'gaming yield hook failed'
check malformed 1 'failed to read initial VRAM'
check failed-sample 1 'failed to read VRAM during yield'
check empty 0 '"ai_vram_mb":0'

# --- End-to-end production gaming_yield.py tests with controlled HTTP/nvidia-smi/systemctl ---
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        printf 'SKIP: prod gaming_yield.py POSIX fixtures (verified on Linux CI)\n'
        exit 0
        ;;
esac
python_bin="$(command -v python3 || command -v python)"
"$python_bin" - "$prod_py" "$fixtures" <<'PY'
import http.server
import json
import os
import stat
import subprocess
import sys
import threading
import time

prod_py, fixtures = sys.argv[1], sys.argv[2]

def make_exe(path, body):
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(body)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

def run_prod_case(name, handler_cls, expect_rc, expect_stop_called, expect_unload_model=None):
    state = {"unloaded": [], "stopped": False, "vram_cleared": False}
    stop_log = os.path.join(fixtures, f"{name}.stop")
    if os.path.exists(stop_log):
        os.unlink(stop_log)
    vram_flag = os.path.join(fixtures, f"{name}.cleared")
    if os.path.exists(vram_flag):
        os.unlink(vram_flag)

    smi_path = os.path.join(fixtures, f"{name}-smi")
    make_exe(
        smi_path,
        f"""#!/usr/bin/env bash
if [[ -f "{vram_flag}" ]]; then
    printf '/usr/bin/game, [N/A]\\n/usr/bin/my-llama-server-helper, 2048\\n/usr/bin/llama-server, 0\\n'
else
    printf '/usr/bin/game, [N/A]\\n/usr/bin/llama-server, 1024\\n'
fi
""",
    )
    sc_path = os.path.join(fixtures, f"{name}-sc")
    if name == "prod-stop-failure":
        make_exe(sc_path, f"#!/usr/bin/env bash\necho \"$*\" >> \"{stop_log}\"\nexit 1\n")
    else:
        make_exe(sc_path, f"#!/usr/bin/env bash\necho \"$*\" >> \"{stop_log}\"\ntouch \"{vram_flag}\"\nexit 0\n")

    class BoundHandler(handler_cls):
        ctx = state
        cleared_path = vram_flag

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), BoundHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        env = os.environ.copy()
        env.update({
            "AI_OS_GAMING_YIELD_HOST": "127.0.0.1",
            "AI_OS_GAMING_YIELD_PORT": str(port),
            "AI_OS_NVIDIA_SMI_BIN": smi_path,
            "AI_OS_SYSTEMCTL_BIN": sc_path,
        })
        proc = subprocess.run([sys.executable, prod_py, "unload"], env=env, capture_output=True, text=True, timeout=10, check=False)
        assert proc.returncode == expect_rc, f"{name}: rc={proc.returncode}, stderr={proc.stderr}"
        stop_called = os.path.exists(stop_log)
        assert stop_called == expect_stop_called, f"{name}: stop_called={stop_called}, expected={expect_stop_called}"
        if expect_unload_model is not None:
            assert state["unloaded"] == [expect_unload_model], f"{name}: unloaded={state['unloaded']}"
        print(f"PASS: {name}")
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)

class OkUnloadHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass
    def do_GET(self):
        if self.path == "/models":
            body = json.dumps({"data": [{"id": "daily-flow", "status": {"value": "loaded"}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length).decode("utf-8"))
        self.ctx["unloaded"].append(payload.get("model"))
        open(self.cleared_path, "w", encoding="utf-8").close()
        self.send_response(200)
        self.end_headers()

class TimeoutHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass
    def do_GET(self):
        time.sleep(1.0)
        self.send_response(500)
        self.end_headers()

run_prod_case("prod-http-unload", OkUnloadHandler, 0, False, expect_unload_model="daily-flow")
run_prod_case("prod-http-fallback-stop", TimeoutHandler, 0, True)
run_prod_case("prod-stop-failure", TimeoutHandler, 1, True)
PY
