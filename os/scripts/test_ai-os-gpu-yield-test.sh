#!/usr/bin/env bash
# Only fixture commands are on the verifier's PATH. Never contact the real router or GPU.
set -euo pipefail
repo_scripts="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
script="$repo_scripts/ai-os-gpu-yield-test.sh"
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

# --- End-to-end production gaming_yield.py tests via strict keyword-DI (Linux CI) ---
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        printf 'SKIP: prod gaming_yield.py POSIX fixtures (verified on Linux CI)\n'
        exit 0
        ;;
esac
python_bin="$(command -v python3 || command -v python)"
"$python_bin" - "$repo_scripts" "$fixtures" <<'PY'
import http.server
import json
import os
import stat
import sys
import threading
import time

repo_scripts, fixtures = sys.argv[1], sys.argv[2]
sys.path.insert(0, repo_scripts)
import gaming_yield

# Reject non-loopback hosts explicitly.
try:
    gaming_yield.unload(host="example.com", port=8080)
except ValueError:
    print("PASS: non-loopback-rejected")
else:
    raise AssertionError("non-loopback endpoint must raise ValueError")

def make_exe(path, body):
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(body)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

def run_prod_case(
    name,
    handler_cls,
    expect_rc,
    expect_stop_args,
    expect_post=None,
    max_elapsed=None,
    initial_rows=None,
    cleared_rows=None,
    stop_rc=0,
    mainpid_rc=0,
    expect_deadline_window=None,
):
    state = {"posts": [], "release": threading.Event(), "get_entered_at": None}
    stop_log = os.path.join(fixtures, f"{name}.stop")
    stop_ts_log = os.path.join(fixtures, f"{name}.stop_ts")
    for p in (stop_log, stop_ts_log):
        if os.path.exists(p):
            os.unlink(p)
    vram_flag = os.path.join(fixtures, f"{name}.cleared")
    case_rt_dir = os.path.join(fixtures, f"{name}-rt")
    os.makedirs(case_rt_dir, exist_ok=True)
    gaming_marker = os.path.join(case_rt_dir, "gaming_yield.active")
    if os.path.exists(gaming_marker):
        os.unlink(gaming_marker)
    if os.path.exists(vram_flag):
        os.unlink(vram_flag)

    init_txt = initial_rows or "901, /usr/bin/game, [N/A]\\n101, /usr/bin/llama-server, 1024\\n"
    clear_txt = cleared_rows or "901, /usr/bin/game, [N/A]\\n902, /usr/bin/my-llama-server-helper, 2048\\n101, /usr/bin/llama-server, 0\\n"

    smi_path = os.path.join(fixtures, f"{name}-smi")
    make_exe(
        smi_path,
        f"""#!/usr/bin/env bash
[[ "$1" == "--query-compute-apps=pid,process_name,used_memory" ]] || exit 2
if [[ -f "{vram_flag}" ]]; then
    printf '{clear_txt}'
else
    printf '{init_txt}'
fi
""",
    )
    sc_path = os.path.join(fixtures, f"{name}-sc")
    make_exe(
        sc_path,
        f"""#!/usr/bin/env bash
if [[ "$*" == "show -p MainPID --value ai-gpu-router.service" ]]; then
    if [[ {mainpid_rc} -ne 0 ]]; then
        exit {mainpid_rc}
    fi
    echo 101
    exit 0
fi
if [[ "$*" == "stop ai-gpu-router.service" ]]; then
    echo "$*" >> "{stop_log}"
    "{sys.executable}" -c 'import time; print(f"{{time.time():.6f}}")' >> "{stop_ts_log}"
    if [[ {stop_rc} -eq 0 ]]; then
        touch "{vram_flag}"
    fi
    exit {stop_rc}
fi
echo "UNEXPECTED systemctl args: $*" >&2
exit 2
""",
    )

    class BoundHandler(handler_cls):
        ctx = state
        cleared_path = vram_flag

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), BoundHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    t0 = time.monotonic()
    try:
        rc = gaming_yield.main(
            "unload",
            host="127.0.0.1",
            port=port,
            nvidia_smi=smi_path,
            systemctl=sc_path,
            runtime_dir=case_rt_dir,
        )
        elapsed = time.monotonic() - t0
        assert rc == expect_rc, f"{name}: rc={rc}, expected={expect_rc}"
        assert os.path.exists(gaming_marker), f"{name}: gaming_yield.active marker not created"
        if max_elapsed is not None:
            assert elapsed <= max_elapsed, f"{name}: elapsed={elapsed:.3f}s > {max_elapsed}s"
        logged = open(stop_log, encoding="utf-8").read().splitlines() if os.path.exists(stop_log) else []
        assert logged == expect_stop_args, f"{name}: stop_args={logged}, expected={expect_stop_args}"
        if expect_deadline_window is not None:
            assert state["get_entered_at"] is not None, f"{name}: stalled GET handler was never entered"
            stop_ts = float(open(stop_ts_log, encoding="utf-8").read().splitlines()[0])
            wait_s = stop_ts - state["get_entered_at"]
            lo, hi = expect_deadline_window
            assert lo <= wait_s <= hi, f"{name}: unload deadline wait={wait_s:.3f}s outside [{lo}, {hi}]s"
        if expect_post is not None:
            assert state["posts"] == expect_post, f"{name}: posts={state['posts']}, expected={expect_post}"
        print(f"PASS: {name}")
    finally:
        state["release"].set()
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
        if self.path != "/models/unload":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length).decode("utf-8"))
        self.ctx["posts"].append((self.path, payload))
        open(self.cleared_path, "w", encoding="utf-8").close()
        self.send_response(200)
        self.end_headers()

class StalledHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass
    def do_GET(self):
        # Record entry and hold open without returning an HTTP error; only the 500 ms deadline may abort it.
        self.ctx["get_entered_at"] = time.time()
        self.ctx["release"].wait(3.0)

run_prod_case(
    "prod-http-unload",
    OkUnloadHandler,
    0,
    [],
    expect_post=[("/models/unload", {"model": "daily-flow"})],
)
run_prod_case(
    "prod-stalled-fallback-stop",
    StalledHandler,
    0,
    ["stop ai-gpu-router.service"],
    max_elapsed=1.2,
    expect_deadline_window=(0.40, 0.90),
)
run_prod_case(
    "prod-mainpid-unknown-name",
    StalledHandler,
    1,
    ["stop ai-gpu-router.service"],
    initial_rows="101, [N/A], 1024\\n",
    cleared_rows="101, [N/A], 1024\\n",
    stop_rc=0,
)
run_prod_case(
    "prod-failed-mainpid-unknown-name",
    StalledHandler,
    1,
    ["stop ai-gpu-router.service"],
    initial_rows="101, [N/A], 1024\\n",
    cleared_rows="101, [N/A], 1024\\n",
    stop_rc=0,
    mainpid_rc=1,
)
run_prod_case(
    "prod-other-worker-unknown-name",
    StalledHandler,
    1,
    ["stop ai-gpu-router.service"],
    initial_rows="101, /usr/bin/llama-server, 0\\n102, [N/A], 1024\\n",
    cleared_rows="102, [N/A], 1024\\n",
    stop_rc=0,
)
run_prod_case(
    "prod-stop-failure",
    StalledHandler,
    1,
    ["stop ai-gpu-router.service"],
    stop_rc=1,
)
PY
