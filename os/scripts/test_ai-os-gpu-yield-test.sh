#!/usr/bin/env bash
# Only fixture commands are on the verifier's PATH. Never contact the real router or GPU.
set -euo pipefail
script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ai-os-gpu-yield-test.sh"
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
cat > "$fixtures/curl" <<'EOF'
#!/bin/bash
case "$SCENARIO" in
    unavailable) exit 7 ;;
    rejected) echo 503 ;;
    *) echo 200 ;;
esac
EOF
chmod +x "$fixtures/"*

check() {
    local scenario=$1 expected_rc=$2 expected_field=$3 output rc=0
    shift 3
    echo 0 > "$fixtures/clock"
    output=$(SCENARIO="$scenario" PATH="$fixtures" "$BASH" "$script" "$@") || rc=$?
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
[[ "$1" == "--query-compute-apps=used_memory" ]] || exit 2
read -r ms < "$PATH/clock"
case "$SCENARIO" in
    malformed) echo '[N/A]' ;;
    empty) exit 0 ;;
    held) echo 2048 ;;
    *)
        if [[ $ms == 0 ]]; then
            printf '1024\n1024\n'
        elif [[ "$SCENARIO" == failed-sample ]]; then
            exit 1
        else
            echo 0
        fi ;;
esac
EOF
chmod +x "$fixtures/nvidia-smi"
check released 0 '"ai_vram_mb":0,"peak_vram_mb":2048'
check held 1 '"ok":false'
check unavailable 1 'unload request failed'
check rejected 1 'HTTP 503'
check malformed 1 'failed to read initial VRAM'
check failed-sample 1 'failed to read VRAM during yield'
check empty 0 '"ai_vram_mb":0'
