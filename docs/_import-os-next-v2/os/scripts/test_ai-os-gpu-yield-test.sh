#!/usr/bin/env bash
# Tests for ai-os-gpu-yield-test.sh
# Uses mock commands to simulate nvidia-smi and curl behavior.
# Runs on Linux only.
set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="${TEST_DIR}/ai-os-gpu-yield-test.sh"
TMPDIR="$(mktemp -d)"
MOCKDIR="${TMPDIR}/mockbin"
mkdir -p "${MOCKDIR}"

# Add mock bin dir to PATH so our mocks take precedence
PATH="${MOCKDIR}:${PATH}"
export PATH

pass_count=0
fail_count=0

pass() {
    pass_count=$((pass_count + 1))
    echo "PASS: $1"
}

fail() {
    fail_count=$((fail_count + 1))
    echo "FAIL: $1"
}

# --- Mock: nvidia-smi returning VRAM > 0 (resident model present) ---
mock_nvidia_smi_with_vram() {
    cat > "${MOCKDIR}/nvidia-smi" <<'EOF'
#!/usr/bin/env bash
echo "process_name,used_memory"
echo "llama-server,2048"
EOF
    chmod +x "${MOCKDIR}/nvidia-smi"
}

# --- Mock: nvidia-smi returning VRAM = 0 (no resident model) ---
mock_nvidia_smi_zero_vram() {
    cat > "${MOCKDIR}/nvidia-smi" <<'EOF'
#!/usr/bin/env bash
echo "process_name,used_memory"
EOF
    chmod +x "${MOCKDIR}/nvidia-smi"
}

# --- Mock: nvidia-smi missing ---
mock_no_nvidia_smi() {
    rm -f "${MOCKDIR}/nvidia-smi"
}

# --- Mock: curl returning HTTP 200 ---
mock_curl_success() {
    cat > "${MOCKDIR}/curl" <<'EOF'
#!/usr/bin/env bash
echo ""
echo "200"
EOF
    chmod +x "${MOCKDIR}/curl"
}

# --- Mock: curl returning HTTP 503 ---
mock_curl_failure() {
    cat > "${MOCKDIR}/curl" <<'EOF'
#!/usr/bin/env bash>
echo ""
echo "503"
EOF
    chmod +x "${MOCKDIR}/curl"
}

# --- Mock: curl missing ---
mock_no_curl() {
    rm -f "${MOCKDIR}/curl"
}

# --- Mock: date returning increasing timestamps ---
# We control time via a counter file
mock_date_counter() {
    local start_ms="${1:-1000000}"
    cat > "${MOCKDIR}/date" <<EOF
#!/usr/bin/env bash
if [ "\$1" = "+%s%3N" ]; then
    cat "${MOCKDIR}/.date_counter"
else
    date "\$@"
fi
EOF
    chmod +x "${MOCKDIR}/date"
    echo "${start_ms}" > "${MOCKDIR}/.date_counter"
}

advance_date() {
    local ms="${1:-100}"
    local cur
    cur="$(cat "${MOCKDIR}/.date_counter")"
    cur=$((cur + ms))
    echo "${cur}" > "${MOCKDIR}/.date_counter"
}

# --- Test: dry-run mode produces valid JSON with dry_run=true ---
test_dry_run() {
    mock_nvidia_smi_with_vram
    mock_curl_success
    mock_date_counter 1000000

    output="$(bash "${SCRIPT}" --dry-run)" || { fail "dry-run should exit 0"; return; }
    echo "${output}" | grep -q '"dry_run":true' || { fail "dry-run should have dry_run=true"; return; }
    echo "${output}" | grep -q '"ok":true' || { fail "dry-run should have ok=true"; return; }
    pass "dry-run returns valid JSON with dry_run=true"
}

# --- Test: missing nvidia-smi → error ---
test_missing_nvidia_smi() {
    mock_no_nvidia_smi
    mock_date_counter 1000000

    output="$(bash "${SCRIPT}" 2>&1)" || true
    echo "${output}" | grep -q '"ok":false' || { fail "missing nvidia-smi should produce ok=false"; return; }
    echo "${output}" | grep -q 'nvidia-smi not found' || { fail "missing nvidia-smi should report error"; return; }
    pass "missing nvidia-smi produces error"
}

# --- Test: unload success with VRAM dropping to 0 → pass ---
test_successful_yield() {
    mock_nvidia_smi_with_vram
    mock_curl_success
    mock_date_counter 1000000

    output="$(bash "${SCRIPT}" 2>&1)" || { fail "successful yield should exit 0"; return; }
    echo "${output}" | grep -q '"ok":true' || { fail "successful yield should have ok=true"; return; }
    echo "${output}" | grep -q '"ai_vram_mb":0' || { fail "successful yield should have ai_vram_mb=0"; return; }
    pass "successful yield with VRAM dropping to 0 passes"
}

# --- Test: residual VRAM after deadline → fail ---
test_residual_vram_after_deadline() {
    # nvidia-smi always returns 2048 MB (VRAM never yields)
    mock_nvidia_smi_with_vram
    mock_curl_success
    mock_date_counter 1000000

    output="$(bash "${SCRIPT}" 2>&1)" || true
    echo "${output}" | grep -q '"ok":false' || { fail "residual VRAM should fail"; return; }
    pass "residual VRAM after deadline fails"
}

# --- Test: API failure (HTTP 503) → fail ---
test_api_failure() {
    mock_nvidia_smi_with_vram
    mock_curl_failure
    mock_date_counter 1000000

    output="$(bash "${SCRIPT}" 2>&1)" || true
    echo "${output}" | grep -q '"ok":false' || { fail "API failure should fail"; return; }
    pass "API failure correctly fails"
}

# --- Test: nvidia-smi query failure during sampling → fail ---
test_query_failure_during_yield() {
    # nvidia-smi returns garbage (unparseable)
    cat > "${MOCKDIR}/nvidia-smi" <<'EOF'
#!/usr/bin/env bash
echo "garbage output"
EOF
    chmod +x "${MOCKDIR}/nvidia-smi"
    mock_curl_success
    mock_date_counter 1000000

    output="$(bash "${SCRIPT}" 2>&1)" || true
    echo "${output}" | grep -q '"ok":false' || { fail "nvidia-smi query failure should fail"; return; }
    pass "nvidia-smi query failure during yield fails"
}

# --- Test: no resident model (VRAM already 0) → pass immediately ---
test_no_resident_model() {
    mock_nvidia_smi_zero_vram
    mock_curl_success
    mock_date_counter 1000000

    output="$(bash "${SCRIPT}" 2>&1)" || { fail "no resident model should pass quickly"; return; }
    echo "${output}" | grep -q '"ok":true' || { fail "no resident model should pass"; return; }
    pass "no resident model (VRAM already 0) passes immediately"
}

# --- Run all tests ---
echo "=== VRAM Yield Verifier Tests ==="
test_dry_run
test_missing_nvidia_smi
test_successful_yield
test_residual_vram_after_deadline
test_api_failure
test_query_failure_during_yield
test_no_resident_model

echo ""
echo "Results: ${pass_count} passed, ${fail_count} failed"
if [ "${fail_count}" -gt 0 ]; then
    exit 1
fi
exit 0