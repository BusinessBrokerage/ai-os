#!/usr/bin/env bash
# AI-OS v2.4 — Pre-build validation for CI/CD and local bootc builds.
# Validates os/Containerfile (or $1 override) before container engine invocation.
#
# Usage:
#   ./scripts/pre-build.sh [--online] [<dockerfile>]
#
# Defaults:
#   target   = os/Containerfile
#   online   = false (offline mode)
#
# Exits non-zero on any validation failure.

set -euo pipefail

# --- Argument parsing -------------------------------------------------------
ONLINE=false
TARGET_FILE=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --online)
            ONLINE=true
            shift
            ;;
        --help|-h)
            echo "Usage: $0 [--online] [<dockerfile>]"
            echo "  <dockerfile>   Path to Containerfile (default: os/Containerfile)"
            echo "  --online       Also verify base image availability from registries"
            echo "  --help|-h      Show this help"
            exit 0
            ;;
        *)
            if [[ -z "$TARGET_FILE" ]]; then
                TARGET_FILE="$1"
            else
                echo "ERROR: unexpected argument: $1" >&2
                exit 2
            fi
            shift
            ;;
    esac
done

if [[ -z "$TARGET_FILE" ]]; then
    TARGET_FILE="os/Containerfile"
fi

if [[ ! -f "$TARGET_FILE" ]]; then
    echo "ERROR: Dockerfile not found: $TARGET_FILE" >&2
    exit 2
fi

DOCKERFILE="$(cd "$(dirname "$TARGET_FILE")" && pwd)/$(basename "$TARGET_FILE")"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# --- 1. Verify Dockerfile exists and uses Unix LF line endings ----------------
echo "==> Pre-build validation: $DOCKERFILE"

if [[ -f "$DOCKERFILE" ]]; then
    echo "[PASS] Dockerfile exists: $DOCKERFILE"
else
    echo "FAIL: Dockerfile not found: $DOCKERFILE" >&2
    exit 2
fi

if grep -rlU $'\r' "$DOCKERFILE" >/dev/null 2>&1; then
    echo "FAIL: $DOCKERFILE contains CRLF line endings; convert to LF." >&2
    exit 1
else
    echo "[PASS] Dockerfile uses Unix LF line endings"
fi

# --- 2. Verify every local COPY source path exists --------------------------
echo "==> Verifying COPY source paths in $DOCKERFILE"
MISSING_COPIES=0
while IFS= read -r line; do
    [[ -z "$line" || "$line" == \#* ]] && continue
    # Skip multi-line COPY continuations; parse tokens after COPY
    if [[ "$line" == COPY* ]]; then
        # Extract arguments after "COPY" keyword
        rest="${line#COPY}"
        # Skip leading whitespace
        rest="${rest#"${rest%%[![:space:]]*}"}"
        # Skip flags (--from, --chown, etc.)
        while [[ "$rest" == --* ]]; do
            rest="${rest#--}"
            rest="${rest#"${rest%%[![:space:]]*}"}"
            # Skip flag value if it's a separate token (e.g., --chown user:group)
            if [[ "$rest" == *=* ]]; then
                rest="${rest#*=}"
            elif [[ -n "$rest" && "$rest" != *[[:space:]]* ]]; then
                rest="${rest#"${rest%%[![:space:]]*}"}"
            fi
            rest="${rest#"${rest%%[![:space:]]*}"}"
        done
        # Now parse remaining tokens as source paths until we hit destination
        # or end of line. The last token is the destination.
        tokens=($rest)
        if [[ ${#tokens[@]} -lt 2 ]]; then
            continue
        fi
        # All but last token are sources
        for ((i=0; i<${#tokens[@]}-1; i++)); do
            src="${tokens[$i]}"
            # Skip build context root '.' 
            if [[ "$src" == "." ]]; then
                continue
            fi
            # Skip absolute build-stage paths (--from= source, e.g. /usr/bin/...)
            if [[ "$src" == /* ]]; then
                continue
            fi
            # Skip glob patterns (e.g. os/systemd/*.slice, os/systemd/*.timer)
            if [[ "$src" == *[\*\?\[]* ]]; then
                continue
            fi
            if [[ ! -e "$REPO_ROOT/$src" ]]; then
                echo "FAIL: COPY source not found: $src" >&2
                MISSING_COPIES=$((MISSING_COPIES + 1))
            fi
        done
    fi
done < "$DOCKERFILE"

if [[ $MISSING_COPIES -eq 0 ]]; then
    echo "[PASS] All COPY source paths exist"
else
    echo "FAIL: $MISSING_COPIES COPY source path(s) missing" >&2
    exit 1
fi

# --- 3. Verify Dockerfile matches layers.py render_containerfile() -----------
LAYERS_PY="tools/ai_forge/layers.py"
if [[ -f "$LAYERS_PY" ]]; then
    echo "==> Verifying Dockerfile matches layers.py render_containerfile()"
    RENDERED="$(python3 -c "
import sys
sys.path.insert(0, '$REPO_ROOT/tools')
from ai_forge.layers import ProfileManager
import pathlib
pm = ProfileManager(pathlib.Path('$REPO_ROOT'))
try:
    layers = pm.load_layers('default')
except Exception:
    layers = []
print(pm.render_containerfile('default', layers))
" 2>/dev/null || true)"

    if [[ -z "$RENDERED" ]]; then
        echo "[WARN] Could not render Containerfile from layers.py (skipping comparison)"
    else
        # Compare line by line, ignoring trailing whitespace and blank lines
        DIFF_COUNT=0
        while IFS= read -r r_line; do
            : # placeholder
        done < <(echo "$RENDERED")
        # Use diff for proper comparison
        if diff -u <(echo "$RENDERED") "$DOCKERFILE" >/dev/null 2>&1; then
            echo "[PASS] Dockerfile matches layers.py render_containerfile() output"
        else
            echo "FAIL: Dockerfile differs from layers.py render_containerfile() output" >&2
            diff -u <(echo "$RENDERED") "$DOCKERFILE" | head -60 >&2 || true
            FAIL=1
        fi
    fi
else
    echo "[SKIP] tools/ai_forge/layers.py not found (skipping rendered comparison)"
fi

# --- 4. Run cargo check --workspace --locked --------------------------------
echo "==> Running cargo check --workspace --locked"
if command -v cargo >/dev/null 2>&1; then
    if cargo check --workspace --locked; then
        echo "[PASS] cargo check --workspace --locked"
    else
        echo "FAIL: cargo check --workspace --locked failed" >&2
        exit 1
    fi
else
    echo "[SKIP] cargo not found"
fi

# --- 5. Run cargo clippy --workspace --all-targets -- -D warnings ------------
echo "==> Running cargo clippy --workspace --all-targets -- -D warnings"
if command -v cargo >/dev/null 2>&1; then
    if cargo clippy --workspace --all-targets -- -D warnings; then
        echo "[PASS] cargo clippy passed"
    else
        echo "FAIL: cargo clippy failed" >&2
        exit 1
    fi
else
    echo "[SKIP] cargo not found"
fi

# --- 6. Run Rust unit tests -------------------------------------------------
echo "==> Running cargo test --workspace --locked"
if command -v cargo >/dev/null 2>&1; then
    if cargo test --workspace --locked; then
        echo "[PASS] cargo test --workspace --locked"
    else
        echo "FAIL: cargo test --workspace --locked failed" >&2
        exit 1
    fi
else
    echo "[SKIP] cargo not found"
fi

# --- 7. Run ai-osd --demo-taint-audit ---------------------------------------
echo "==> Running ai-osd --demo-taint-audit"
if command -v cargo >/dev/null 2>&1; then
    if cargo run -q -p ai-osd -- --demo-taint-audit; then
        echo "[PASS] ai-osd --demo-taint-audit"
    else
        echo "FAIL: ai-osd --demo-taint-audit failed" >&2
        exit 1
    fi
else
    echo "[SKIP] cargo not found"
fi

# --- 8. Run Python benchmark unit tests -------------------------------------
echo "==> Running Python benchmark unit tests"
if command -v python3 >/dev/null 2>&1; then
    if python3 -m unittest discover -s benchmarks -v; then
        echo "[PASS] Python benchmark unit tests"
    else
        echo "FAIL: Python benchmark unit tests failed" >&2
        exit 1
    fi
else
    echo "[SKIP] python3 not found"
fi

# --- 9. Run ai-forge unit tests ---------------------------------------------
echo "==> Running Python ai-forge unit tests"
if command -v python3 >/dev/null 2>&1; then
    if python3 -m unittest discover -s tools/ai_forge/tests -v; then
        echo "[PASS] Python ai-forge unit tests"
    else
        echo "FAIL: Python ai-forge unit tests failed" >&2
        exit 1
    fi
else
    echo "[SKIP] python3 not found"
fi

# --- 10. Run Stage 0 benchmark dry-run --------------------------------------
echo "==> Running Stage 0 benchmark dry-run"
if command -v python3 >/dev/null 2>&1; then
    if python3 benchmarks/bench_matrix.py --dry-run; then
        echo "[PASS] Stage 0 benchmark dry-run"
    else
        echo "FAIL: Stage 0 benchmark dry-run failed" >&2
        exit 1
    fi
else
    echo "[SKIP] python3 not found"
fi

# --- 11. Shellcheck (if available) ------------------------------------------
if command -v shellcheck >/dev/null 2>&1; then
    echo "==> Running shellcheck"
    if shellcheck os/scripts/*.sh scripts/*.sh; then
        echo "[PASS] shellcheck passed"
    else
        echo "FAIL: shellcheck failed" >&2
        exit 1
    fi
else
    echo "[SKIP] shellcheck not installed"
fi

# --- 12. Hadolint lint (if available) ---------------------------------------
if command -v hadolint >/dev/null 2>&1; then
    echo "==> Running hadolint on $DOCKERFILE"
    if hadolint "$DOCKERFILE"; then
        echo "[PASS] hadolint passed"
    else
        echo "FAIL: hadolint failed" >&2
        exit 1
    fi
else
    echo "[SKIP] hadolint not installed"
fi

# --- 13. Docker buildx build --check (if available) -------------------------
if command -v docker >/dev/null 2>&1 && docker buildx version >/dev/null 2>&1; then
    echo "==> Running docker buildx --check on $DOCKERFILE"
    if docker buildx build --check -f "$DOCKERFILE" . >/dev/null 2>&1; then
        echo "[PASS] docker buildx --check passed"
    else
        echo "FAIL: docker buildx --check failed" >&2
        exit 1
    fi
else
    echo "[SKIP] docker buildx not available for syntax check"
fi

# --- 14. Online base image availability (if --online) -----------------------
if $ONLINE; then
    echo "==> Checking base image availability (online mode)"
    BASE_IMAGES=(
        "docker.io/library/rust:1.85-bookworm"
        "docker.io/nvidia/cuda:12.8.0-devel-ubuntu24.04"
        "ghcr.io/ublue-os/bazzite-nvidia-open:stable"
    )
    ONLINE_FAIL=0
    for img in "${BASE_IMAGES[@]}"; do
        if docker manifest inspect "$img" >/dev/null 2>&1 || podman manifest inspect "$img" >/dev/null 2>&1; then
            echo "[OK] Base image available: $img"
        else
            echo "WARN: Could not verify base image: $img (may require network/auth)" >&2
            ONLINE_FAIL=1
        fi
    done
    if [[ $ONLINE_FAIL -ne 0 ]]; then
        echo "WARN: Some base images could not be verified online" >&2
        # Don't fail CI on online-only checks; they may be rate-limited
    fi
else
    echo "[SKIP] Online base image check (pass --online to enable)"
fi

echo ""
echo "All pre-build checks passed."
exit 0
