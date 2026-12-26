#!/usr/bin/env bash
# AI-OS v2.4 — Zero-Token Local CI Runner (Linux / bootc dev host)
# Run before committing or escalating any failure to a cloud model.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "==> cargo check --workspace"
cargo check --workspace

echo "==> cargo test --workspace"
cargo test --workspace

echo "==> ai-osd --demo-taint-audit"
cargo run -q -p ai-osd -- --demo-taint-audit

echo "==> python3 benchmark unit tests"
python3 -m unittest discover -s benchmarks -v

echo "==> python3 ai-forge unit tests"
python3 -m unittest discover -s tools/ai_forge/tests -v

echo "==> Stage 0 benchmark dry-run"
python3 benchmarks/bench_matrix.py --dry-run

if command -v shellcheck >/dev/null 2>&1; then
  echo "==> shellcheck os/scripts/*.sh scripts/*.sh"
  shellcheck os/scripts/*.sh scripts/*.sh
else
  echo "[SKIP] shellcheck not installed"
fi

echo "==> Pre-build validation"
./scripts/pre-build.sh

echo "All local zero-token CI checks passed."
