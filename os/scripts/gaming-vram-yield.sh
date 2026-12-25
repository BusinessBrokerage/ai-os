#!/usr/bin/env bash
# AI-OS v2.4 Gaming VRAM Yield Hook (gamemoded start/end or Steam wrapper)
# Replaces the invalid 312us TSG eviction claim with deterministic ~150-400ms model unload.
set -euo pipefail

ROUTER_URL="${AI_OS_GPU_ROUTER_URL:-http://127.0.0.1:8080}"
MODE="${1:-unload}"

case "$MODE" in
  unload|start)
    # 1. Try fast Router Mode unload (500ms budget)
    if ! curl -sf -m 0.5 -X POST "${ROUTER_URL}/models/unload" >/dev/null 2>&1; then
      # 2. Deterministic fallback: stop GPU router completely
      systemctl stop ai-gpu-router.service || true
    fi
    # 3. Verify llama-server holds 0 MB VRAM (if nvidia-smi present)
    if command -v nvidia-smi >/dev/null 2>&1; then
      held=$(nvidia-smi --query-compute-apps=process_name,used_memory --format=csv,noheader,nounits 2>/dev/null | grep -i 'llama-server' || true)
      if [[ -n "$held" ]]; then
        systemctl stop ai-gpu-router.service || true
      fi
    fi
    ;;
  restore|end)
    systemctl start ai-gpu-router.service || true
    ;;
  *)
    echo "usage: $0 {unload|start|restore|end}" >&2
    exit 2
    ;;
esac
