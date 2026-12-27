#!/usr/bin/env bash
# AI-OS v2.4 Gaming VRAM Yield Hook (gamemoded start/end or Steam wrapper)
set -euo pipefail
exec python3 /usr/libexec/ai-os/gaming_yield.py "${1:-unload}"
