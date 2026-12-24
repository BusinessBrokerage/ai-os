#!/usr/bin/env bash
# Run only on a Linux test host when the operator explicitly wants a GPU yield.
set -euo pipefail
case "$*" in
  --dry-run) printf '{"ok":true,"dry_run":true,"ai_vram_mb":null,"latency_ms":null,"target_ms":300}\n'; exit 0 ;;
  "") ;;
  *) exit 2 ;;
esac
target_ms=300
start="$(date +%s%3N)"
yield_ok=false
if /usr/bin/ai-os-gaming-yield unload >/dev/null 2>&1; then yield_ok=true; fi
vram=null
if rows="$(nvidia-smi --query-compute-apps=process_name,used_memory --format=csv,noheader,nounits 2>/dev/null)"; then
    if measured="$(awk -F, 'BEGIN { n=0; bad=0 } /llama-server/ { gsub(/[[:space:]]/,"",$2); if ($2 !~ /^[0-9]+$/) bad=1; else n+=$2 } END { if (bad) exit 1; print n }' <<< "$rows")"; then vram="$measured"; fi
fi
elapsed=$(( $(date +%s%3N) - start ))
ok=false
if [[ "$yield_ok" == true && "$vram" == 0 && "$elapsed" -ge 0 && "$elapsed" -le "$target_ms" ]]; then ok=true; fi
printf '{"ok":%s,"dry_run":false,"ai_vram_mb":%s,"latency_ms":%d,"target_ms":%d}\n' "$ok" "$vram" "$elapsed" "$target_ms"
[[ "$ok" == true ]]
