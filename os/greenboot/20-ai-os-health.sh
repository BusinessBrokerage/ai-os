#!/usr/bin/env bash
# Required offline health gate; a model-free first boot is legitimate.
set -euo pipefail
socket_ok=false first_boot_ok=false router_status=not_checked ok=false
case "$*" in
  --dry-run) printf '{"ok":true,"dry_run":true,"socket_ok":null,"first_boot_ok":null,"router_status":"simulated"}\n'; exit 0 ;;
  "") ;;
  *) exit 2 ;;
esac
SOCKET_PATH=/run/ai-os/ai-osd.sock
FIRST_BOOT_CHECK=/usr/bin/ai-os-first-boot-check
MODELS_DIR=/var/lib/ai-os/models
HEALTH_URL=http://127.0.0.1:8081/health
for ((i=0;i<15;i++)); do
    if [[ -S "$SOCKET_PATH" ]]; then socket_ok=true; break; fi
    sleep 1
done
if [[ -x "$FIRST_BOOT_CHECK" ]] && receipt="$("$FIRST_BOOT_CHECK")" && jq -e '.ok == true and .dry_run == false' <<< "$receipt" >/dev/null; then first_boot_ok=true; fi
if [[ ! -d "$MODELS_DIR" ]]; then
    router_status=missing_models_dir
elif model="$(find "$MODELS_DIR" -type f -name '*.gguf' -print -quit)"; then
    if [[ -z "$model" ]]; then router_status=skipped_no_models
    else
        router_status=unhealthy
        for ((i=0;i<10;i++)); do
            if curl -fsS --max-time 2 "$HEALTH_URL" >/dev/null 2>&1; then router_status=ok; break; fi
            sleep 1
        done
    fi
else router_status=model_scan_failed
fi
if [[ "$socket_ok" == true && "$first_boot_ok" == true && ( "$router_status" == ok || "$router_status" == skipped_no_models ) ]]; then ok=true; fi
printf '{"ok":%s,"dry_run":false,"socket_ok":%s,"first_boot_ok":%s,"router_status":"%s"}\n' "$ok" "$socket_ok" "$first_boot_ok" "$router_status"
[[ "$ok" == true ]]
