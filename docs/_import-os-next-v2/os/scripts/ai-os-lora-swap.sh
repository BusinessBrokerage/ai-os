#!/usr/bin/env bash
set -euo pipefail

ENDPOINT="${AI_OS_GPU_ROUTER:-http://127.0.0.1:8080}"
DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then
    DRY_RUN=1
    shift
fi

CMD="${1:-list}"
case "${CMD}" in
    list)
        if [[ "${DRY_RUN}" -eq 1 ]]; then
            printf '{"ok":true,"dry_run":true,"action":"list","url":"%s/lora-adapters"}\n' "${ENDPOINT}"
            exit 0
        fi
        curl -sf --max-time 2 "${ENDPOINT}/lora-adapters" || printf '{"ok":false,"detail":"router_offline"}\n'
        ;;
    swap)
        ID="${2:-0}"
        SCALE="${3:-1.0}"
        PAYLOAD="[{\"id\":${ID},\"scale\":${SCALE}}]"
        if [[ "${DRY_RUN}" -eq 1 ]]; then
            printf '{"ok":true,"dry_run":true,"action":"swap","id":%s,"scale":%s}\n' "${ID}" "${SCALE}"
            exit 0
        fi
        curl -sf --max-time 2 -X POST -H 'Content-Type: application/json' -d "${PAYLOAD}" "${ENDPOINT}/lora-adapters" \
            || printf '{"ok":false,"detail":"router_offline"}\n'
        ;;
    clear)
        if [[ "${DRY_RUN}" -eq 1 ]]; then
            printf '{"ok":true,"dry_run":true,"action":"clear"}\n'
            exit 0
        fi
        curl -sf --max-time 2 -X POST -H 'Content-Type: application/json' -d '[]' "${ENDPOINT}/lora-adapters" \
            || printf '{"ok":false,"detail":"router_offline"}\n'
        ;;
    *)
        printf '{"ok":false,"error":"usage: ai-os-lora-swap [--dry-run] list|swap <id> [scale]|clear"}\n'
        exit 2
        ;;
esac
