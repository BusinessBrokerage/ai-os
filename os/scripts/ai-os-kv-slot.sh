#!/usr/bin/env bash
set -euo pipefail

ENDPOINT="${AI_OS_GPU_ROUTER:-http://127.0.0.1:8080}"
KV_DIR="/var/lib/ai-os/kv-cache"
DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then
    DRY_RUN=1
    shift
fi

CMD="${1:-list}"
case "${CMD}" in
    list)
        if [[ "${DRY_RUN}" -eq 1 ]]; then
            printf '{"ok":true,"dry_run":true,"action":"list","dir":"%s"}\n' "${KV_DIR}"
            exit 0
        fi
        ls -1 "${KV_DIR}" 2>/dev/null || true
        ;;
    save|restore)
        NAME="${2:-default.bin}"
        if [[ "${DRY_RUN}" -eq 1 ]]; then
            printf '{"ok":true,"dry_run":true,"action":"%s","filename":"%s"}\n' "${CMD}" "${NAME}"
            exit 0
        fi
        curl -sf --max-time 5 -X POST -H 'Content-Type: application/json' \
            -d "{\"filename\":\"${NAME}\"}" \
            "${ENDPOINT}/slots/0?action=${CMD}" \
            || printf '{"ok":false,"detail":"router_offline"}\n'
        ;;
    clone)
        SRC="${2:-}"
        DST="${3:-}"
        if [[ -z "${SRC}" || -z "${DST}" ]]; then
            printf '{"ok":false,"error":"usage: ai-os-kv-slot clone <src> <dst>"}\n'
            exit 2
        fi
        if [[ "${DRY_RUN}" -eq 1 ]]; then
            printf '{"ok":true,"dry_run":true,"action":"clone","src":"%s","dst":"%s"}\n' "${SRC}" "${DST}"
            exit 0
        fi
        cp --reflink=auto "${KV_DIR}/${SRC}" "${KV_DIR}/${DST}"
        printf '{"ok":true,"action":"clone","src":"%s","dst":"%s"}\n' "${SRC}" "${DST}"
        ;;
    *)
        printf '{"ok":false,"error":"usage: ai-os-kv-slot [--dry-run] list|save <name>|restore <name>|clone <src> <dst>"}\n'
        exit 2
        ;;
esac
