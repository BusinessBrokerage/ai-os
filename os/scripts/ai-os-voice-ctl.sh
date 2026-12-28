#!/usr/bin/env bash
set -euo pipefail

# Voice runtime remains excluded from the image pending its approved ADR and
# measured Linux evidence. A binary on PATH is not a readiness signal.
DRY_RUN=false
ACTION=""
invalid() {
    printf '{"ok":false,"ready":false,"error":"invalid arguments","vram_mb":null}\n'
    exit 2
}
while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)
            [[ "$DRY_RUN" == false ]] || invalid
            DRY_RUN=true
            ;;
        status|stt|tts)
            [[ -z "$ACTION" ]] || invalid
            ACTION="$1"
            ;;
        *) invalid ;;
    esac
    shift
done
[[ -n "$ACTION" ]] || invalid
if [[ "$DRY_RUN" == true ]]; then
    printf '{"ok":true,"ready":false,"action":"%s","dry_run":true,"vram_mb":null}\n' "$ACTION"
    exit 0
fi
printf '{"ok":false,"ready":false,"action":"%s","dry_run":false,"vram_mb":null,"error":"voice runtime not shipped"}\n' "$ACTION"
exit 1
