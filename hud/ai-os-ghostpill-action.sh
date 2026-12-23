#!/usr/bin/env bash
set -euo pipefail

DRY_RUN=false
ACTION=""
ID=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        approve|reject|undo)
            ACTION="$1"
            shift
            ;;
        *)
            ID="$1"
            shift
            ;;
    esac
done

if [[ -z "$ACTION" || -z "$ID" ]]; then
    echo '{"ok":false,"error":"missing action or id"}' >&2
    exit 1
fi

if $DRY_RUN; then
    python3 -c 'import json, sys; print(json.dumps({"ok": True, "action": sys.argv[1], "id": sys.argv[2], "dry_run": True}, separators=(",", ":")))' "$ACTION" "$ID"
    exit 0
fi

case "$ACTION" in
    approve|reject)
        python3 -c '
import json, socket, sys
sock_path = "/run/ai-os/ai-osd.sock"
payload = json.dumps({"action": sys.argv[1], "id": sys.argv[2]}, separators=(",", ":")) + "\n"
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.settimeout(2.0)
    s.connect(sock_path)
    s.sendall(payload.encode("utf-8"))
print(json.dumps({"ok": True, "action": sys.argv[1], "id": sys.argv[2], "sent": True}, separators=(",", ":")))
' "$ACTION" "$ID"
        ;;
    undo)
        /usr/bin/ai-os-checkpoint rollback "$ID"
        ;;
esac

exit 0
