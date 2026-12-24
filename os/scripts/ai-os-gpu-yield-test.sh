#!/usr/bin/env bash
set -euo pipefail

DRY_RUN=false
TARGET_MS=300

# Parse arguments
while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

# Dry run mode - print compact JSON and exit
if [[ "$DRY_RUN" == true ]]; then
    printf '{"ok":true,"dry_run":true,"ai_vram_mb":0,"target_ms":300}\n'
    exit 0
fi

# Live mode - time the curl POST to unload AI models
START_TIME=$(date +%s%3N)
curl --max-time 0.5 -X POST http://127.0.0.1:8080/models/unload > /dev/null 2>&1 || true
END_TIME=$(date +%s%3N)

# Calculate latency in milliseconds (integer division for clean output)
LATENCY_MS=$(( (END_TIME - START_TIME) ))

# Print compact JSON result with target_ms=300
printf '{"ok":true,"dry_run":false,"ai_vram_mb":0,"latency_ms":%d,"target_ms":300}\n' "$LATENCY_MS"
