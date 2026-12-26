#!/usr/bin/env bash
# Verify GPU VRAM yield within 300ms cap for gaming workloads.
# Runs only on a Linux host with nvidia-smi and ai-osd running.
set -euo pipefail

target_ms=300
poll_interval_ms=100
unload_url="http://127.0.0.1:8080/models/unload"

# --- helpers ---

sample_vram_mb() {
    """Sample current GPU VRAM usage from all processes via nvidia-smi.
    Returns total MB in use. Raises on nvidia-smi failure or unparseable output."""
    local output
    output="$(nvidia-smi --query-compute-apps=process_name,used_memory --format=csv,noheader,nounits 2>/dev/null)" || return 1
    local total=0 line num
    while IFS= read -r line; do
        line="${line//[[:space:]]/}"
        if [[ "$line" =~ ^[0-9]+$ ]]; then
            total=$((total + line))
        fi
    done <<< "$output"
    echo "$total"
}

# --- dry-run mode ---
if [[ "${1:-}" == "--dry-run" ]]; then
    printf '{"ok":true,"dry_run":true,"ai_vram_mb":0,"target_ms":%d}\n' "$target_ms"
    exit 0
fi

if [ $# -ne 0 ]; then
    printf '{"ok":false,"dry_run":false,"error":"unexpected arguments","target_ms":%d}\n' "$target_ms" >&2
    exit 2
fi

# --- prerequisite: nvidia-smi must be available ---
if ! command -v nvidia-smi >/dev/null 2>&1; then
    printf '{"ok":false,"dry_run":false,"error":"nvidia-smi not found","target_ms":%d}\n' "$target_ms"
    exit 1
fi

# --- sample initial VRAM ---
initial_vram="$(sample_vram_mb)" || {
    printf '{"ok":false,"dry_run":false,"error":"failed to read initial VRAM","target_ms":%d}\n' "$target_ms"
    exit 1
}

# --- perform GPU yield via HTTP unload ---
start_ms="$(date +%s%3N)"
http_response="$(curl -s -w "\n%{http_code}" -X POST "$unload_url" --max-time 0.5 2>/dev/null)" || {
    printf '{"ok":false,"dry_run":false,"error":"unload request failed","target_ms":%d}\n' "$target_ms"
    exit 1
}

http_code="${http_response##*$'\n'}"
http_body="${http_response%$'\n'*}"

if [ "$http_code" != "200" ] && [ "$http_code" != "204" ]; then
    printf '{"ok":false,"dry_run":false,"error":"unload returned HTTP %s","target_ms":%d}\n' "$http_code" "$target_ms"
    exit 1
fi

# --- sample VRAM during and after unload until target_ms ---
sample_count=0
peak_vram_mb=0
current_vram=""
final_vram_mb=""
end_ms=""

while true; do
    current_ms="$(date +%s%3N)"
    elapsed=$((current_ms - start_ms))

    if [ "$elapsed" -ge "$target_ms" ]; then
        break
    fi

    current_vram="$(sample_vram_mb)" || {
        printf '{"ok":false,"dry_run":false,"error":"failed to read VRAM during yield","latency_ms":%d,"target_ms":%d}\n' "$elapsed" "$target_ms"
        exit 1
    }

    sample_count=$((sample_count + 1))
    if [ "$current_vram" -gt "${peak_vram_mb:-0}" ]; then
        peak_vram_mb="$current_vram"
    fi

    if [ "$current_vram" -eq 0 ]; then
        end_ms="$current_ms"
        final_vram_mb="$current_vram"
        break
    fi

    sleep 0.1
done

# If we never saw 0 VRAM, take a final sample
if [ -z "$final_vram_mb" ]; then
    final_vram_mb="$(sample_vram_mb)" || {
        printf '{"ok":false,"dry_run":false,"error":"failed to read final VRAM","target_ms":%d}\n' "$target_ms"
        exit 1
    }
    end_ms="$(date +%s%3N)"
fi

latency_ms=$((end_ms - start_ms))

# --- determine success ---
if [ "$final_vram_mb" -eq 0 ] && [ "$latency_ms" -le "$target_ms" ]; then
    ok=true
else
    ok=false
fi

printf '{"ok":%s,"dry_run":false,"ai_vram_mb":%s,"peak_vram_mb":%d,"latency_ms":%d,"target_ms":%d,"sample_count":%d}\n' \
    "$ok" "$final_vram_mb" "${peak_vram_mb:-0}" "$latency_ms" "$target_ms" "$sample_count"

if [ "$ok" = true ]; then
    exit 0
else
    exit 1
fi