#!/usr/bin/env bash
# Verify GPU VRAM yield within 300ms cap for gaming workloads.
# Runs only on a Linux host with nvidia-smi and ai-osd running.
set -euo pipefail

target_ms=300
yield_hook="${AI_OS_GAMING_YIELD_BIN:-/usr/bin/ai-os-gaming-yield}"
if [[ ! -x "$yield_hook" ]] && command -v ai-os-gaming-yield >/dev/null 2>&1; then
    yield_hook="$(command -v ai-os-gaming-yield)"
fi

# --- helpers ---

sample_vram_mb() {
    # Query exact AI (llama-server or ai-gpu-router.service MainPID) compute apps only.
    # Unrelated processes (including [N/A] memory rows) are skipped before memory validation.
    local output total=0 line pid proc rest mem base router_pid="0"
    if command -v systemctl >/dev/null 2>&1; then
        router_pid="$(systemctl show -p MainPID --value ai-gpu-router.service 2>/dev/null || echo 0)"
        [[ "$router_pid" =~ ^[1-9][0-9]*$ ]] || router_pid="0"
    fi
    output="$(nvidia-smi --query-compute-apps=pid,process_name,used_memory --format=csv,noheader,nounits 2>/dev/null)" || return 1
    if [[ -z "$output" ]]; then
        echo 0
        return
    fi
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        [[ "$line" == *,*,* ]] || return 1
        pid="${line%%,*}"
        rest="${line#*,}"
        proc="${rest%,*}"
        mem="${rest##*,}"
        pid="${pid#"${pid%%[![:space:]]*}"}"
        pid="${pid%"${pid##*[![:space:]]}"}"
        proc="${proc#"${proc%%[![:space:]]*}"}"
        proc="${proc%"${proc##*[![:space:]]}"}"
        base="${proc##*/}"
        if [[ "$base" != "llama-server" ]] && { [[ "$router_pid" == "0" ]] || [[ "$pid" != "$router_pid" ]]; }; then
            continue
        fi
        [[ "$mem" =~ ^[[:space:]]*([0-9]+)[[:space:]]*$ ]] || return 1
        total=$((total + 10#${BASH_REMATCH[1]}))
    done <<< "$output"
    echo "$total"
}

# --- dry-run mode ---
if [[ $# == 1 && "$1" == "--dry-run" ]]; then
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

# --- perform GPU yield via production gaming hook ---
if [[ ! -x "$yield_hook" ]]; then
    printf '{"ok":false,"dry_run":false,"error":"gaming yield hook not executable","target_ms":%d}\n' "$target_ms"
    exit 1
fi

start_ms="$(date +%s%3N)"
if ! "$yield_hook" unload >/dev/null 2>&1; then
    printf '{"ok":false,"dry_run":false,"error":"gaming yield hook failed","target_ms":%d}\n' "$target_ms"
    exit 1
fi

# --- sample VRAM during and after unload until target_ms ---
sample_count=0
peak_vram_mb="$initial_vram"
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
        end_ms="$(date +%s%3N)"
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
if [ "$final_vram_mb" -eq 0 ] && [ "$latency_ms" -ge 0 ] && [ "$latency_ms" -le "$target_ms" ]; then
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
