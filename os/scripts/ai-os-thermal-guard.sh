#!/usr/bin/env bash
set -euo pipefail

# Read CPU millidegrees from thermal zone (fallback 65000 -> 65.0 C)
CPU_TEMP=$(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || echo 65000)
CPU_CELSIUS=$(awk -v t="${CPU_TEMP}" 'BEGIN { printf "%.1f", t / 1000 }')

# Read AC online state from first power supply (fallback 1 -> AC)
AC_STATE=1
for file in /sys/class/power_supply/AC*/online; do
    if [[ -f "${file}" ]]; then
        AC_STATE=$(cat "${file}" 2>/dev/null || echo 1)
        break
    fi
done

# Read GPU temp via nvidia-smi if present (fallback 60.0 C)
GPU_TEMP=""
if command -v nvidia-smi >/dev/null 2>&1; then
    GPU_TEMP=$(nvidia-smi --query-gpu=temperature.gpu --format=csv,noheader,nounits 2>/dev/null | head -n1 | awk -F',' '{gsub(/ /,"",$1); print $1}' || true)
fi
if [[ -z "${GPU_TEMP}" ]]; then
    GPU_TEMP="60.0"
fi

ARGS=(--cpu "${CPU_CELSIUS}" --gpu "${GPU_TEMP}")
if [[ "${AC_STATE}" == "0" ]]; then
    ARGS+=(--battery)
fi

ai-ctl thermal "${ARGS[@]}"
