#!/usr/bin/env bash
set -euo pipefail

status="inactive"
if command -v systemctl >/dev/null 2>&1; then
    status="$(systemctl is-active ai-osd.service 2>/dev/null || echo inactive)"
elif command -v ai-ctl >/dev/null 2>&1 && ai-ctl status >/dev/null 2>&1; then
    status="active"
fi

if [[ "${status}" == "active" ]]; then
    text="AI-OS OK"
    cls="ai-os-taint-badge ok"
else
    text="AI-OS OFF"
    cls="ai-os-taint-badge warn"
fi

tooltip="ai-osd.service: ${status}"
printf '{"text":"%s","tooltip":"%s","class":"%s"}\n' "${text}" "${tooltip}" "${cls}"
