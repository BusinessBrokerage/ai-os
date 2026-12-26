#!/usr/bin/env bash
set -euo pipefail

json_from_cmd() {
    local result
    if result=$("$@" 2>/dev/null); then
        printf '%s' "${result}" | jq -c '.' 2>/dev/null || echo '{}'
    else
        echo '{}'
    fi
}

psi_data=$(json_from_cmd ai-ctl psi)
thermal_data=$(json_from_cmd ai-ctl thermal)
printf '{"psi":%s,"thermal":%s}\n' "${psi_data}" "${thermal_data}"
