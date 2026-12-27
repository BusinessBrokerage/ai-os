#!/usr/bin/env bash
set -euo pipefail

check_intel_pstate="warn"
check_psi="warn"
check_landlock="warn"
check_bpf_lsm="warn"
check_socket="warn"
overall="pass"

cmdline=""
if [[ -r /proc/cmdline ]]; then
    cmdline="$(cat /proc/cmdline)"
fi
lsm=""
if [[ -r /sys/kernel/security/lsm ]]; then
    lsm="$(cat /sys/kernel/security/lsm)"
fi

if [[ "${cmdline}" == *"intel_pstate=passive"* ]]; then
    check_intel_pstate="ok"
else
    overall="warn"
fi

if [[ "${cmdline}" == *"psi=1"* ]]; then
    check_psi="ok"
else
    overall="warn"
fi

if [[ ",${lsm}," == *",landlock,"* || "${cmdline}" == *"landlock"* ]]; then
    check_landlock="ok"
else
    overall="warn"
fi

if [[ ",${lsm}," == *",bpf,"* || "${cmdline}" == *"bpf"* ]]; then
    check_bpf_lsm="ok"
else
    overall="warn"
fi

if [[ -S /run/ai-os/ai-osd.sock ]]; then
    check_socket="ok"
else
    overall="warn"
fi

printf '{"status":"%s","checks":{"intel_pstate":"%s","psi":"%s","landlock":"%s","bpf_lsm":"%s","socket":"%s"}}\n' \
    "${overall}" "${check_intel_pstate}" "${check_psi}" "${check_landlock}" "${check_bpf_lsm}" "${check_socket}"
