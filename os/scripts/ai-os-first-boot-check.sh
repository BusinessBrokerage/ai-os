#!/usr/bin/env bash
set -euo pipefail

DRY_RUN=false
if [[ "${1:-}" == "--dry-run" ]]; then
    DRY_RUN=true
fi

check_exec() {
    if [[ -x "$1" ]]; then
        echo "pass"
    else
        echo "missing"
    fi
}

check_socket() {
    if [[ -S "$1" ]]; then
        echo "pass"
    else
        echo "missing"
    fi
}

boot_verify="$(check_exec /usr/bin/ai-os-boot-verify)"
ebpf_check="$(check_exec /usr/bin/ai-os-ebpf-check)"
zram_check="$(check_exec /usr/bin/ai-os-zram-check)"
osd_sock="$(check_socket /run/ai-os/ai-osd.sock)"

printf '{"ok":true,"dry_run":%s,"checks":{"ai-os-boot-verify":"%s","ai-os-ebpf-check":"%s","ai-os-zram-check":"%s","ai-osd.sock":"%s"}}\n' \
    "$DRY_RUN" "$boot_verify" "$ebpf_check" "$zram_check" "$osd_sock"
