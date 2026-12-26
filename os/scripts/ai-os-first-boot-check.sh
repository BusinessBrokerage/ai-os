#!/usr/bin/env bash
set -euo pipefail
dry_run=false
case "$*" in --dry-run) dry_run=true;; "") ;; *) exit 2;; esac
check_exec() { if [[ -x "$1" ]]; then printf pass; else printf missing; fi; }
boot_verify="$(check_exec /usr/bin/ai-os-boot-verify)"
ebpf_check="$(check_exec /usr/bin/ai-os-ebpf-check)"
zram_check="$(check_exec /usr/bin/ai-os-zram-check)"
osd_sock=missing
if [[ -S /run/ai-os/ai-osd.sock ]]; then osd_sock=pass; fi
ok=false
if [[ "$dry_run" == true || ( "$boot_verify" == pass && "$ebpf_check" == pass && "$zram_check" == pass && "$osd_sock" == pass ) ]]; then ok=true; fi
printf '{"ok":%s,"dry_run":%s,"checks":{"ai-os-boot-verify":"%s","ai-os-ebpf-check":"%s","ai-os-zram-check":"%s","ai-osd.sock":"%s"}}\n' "$ok" "$dry_run" "$boot_verify" "$ebpf_check" "$zram_check" "$osd_sock"
[[ "$ok" == true ]]
