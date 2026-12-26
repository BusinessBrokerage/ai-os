#!/usr/bin/env bash
set -euo pipefail
dry_run=false
case "$*" in --dry-run) dry_run=true;; "") ;; *) exit 2;; esac
read_val() { if [[ -r "$1" ]]; then tr -d '\r\n\134"' < "$1"; else printf unknown; fi; }
mglru="$(read_val /sys/kernel/mm/lru_gen/enabled)"
swappiness="$(read_val /proc/sys/vm/swappiness)"
page_cluster="$(read_val /proc/sys/vm/page-cluster)"
raw="$(read_val /sys/block/zram0/comp_algorithm)"
active_algo=unknown
if [[ "$raw" =~ \[([a-zA-Z0-9_-]+)\] ]]; then active_algo="${BASH_REMATCH[1]}"; fi
ok=false
if [[ "$dry_run" == true ]] || [[ "$mglru" =~ ^(0x[0-9a-fA-F]+|[0-9]+)$ && ! "$mglru" =~ ^(0x)?0+$ && "$active_algo" == zstd ]]; then ok=true; fi
printf '{"ok":%s,"dry_run":%s,"mglru":"%s","swappiness":"%s","page_cluster":"%s","zram_algo":"%s"}\n' "$ok" "$dry_run" "$mglru" "$swappiness" "$page_cluster" "$active_algo"
[[ "$ok" == true ]]
