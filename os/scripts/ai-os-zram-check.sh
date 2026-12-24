#!/usr/bin/env bash
set -euo pipefail

read_val() {
    local path="$1"
    if [[ -r "$path" ]]; then
        tr -d '\r\n"' < "$path"
    else
        echo "unknown"
    fi
}

mglru="$(read_val /sys/kernel/mm/lru_gen/enabled)"
swappiness="$(read_val /proc/sys/vm/swappiness)"
page_cluster="$(read_val /proc/sys/vm/page-cluster)"
zram_algo="$(read_val /sys/block/zram0/comp_algorithm)"

printf '{"ok":true,"mglru":"%s","swappiness":"%s","page_cluster":"%s","zram_algo":"%s"}\n' \
    "$mglru" "$swappiness" "$page_cluster" "$zram_algo"
