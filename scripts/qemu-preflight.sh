#!/usr/bin/env bash
# Probe accelerator startup with a paused, diskless guest. No OS boot is claimed.
set -euo pipefail
KVM_ARGS=(-accel tcg)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS=(-accel kvm -cpu host)
fi
printf 'QEMU accelerator: %s\n' "${KVM_ARGS[1]}"
printf 'quit\n' | timeout 20s qemu-system-x86_64 "${KVM_ARGS[@]}" \
    -nodefaults -display none -monitor stdio -S -m 128
