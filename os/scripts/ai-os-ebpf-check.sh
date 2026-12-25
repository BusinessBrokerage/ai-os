#!/usr/bin/env bash
set -euo pipefail

LSM_PATH="/sys/kernel/security/lsm"
UNPRIV_UFFD_PATH="/proc/sys/vm/unprivileged_userfaultfd"

bpf=false
selinux=false
unprivileged_userfaultfd="null"

if [[ -r "${LSM_PATH}" ]]; then
    lsm_list=",$(cat "${LSM_PATH}"),"
    if [[ "${lsm_list}" == *",bpf,"* ]]; then
        bpf=true
    fi
    if [[ "${lsm_list}" == *",selinux,"* ]]; then
        selinux=true
    fi
fi

if [[ -r "${UNPRIV_UFFD_PATH}" ]]; then
    unprivileged_userfaultfd="$(cat "${UNPRIV_UFFD_PATH}")"
fi

printf '{"bpf":%s,"selinux":%s,"unprivileged_userfaultfd":%s}\n' \
    "${bpf}" "${selinux}" "${unprivileged_userfaultfd}"
