// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/errno.h>
#include <linux/socket.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define TAINT_EXTERNAL 0x1
#define TAINT_SECRET_READ 0x2
#define LETHAL_TRIFECTA (TAINT_EXTERNAL | TAINT_SECRET_READ)

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);   // bpf_get_current_cgroup_id()
    __type(value, __u8);  // taint bitmask
} cgroup_taint_map SEC(".maps");

static __always_inline void mark_taint(__u64 cgid, __u8 flag) {
    __u8 *existing = bpf_map_lookup_elem(&cgroup_taint_map, &cgid);
    if (existing) {
        __sync_fetch_and_or(existing, flag);
    } else {
        __u8 init = flag;
        bpf_map_update_elem(&cgroup_taint_map, &cgid, &init, BPF_ANY);
    }
}

SEC("lsm.s/file_open")
int BPF_PROG(camel_file_open, struct file *file) {
    char path_buf[256];
    long len = bpf_d_path(&file->f_path, path_buf, sizeof(path_buf));
    if (len <= 0) {
        return 0;
    }

    __u64 cgid = bpf_get_current_cgroup_id();

    // Match only specific secret/credential paths (never all of /etc, which
    // breaks on /etc/ld.so.cache, /etc/hosts, /etc/localtime, etc.).
    if ((len >= 11 && __builtin_memcmp(path_buf, "/etc/shadow", 11) == 0) ||
        (len >= 12 && __builtin_memcmp(path_buf, "/etc/gshadow", 12) == 0) ||
        (len >= 22 && __builtin_memcmp(path_buf, "/var/lib/ai-os/secrets", 22) == 0)) {
        mark_taint(cgid, TAINT_SECRET_READ);
    }

    return 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(camel_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen) {
    if (!address) {
        return 0;
    }
    if (address->sa_family == AF_UNIX) {
        return 0;
    }

    __u64 cgid = bpf_get_current_cgroup_id();
    __u8 *state = bpf_map_lookup_elem(&cgroup_taint_map, &cgid);
    if (state && ((*state & LETHAL_TRIFECTA) == LETHAL_TRIFECTA)) {
        return -EPERM;
    }

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
