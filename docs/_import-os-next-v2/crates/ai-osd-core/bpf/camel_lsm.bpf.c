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

static __always_inline int has_secret_segment(const char *path) {
    if (!path || !*path) return 0;

    // Match /etc/shadow and /etc/gshadow
    if (strlen(path) >= 11 && memcmp(path, "/etc/shadow", 11) == 0) return 1;
    if (strlen(path) >= 12 && memcmp(path, "/etc/gshadow", 12) == 0) return 1;

    // Match /var/lib/ai-os/secrets
    if (strlen(path) >= 22 && memcmp(path, "/var/lib/ai-os/secrets", 22) == 0) return 1;

    // Bounded scan for sensitive directories
    const char *sensitive_dirs[] = {"/.ssh", "/.aws", "/.env", "/.gnupg", "/gh/"};
    int num_dirs = sizeof(sensitive_dirs)/sizeof(sensitive_dirs[0]);

    for (int i = 0; i < num_dirs; i++) {
        const char *dir = sensitive_dirs[i];
        if (strlen(path) >= strlen(dir)) {
            if (memcmp(path, dir, strlen(dir)) == 0 && path[strlen(dir)] != '/') return 1;
        }
    }

    // Match /etc/ssh/ directory
    if (strlen(path) >= 9 && memcmp(path, "/etc/ssh/", 9) == 0) return 1;

    return 0;
}

static __always_inline int enforce_trifecta_egress(__u16 family) {
    // Allow AF_UNIX and AF_UNSPEC only
    if (family == AF_UNIX || family == AF_UNSPEC) {
        return 0;
    }
    return -EPERM;
}

SEC("lsm/file_open")
int BPF_PROG(camel_file_open, struct file *file) {
    char path_buf[256];
    long len = bpf_d_path(&file->f_path, path_buf, sizeof(path_buf));
    if (len <= 0) {
        return 0;
    }

    __u64 cgid = bpf_get_current_cgroup_id();

    // Check for secret segments in path
    if (has_secret_segment(path_buf)) {
        mark_taint(cgid, TAINT_SECRET_READ);
    }

    return 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(camel_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen) {
    if (!address || !addrlen) {
        return 0;
    }

    __u64 cgid = bpf_get_current_cgroup_id();
    __u8 *state = bpf_map_lookup_elem(&cgroup_taint_map, &cgid);
    if (state && (*state & LETHAL_TRIFECTA) == LETHAL_TRIFECTA) {
        return -EPERM;
    }

    // Enforce egress restrictions for socket families
    int result = enforce_trifecta_egress(address->sa_family);
    if (result < 0) {
        return result;
    }

    return 0;
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(camel_socket_sendmsg, struct socket *sock, struct msghdr *msg, int flags) {
    if (!sock || !msg) {
        return 0;
    }

    __u64 cgid = bpf_get_current_cgroup_id();
    __u8 *state = bpf_map_lookup_elem(&cgroup_taint_map, &cgid);
    if (state && (*state & LETHAL_TRIFECTA) == LETHAL_TRIFECTA) {
        return -EPERM;
    }

    // Enforce egress restrictions for socket families in sendmsg
    int result = enforce_trifecta_egress(sock->sk_family);
    if (result < 0) {
        return result;
    }

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
