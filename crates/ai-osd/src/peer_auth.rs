//! Unix domain socket peer credential verification (`SO_PEERCRED` on Linux).
//!
//! Enforces kernel-derived peer identity before reading any client bytes from
//! `/run/ai-os/ai-osd.sock`. Non-Linux targets fail closed explicitly.

/// Kernel-verified Unix peer credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

/// Authenticated peer identity enriched with `/proc/<pid>/cgroup` classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    pub creds: PeerCredentials,
    pub cgroup_id: u64,
    pub cgroup_path: Option<String>,
    pub untrusted_cgroup: bool,
}

/// Explicit UID allowlist controlling which local peers may access `ai-osd`.
#[cfg(any(unix, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPolicy {
    allowed_uids: Vec<u32>,
}

#[cfg(any(unix, test))]
impl PeerPolicy {
    /// Builds the default daemon policy: `{daemon_euid, 0}` plus explicit opt-in UIDs.
    pub fn for_daemon(daemon_euid: u32, extra_uids: &[u32]) -> Self {
        let mut allowed_uids = Vec::with_capacity(extra_uids.len() + 2);
        push_unique(&mut allowed_uids, daemon_euid);
        push_unique(&mut allowed_uids, 0);
        for &uid in extra_uids {
            push_unique(&mut allowed_uids, uid);
        }
        Self { allowed_uids }
    }

    /// Builds a strict allowlist containing only the provided UIDs (no implicit root).
    #[cfg(all(test, target_os = "linux"))]
    pub fn strict_uids(uids: &[u32]) -> Self {
        let mut allowed_uids = Vec::with_capacity(uids.len());
        for &uid in uids {
            push_unique(&mut allowed_uids, uid);
        }
        Self { allowed_uids }
    }

    /// Verifies that `creds` belongs to a live PID and an allowlisted UID.
    pub fn authorize(&self, creds: &PeerCredentials) -> Result<(), &'static str> {
        if creds.pid <= 0 {
            return Err("invalid_peer_pid");
        }
        if !self.allowed_uids.contains(&creds.uid) {
            return Err("peer_uid_unauthorized");
        }
        Ok(())
    }

    /// Computes socket permissions: `0o600` for daemon/root only, `0o660` when
    /// an additional non-root UID is explicitly delegated.
    pub fn socket_mode(&self, daemon_euid: u32) -> u32 {
        if self
            .allowed_uids
            .iter()
            .all(|&uid| uid == daemon_euid || uid == 0)
        {
            0o600
        } else {
            0o660
        }
    }
}

fn push_unique(list: &mut Vec<u32>, value: u32) {
    if !list.contains(&value) {
        list.push(value);
    }
}

fn parse_uid_list(raw: &str, source: &str) -> Result<Vec<u32>, String> {
    let mut parsed = Vec::default();
    for item in raw.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let uid = trimmed
            .parse::<u32>()
            .map_err(|_| format!("invalid UID in {source}: {trimmed:?}"))?;
        push_unique(&mut parsed, uid);
    }
    Ok(parsed)
}

/// Parses repeatable `--allow-uid <uid>` / `--allow-uid=<uid>` flags and
/// optional comma-separated `AI_OS_ALLOWED_UIDS`.
pub fn parse_allowed_uids_env_and_args(
    args: &[String],
    env_val: Option<&str>,
) -> Result<Vec<u32>, String> {
    let mut extra_uids = Vec::default();
    if let Some(raw) = env_val {
        for uid in parse_uid_list(raw, "AI_OS_ALLOWED_UIDS")? {
            push_unique(&mut extra_uids, uid);
        }
    }
    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--allow-uid" {
            let value = args
                .get(idx + 1)
                .ok_or_else(|| "missing value for --allow-uid".to_string())?;
            let uid = value
                .trim()
                .parse::<u32>()
                .map_err(|_| format!("invalid UID for --allow-uid: {value:?}"))?;
            push_unique(&mut extra_uids, uid);
            idx += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--allow-uid=") {
            let uid = value
                .trim()
                .parse::<u32>()
                .map_err(|_| format!("invalid UID for --allow-uid: {value:?}"))?;
            push_unique(&mut extra_uids, uid);
        }
        idx += 1;
    }
    Ok(extra_uids)
}

#[cfg(any(unix, test))]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    if hash == 0 {
        1
    } else {
        hash
    }
}

/// Extracts a stable cgroup ID and worker-slice classification from
/// `/proc/<pid>/cgroup` content. Falls back to hashing `(uid, pid)` when absent.
#[cfg(any(unix, test))]
pub fn classify_cgroup_content(raw: &str, uid: u32, pid: i32) -> (u64, Option<String>, bool) {
    let mut unified: Option<&str> = None;
    let mut fallback: Option<&str> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(path) = trimmed.strip_prefix("0::") {
            let path = path.trim();
            if !path.is_empty() {
                unified = Some(path);
                break;
            }
        }
        if fallback.is_none() {
            if let Some((_, path)) = trimmed.rsplit_once(':') {
                let path = path.trim();
                if !path.is_empty() {
                    fallback = Some(path);
                }
            }
        }
    }
    match unified.or(fallback) {
        Some(path) => {
            let lower = path.to_ascii_lowercase();
            let untrusted =
                lower.contains("ai-worker") || lower.contains("ephemeral-worker");
            let id = fnv1a_64(path.as_bytes());
            (id, Some(path.to_string()), untrusted)
        }
        None => {
            let mut key = [0u8; 8];
            key[..4].copy_from_slice(&uid.to_le_bytes());
            key[4..].copy_from_slice(&pid.to_le_bytes());
            (fnv1a_64(&key), None, false)
        }
    }
}

#[cfg(unix)]
mod platform {
    use super::{classify_cgroup_content, PeerCredentials, PeerIdentity, PeerPolicy};
    use std::os::unix::net::UnixStream;

    #[cfg(all(target_os = "linux", feature = "linux-baremetal"))]
    pub fn current_euid() -> u32 {
        // SAFETY: `geteuid` has no preconditions and never fails.
        unsafe { libc::geteuid() }
    }

    #[cfg(all(target_os = "linux", feature = "linux-baremetal"))]
    pub fn query_peer_credentials(stream: &UnixStream) -> Result<PeerCredentials, &'static str> {
        use std::os::unix::io::AsRawFd;

        let mut cred = libc::ucred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let expected_len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let mut len = expected_len;
        // SAFETY: `stream` is a live AF_UNIX fd and `cred` is properly sized/aligned.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 || len != expected_len {
            return Err("peer_cred_query_failed");
        }
        Ok(PeerCredentials {
            pid: cred.pid,
            uid: cred.uid,
            gid: cred.gid,
        })
    }

    #[cfg(all(
        target_os = "linux",
        not(feature = "linux-baremetal"),
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "x86",
            target_arch = "riscv64"
        )
    ))]
    mod linux_std_ffi {
        use std::ffi::c_void;

        pub const SOL_SOCKET: i32 = 1;
        pub const SO_PEERCRED: i32 = 17;

        #[repr(C)]
        pub struct RawUcred {
            pub pid: i32,
            pub uid: u32,
            pub gid: u32,
        }

        extern "C" {
            pub fn getsockopt(
                sockfd: i32,
                level: i32,
                optname: i32,
                optval: *mut c_void,
                optlen: *mut u32,
            ) -> i32;
            pub fn geteuid() -> u32;
        }
    }

    #[cfg(all(
        target_os = "linux",
        not(feature = "linux-baremetal"),
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "x86",
            target_arch = "riscv64"
        )
    ))]
    pub fn current_euid() -> u32 {
        // SAFETY: `geteuid` has no preconditions and never fails on Linux.
        unsafe { linux_std_ffi::geteuid() }
    }

    #[cfg(all(
        target_os = "linux",
        not(feature = "linux-baremetal"),
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "x86",
            target_arch = "riscv64"
        )
    ))]
    pub fn query_peer_credentials(stream: &UnixStream) -> Result<PeerCredentials, &'static str> {
        use std::os::unix::io::AsRawFd;

        let mut cred = linux_std_ffi::RawUcred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let expected_len = std::mem::size_of::<linux_std_ffi::RawUcred>() as u32;
        let mut len = expected_len;
        // SAFETY: `stream` is a live AF_UNIX fd and `cred` matches Linux `struct ucred`.
        let rc = unsafe {
            linux_std_ffi::getsockopt(
                stream.as_raw_fd(),
                linux_std_ffi::SOL_SOCKET,
                linux_std_ffi::SO_PEERCRED,
                (&mut cred as *mut linux_std_ffi::RawUcred).cast(),
                &mut len,
            )
        };
        if rc != 0 || len != expected_len {
            return Err("peer_cred_query_failed");
        }
        Ok(PeerCredentials {
            pid: cred.pid,
            uid: cred.uid,
            gid: cred.gid,
        })
    }

    #[cfg(not(any(
        all(target_os = "linux", feature = "linux-baremetal"),
        all(
            target_os = "linux",
            not(feature = "linux-baremetal"),
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "x86",
                target_arch = "riscv64"
            )
        )
    )))]
    pub fn current_euid() -> u32 {
        u32::MAX
    }

    #[cfg(not(any(
        all(target_os = "linux", feature = "linux-baremetal"),
        all(
            target_os = "linux",
            not(feature = "linux-baremetal"),
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "x86",
                target_arch = "riscv64"
            )
        )
    )))]
    pub fn query_peer_credentials(_stream: &UnixStream) -> Result<PeerCredentials, &'static str> {
        Err("peer_cred_unsupported_platform")
    }

    /// Queries kernel `SO_PEERCRED`, checks `policy`, and reads `/proc/<pid>/cgroup`.
    pub fn authenticate_stream(
        stream: &UnixStream,
        policy: &PeerPolicy,
    ) -> Result<PeerIdentity, &'static str> {
        let creds = query_peer_credentials(stream)?;
        policy.authorize(&creds)?;
        let cgroup_raw = std::fs::read_to_string(format!("/proc/{}/cgroup", creds.pid))
            .unwrap_or_default();
        let (cgroup_id, cgroup_path, untrusted_cgroup) =
            classify_cgroup_content(&cgroup_raw, creds.uid, creds.pid);
        Ok(PeerIdentity {
            creds,
            cgroup_id,
            cgroup_path,
            untrusted_cgroup,
        })
    }
}

#[cfg(unix)]
pub use platform::{authenticate_stream, current_euid};
#[cfg(all(test, unix, target_os = "linux"))]
pub use platform::query_peer_credentials;

#[cfg(not(unix))]
#[allow(dead_code)]
pub fn peer_credentials_supported() -> bool {
    false
}

#[cfg(not(unix))]
pub fn unsupported_serve_message(socket_path: &str) -> String {
    format!(
        "ai-osd: UNIX domain socket ({socket_path}) with Linux SO_PEERCRED peer authentication requires Linux; use --serve-stdio on Windows"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_policy_allows_daemon_root_and_explicit_uids_only() {
        let policy = PeerPolicy::for_daemon(1000, &[1001]);
        assert!(policy
            .authorize(&PeerCredentials {
                pid: 42,
                uid: 1000,
                gid: 1000,
            })
            .is_ok());
        assert!(policy
            .authorize(&PeerCredentials {
                pid: 42,
                uid: 0,
                gid: 0,
            })
            .is_ok());
        assert!(policy
            .authorize(&PeerCredentials {
                pid: 42,
                uid: 1001,
                gid: 1001,
            })
            .is_ok());
        assert_eq!(
            policy.authorize(&PeerCredentials {
                pid: 42,
                uid: 2000,
                gid: 2000,
            }),
            Err("peer_uid_unauthorized")
        );
        assert_eq!(
            policy.authorize(&PeerCredentials {
                pid: 0,
                uid: 1000,
                gid: 1000,
            }),
            Err("invalid_peer_pid")
        );
        assert_eq!(
            policy.authorize(&PeerCredentials {
                pid: -1,
                uid: 0,
                gid: 0,
            }),
            Err("invalid_peer_pid")
        );
    }

    #[test]
    fn peer_policy_socket_mode_tightens_when_no_extra_uid_delegated() {
        let strict = PeerPolicy::for_daemon(0, &[]);
        assert_eq!(strict.socket_mode(0), 0o600);

        let same_user = PeerPolicy::for_daemon(1000, &[1000]);
        assert_eq!(same_user.socket_mode(1000), 0o600);

        let delegated = PeerPolicy::for_daemon(0, &[1000]);
        assert_eq!(delegated.socket_mode(0), 0o660);
    }

    #[test]
    fn parse_allowed_uids_handles_env_flags_and_rejects_bad_values() {
        let args = vec![
            "--allow-uid".to_string(),
            "1000".to_string(),
            "--allow-uid=1002".to_string(),
        ];
        let parsed = parse_allowed_uids_env_and_args(&args, Some("1001, 1000")).unwrap();
        assert_eq!(parsed, vec![1001, 1000, 1002]);

        assert!(parse_allowed_uids_env_and_args(&["--allow-uid".to_string()], None).is_err());
        assert!(parse_allowed_uids_env_and_args(&[], Some("not-a-uid")).is_err());
        assert!(parse_allowed_uids_env_and_args(&["--allow-uid=-5".to_string()], None).is_err());
    }

    #[test]
    fn classify_cgroup_content_marks_worker_slices_untrusted() {
        let (normal_id, normal_path, normal_untrusted) =
            classify_cgroup_content("0::/user.slice/user-1000.slice/session-1.scope\n", 1000, 99);
        assert!(normal_id > 0);
        assert_eq!(
            normal_path.as_deref(),
            Some("/user.slice/user-1000.slice/session-1.scope")
        );
        assert!(!normal_untrusted);

        let (worker_id, worker_path, worker_untrusted) =
            classify_cgroup_content("0::/ai-core.slice/ai-worker-12.service\n", 1000, 100);
        assert_ne!(worker_id, normal_id);
        assert_eq!(
            worker_path.as_deref(),
            Some("/ai-core.slice/ai-worker-12.service")
        );
        assert!(worker_untrusted);

        let (_, _, eph_untrusted) =
            classify_cgroup_content("0::/system.slice/ephemeral-worker.scope\n", 1000, 101);
        assert!(eph_untrusted);

        let (fb_id, fb_path, fb_untrusted) = classify_cgroup_content("", 1000, 102);
        assert!(fb_id > 0);
        assert!(fb_path.is_none());
        assert!(!fb_untrusted);
    }

    #[cfg(not(unix))]
    #[test]
    fn non_unix_peer_credentials_explicitly_unsupported() {
        assert!(!peer_credentials_supported());
        assert!(unsupported_serve_message("/run/ai-os/ai-osd.sock").contains("SO_PEERCRED"));
    }

    #[cfg(all(unix, target_os = "linux"))]
    #[test]
    fn linux_so_peercred_authenticates_and_denies_peers() {
        use std::os::unix::net::UnixStream;

        let (client, _server) = UnixStream::pair().expect("UnixStream::pair");
        let creds = query_peer_credentials(&client).expect("SO_PEERCRED must succeed on Linux");
        let euid = current_euid();
        assert_eq!(creds.pid, std::process::id() as i32);
        assert_eq!(creds.uid, euid);

        let allow = PeerPolicy::for_daemon(euid, &[]);
        let identity = authenticate_stream(&client, &allow).expect("self UID must pass");
        assert_eq!(identity.creds.uid, euid);
        assert!(identity.cgroup_id > 0);

        let deny = PeerPolicy::strict_uids(&[euid.saturating_add(1)]);
        assert_eq!(
            authenticate_stream(&client, &deny),
            Err("peer_uid_unauthorized")
        );
    }
}
