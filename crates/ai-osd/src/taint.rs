//! Server-derived taint and secret-read context for `ai-osd`.
//!
//! Client-supplied `tainted` / `secret_read` JSON booleans can only raise taint
//! monotonically for evaluation; they can never clear server-derived taint.

use crate::peer_auth::PeerIdentity;
use ai_osd_core::intent::TrustLevel;
use ai_osd_core::security::{
    CgroupTaintTable, TAINT_CLEAN, TAINT_EXTERNAL, TAINT_LETHAL_TRIFECTA, TAINT_SECRET_READ,
};
use ai_osd_core::subagent::BlackboardState;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, RwLock};

/// Filename inside `runtime_dir` carrying external/secret runtime taint state.
pub const RUNTIME_TAINT_FILE: &str = "taint.state";

/// Trusted server-side caller identity used when resolving request taint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerContext {
    pub peer_key: u64,
    pub peer_uid: Option<u32>,
    pub peer_pid: Option<i32>,
    pub cgroup_path: Option<String>,
    pub human_operator: Option<String>,
    pub untrusted_origin: bool,
}

impl CallerContext {
    /// Builds caller context from a kernel-verified `PeerIdentity`.
    /// Socket peers are not treated as human operators until verified out-of-band.
    pub fn from_peer(identity: &PeerIdentity) -> Self {
        Self {
            peer_key: identity.cgroup_id,
            peer_uid: Some(identity.creds.uid),
            peer_pid: Some(identity.creds.pid),
            cgroup_path: identity.cgroup_path.clone(),
            human_operator: None,
            untrusted_origin: identity.untrusted_cgroup,
        }
    }

    /// Context for local `--serve-stdio` invocations (non-human by default).
    pub fn local_stdio() -> Self {
        Self {
            peer_key: 0,
            peer_uid: None,
            peer_pid: None,
            cgroup_path: None,
            human_operator: None,
            untrusted_origin: false,
        }
    }

    /// Context for a peer with a verified human operator identity (bound to UID/PID).
    #[cfg(test)]
    pub fn authenticated_human(peer_key: u64, uid: u32, pid: i32, operator: &str) -> Self {
        Self {
            peer_key,
            peer_uid: Some(uid),
            peer_pid: Some(pid),
            cgroup_path: Some(format!("/user.slice/user-{uid}.slice/session-1.scope")),
            human_operator: Some(operator.to_string()),
            untrusted_origin: false,
        }
    }

    /// Requires an independently verified human identity as well as a session cgroup.
    /// Cgroup membership and Unix peer credentials alone do not prove a human gesture.
    pub fn has_verified_human_session_cgroup(&self) -> bool {
        if self.untrusted_origin
            || !self.human_operator.as_deref().is_some_and(crate::is_valid_human_approver)
            || !self.peer_pid.is_some_and(|pid| pid > 0)
        {
            return false;
        }
        let Some(uid) = self.peer_uid else {
            return false;
        };
        let Some(path) = self.cgroup_path.as_deref() else {
            return false;
        };
        let lower = path.to_ascii_lowercase();
        if lower.is_empty()
            || lower.contains("ai-core.slice")
            || lower.contains("ai-worker")
            || lower.contains("ephemeral-worker")
            || lower.contains("ai-gpu-router")
            || lower.contains("ai-cpu-router")
            || lower.contains("system.slice")
        {
            return false;
        }
        let prefix = format!("/user.slice/user-{uid}.slice/");
        let Some(session) = lower.strip_prefix(&prefix) else {
            return false;
        };
        let Some(session_id) = session.strip_prefix("session-").and_then(|s| s.strip_suffix(".scope")) else {
            return false;
        };
        !session_id.is_empty() && session_id.bytes().all(|b| b.is_ascii_alphanumeric())
    }
}

/// Effective taint resolved from server state plus monotonic client hints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveTaint {
    pub tainted: bool,
    pub secret_read: bool,
    pub mask: u8,
}

impl EffectiveTaint {
    pub fn to_trust_levels(self) -> Vec<TrustLevel> {
        let mut taints = Vec::with_capacity(3);
        taints.push(TrustLevel::TrustedUser);
        if self.tainted {
            taints.push(TrustLevel::TaintedExternal);
        }
        if self.secret_read {
            taints.push(TrustLevel::TaintedSecretRead);
        }
        taints
    }
}

/// Daemon-owned taint state shared across RPC handlers and `HudState`.
#[derive(Debug, Clone, Default)]
pub struct ServerTaintState {
    cgroup_taints: CgroupTaintTable,
    blackboard: Arc<RwLock<BlackboardState>>,
    recorded_summary: Arc<AtomicU8>,
}

impl ServerTaintState {
    /// Records monotonic taint flags against a specific peer/cgroup key.
    pub fn record_cgroup_taint(&self, peer_key: u64, flags: u8) {
        self.cgroup_taints.taint(peer_key, flags);
        self.recorded_summary.fetch_or(flags, Ordering::SeqCst);
    }

    /// Records a sensitive-path access (`TAINT_SECRET_READ`) against `caller`.
    pub fn record_sensitive_access(&self, caller: &CallerContext) {
        self.record_cgroup_taint(caller.peer_key, TAINT_SECRET_READ);
    }

    /// Records an untrusted observation in the shared blackboard channel.
    #[cfg(test)]
    pub fn record_untrusted_observation(&self, key: String, value: String) {
        let mut guard = self.blackboard.write().expect("blackboard lock poisoned");
        guard.insert_untrusted(key, value);
    }

    /// Inserts a trusted plan entry into the shared blackboard channel.
    pub fn set_trusted_plan(&self, key: String, value: String) {
        let mut guard = self.blackboard.write().expect("blackboard lock poisoned");
        guard.insert_trusted(key, value);
    }

    /// Reads a value from the shared blackboard channel.
    pub fn blackboard_value(&self, key: &str) -> Option<String> {
        let guard = self.blackboard.read().expect("blackboard lock poisoned");
        guard.get(key).0.cloned()
    }

    /// Returns all sorted values in the shared blackboard for HUD input hashing.
    pub fn blackboard_hash_values(&self) -> (Vec<String>, Vec<String>) {
        let guard = self.blackboard.read().expect("blackboard lock poisoned");
        let mut trusted: Vec<String> = guard.trusted_plan.values().cloned().collect();
        trusted.sort();
        let mut untrusted: Vec<String> = guard
            .untrusted_observations
            .values()
            .cloned()
            .collect();
        untrusted.sort();
        (trusted, untrusted)
    }

    fn blackboard_taint_mask(&self) -> u8 {
        let guard = self.blackboard.read().expect("blackboard lock poisoned");
        if guard.untrusted_observations.is_empty() {
            TAINT_CLEAN
        } else {
            TAINT_EXTERNAL
        }
    }

    /// Computes server-authoritative taint bits for `caller`.
    pub fn server_mask(&self, caller: &CallerContext, runtime_dir: &str) -> u8 {
        let mut mask = self.cgroup_taints.get(caller.peer_key);
        mask |= read_runtime_taint_mask(runtime_dir);
        mask |= self.blackboard_taint_mask();
        if caller.untrusted_origin {
            mask |= TAINT_EXTERNAL;
        }
        mask
    }

    /// Computes effective taint via monotonic OR of server state and optional
    /// client escalation hints. Client `false` or omitted fields never clear
    /// server-derived taint.
    pub fn resolve_effective_taint(
        &self,
        caller: &CallerContext,
        runtime_dir: &str,
        client_tainted: Option<bool>,
        client_secret_read: Option<bool>,
    ) -> EffectiveTaint {
        let mut mask = self.server_mask(caller, runtime_dir);
        if client_tainted.unwrap_or(false) {
            mask |= TAINT_EXTERNAL;
        }
        if client_secret_read.unwrap_or(false) {
            mask |= TAINT_SECRET_READ;
        }
        EffectiveTaint {
            tainted: (mask & TAINT_EXTERNAL) != 0,
            secret_read: (mask & TAINT_SECRET_READ) != 0,
            mask,
        }
    }

    /// Returns aggregate taint bits across runtime file, blackboard, and peers.
    pub fn aggregate_taint_mask(&self, runtime_dir: &str) -> u8 {
        read_runtime_taint_mask(runtime_dir)
            | self.blackboard_taint_mask()
            | self.recorded_summary.load(Ordering::Acquire)
    }

    /// The aggregate mask plus the caller's cgroup and origin, with one runtime read.
    pub fn egress_taint_mask(&self, caller: &CallerContext, runtime_dir: &str) -> u8 {
        self.server_mask(caller, runtime_dir) | self.recorded_summary.load(Ordering::Acquire)
    }
}

fn parse_taint_token(token: &str) -> Option<u8> {
    match token {
        "0" | "clean" | "CLEAN" | "taint_mask=0" => Some(TAINT_CLEAN),
        "1" | "taint_mask=1" | "TAINT_EXTERNAL" | "TAINTED_EXTERNAL" => Some(TAINT_EXTERNAL),
        "2" | "taint_mask=2" | "TAINT_SECRET_READ" | "TAINTED_SECRET_READ" => {
            Some(TAINT_SECRET_READ)
        }
        "3" | "taint_mask=3" | "TAINT_LETHAL_TRIFECTA" => Some(TAINT_LETHAL_TRIFECTA),
        _ => None,
    }
}

/// Reads `<runtime_dir>/taint.state`. Absent files report clean (`0`); existing
/// unreadable, empty, or malformed files fail closed to `TAINT_EXTERNAL`.
pub fn read_runtime_taint_mask(runtime_dir: &str) -> u8 {
    let path = Path::new(runtime_dir).join(RUNTIME_TAINT_FILE);
    let content = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == ErrorKind::NotFound => return TAINT_CLEAN,
        Err(_) => return TAINT_EXTERNAL,
    };
    let mut mask = TAINT_CLEAN;
    let mut saw_token = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        for part in trimmed.split(',') {
            let token = part.trim();
            if token.is_empty() {
                continue;
            }
            match parse_taint_token(token) {
                Some(bits) => {
                    mask |= bits;
                    saw_token = true;
                }
                None => return TAINT_EXTERNAL,
            }
        }
    }
    if saw_token {
        mask
    } else {
        TAINT_EXTERNAL
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn session_cgroup_alone_never_attests_human_presence() {
        let mut caller = CallerContext::authenticated_human(1, 1000, 42, "alice");
        assert!(caller.has_verified_human_session_cgroup());
        caller.human_operator = None;
        assert!(!caller.has_verified_human_session_cgroup());
        caller.human_operator = Some("assistant".to_string());
        assert!(!caller.has_verified_human_session_cgroup());
        caller.human_operator = Some("alice".to_string());
        for path in [
            "/arbitrary",
            "/user.slice/user-1000.slice/user@1000.service",
            "/user.slice/user-1000.slice/session-1.scope/ai-agent.service",
            "/user.slice/user-1001.slice/session-1.scope",
            "/user.slice/user-1000.slice/session-.scope",
        ] {
            caller.cgroup_path = Some(path.to_string());
            assert!(!caller.has_verified_human_session_cgroup(), "{path}");
        }
        caller.cgroup_path = Some("/user.slice/user-1000.slice/session-1.scope".to_string());
        caller.peer_pid = Some(0);
        assert!(!caller.has_verified_human_session_cgroup());
    }

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ai-osd-taint-{}-{nonce:x}-{label}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn runtime_taint_file_parses_masks_tokens_and_fails_closed() {
        let dir = unique_temp_dir("runtime");
        let dir_str = dir.to_string_lossy();
        let file = dir.join(RUNTIME_TAINT_FILE);

        assert_eq!(read_runtime_taint_mask(&dir_str), TAINT_CLEAN);

        std::fs::write(&file, "0\n").unwrap();
        assert_eq!(read_runtime_taint_mask(&dir_str), TAINT_CLEAN);

        std::fs::write(&file, "# comment\nTAINT_EXTERNAL\n").unwrap();
        assert_eq!(read_runtime_taint_mask(&dir_str), TAINT_EXTERNAL);

        std::fs::write(&file, "TAINT_SECRET_READ\n").unwrap();
        assert_eq!(read_runtime_taint_mask(&dir_str), TAINT_SECRET_READ);

        std::fs::write(&file, "taint_mask=3\n").unwrap();
        assert_eq!(read_runtime_taint_mask(&dir_str), TAINT_LETHAL_TRIFECTA);

        std::fs::write(&file, "TAINT_EXTERNAL,TAINT_SECRET_READ\n").unwrap();
        assert_eq!(read_runtime_taint_mask(&dir_str), TAINT_LETHAL_TRIFECTA);

        std::fs::write(&file, "corrupted_payload\n").unwrap();
        assert_eq!(read_runtime_taint_mask(&dir_str), TAINT_EXTERNAL);

        std::fs::write(&file, "   \n").unwrap();
        assert_eq!(read_runtime_taint_mask(&dir_str), TAINT_EXTERNAL);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_booleans_cannot_clear_server_derived_taint() {
        let dir = unique_temp_dir("monotonic");
        let dir_str = dir.to_string_lossy();
        let state = ServerTaintState::default();
        let caller = CallerContext {
            peer_key: 77,
            peer_uid: None,
            peer_pid: None,
            cgroup_path: None,
            human_operator: None,
            untrusted_origin: false,
        };

        // Clean caller with client hint=true only raises the single evaluation.
        let hinted = state.resolve_effective_taint(&caller, &dir_str, Some(true), Some(true));
        assert_eq!(hinted.mask, TAINT_LETHAL_TRIFECTA);
        assert_eq!(
            state.resolve_effective_taint(&caller, &dir_str, None, None).mask,
            TAINT_CLEAN
        );

        // Server-recorded cgroup taint cannot be cleared by explicit false.
        state.record_cgroup_taint(77, TAINT_EXTERNAL);
        let eff = state.resolve_effective_taint(&caller, &dir_str, Some(false), Some(false));
        assert!(eff.tainted);
        assert!(!eff.secret_read);

        state.record_sensitive_access(&caller);
        let eff = state.resolve_effective_taint(&caller, &dir_str, Some(false), Some(false));
        assert_eq!(eff.mask, TAINT_LETHAL_TRIFECTA);
        assert_eq!(state.aggregate_taint_mask(&dir_str), TAINT_LETHAL_TRIFECTA);

        // Untrusted worker origin forces TAINT_EXTERNAL.
        let worker = CallerContext {
            peer_key: 88,
            peer_uid: None,
            peer_pid: None,
            cgroup_path: None,
            human_operator: None,
            untrusted_origin: true,
        };
        let worker_eff =
            state.resolve_effective_taint(&worker, &dir_str, Some(false), Some(false));
        assert!(worker_eff.tainted);

        // Shared blackboard untrusted channel raises taint across callers.
        let clean = CallerContext {
            peer_key: 99,
            peer_uid: None,
            peer_pid: None,
            cgroup_path: None,
            human_operator: None,
            untrusted_origin: false,
        };
        state.record_untrusted_observation("ocr".to_string(), "external".to_string());
        let bb_eff = state.resolve_effective_taint(&clean, &dir_str, Some(false), Some(false));
        assert!(bb_eff.tainted);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
