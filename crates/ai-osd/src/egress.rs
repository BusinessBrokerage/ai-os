//! Read-only egress context for clients on the authenticated daemon socket.

use crate::taint::{CallerContext, ServerTaintState};
use ai_osd_core::protocol::{format_response_json, RpcMethod};
use std::collections::HashSet;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const POLICY_FILE: &str = "egress_policy.json";
const AIRGAP_MARKER: &str = "airgap.state";
const MAX_POLICY_BYTES: u64 = 4096;
const CONTEXT_TTL_MS: u64 = 1000;
static CONTEXT_SEQ: AtomicU64 = AtomicU64::new(0);

struct EgressPolicy {
    airgap_active: bool,
    discovery_opt_in: bool,
    huggingface_opt_in: bool,
    overflow_opt_in: bool,
    telemetry_opt_in: bool,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            airgap_active: true,
            discovery_opt_in: false,
            huggingface_opt_in: false,
            overflow_opt_in: false,
            telemetry_opt_in: false,
        }
    }
}

fn json_trim(text: &str) -> &str {
    text.trim_matches([' ', '\t', '\r', '\n'])
}

impl EgressPolicy {
    fn parse(raw: &str) -> Option<Self> {
        // The entire v1 schema is a flat object with literal ASCII keys
        // and boolean values, plus an integer version. Reject duplicates.
        let body = json_trim(raw).strip_prefix('{')?.strip_suffix('}')?;
        let mut policy = Self::default();
        let mut keys = HashSet::new();
        for field in body.split(',') {
            let (key, value) = field.split_once(':')?;
            let key = json_trim(key);
            let value = json_trim(value);
            if !keys.insert(key) {
                return None;
            }
            let flag = match key {
                r#""version""# if value == "1" => continue,
                r#""airgap_active""# => &mut policy.airgap_active,
                r#""discovery_opt_in""# => &mut policy.discovery_opt_in,
                r#""huggingface_opt_in""# => &mut policy.huggingface_opt_in,
                r#""overflow_opt_in""# => &mut policy.overflow_opt_in,
                r#""telemetry_opt_in""# => &mut policy.telemetry_opt_in,
                _ => return None,
            };
            *flag = match value {
                "true" => true,
                "false" => false,
                _ => return None,
            };
        }
        keys.contains(r#""version""#).then_some(policy)
    }
}

fn is_private(metadata: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        metadata.mode() & 0o077 == 0
            && (metadata.uid() == 0 || metadata.uid() == crate::peer_auth::current_euid())
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        true
    }
}

fn load_policy(state_dir: &Path) -> Option<EgressPolicy> {
    let dir = fs::symlink_metadata(state_dir).ok()?;
    if !dir.is_dir() || !is_private(&dir) {
        return None;
    }
    let path = state_dir.join(POLICY_FILE);
    let metadata = fs::symlink_metadata(&path).ok()?;
    if !metadata.is_file() || !is_private(&metadata) {
        return None;
    }
    let mut raw = String::new();
    fs::File::open(path)
        .ok()?
        .take(MAX_POLICY_BYTES + 1)
        .read_to_string(&mut raw)
        .ok()?;
    if raw.len() as u64 > MAX_POLICY_BYTES {
        return None;
    }
    EgressPolicy::parse(&raw)
}

fn runtime_airgap_asserted(runtime_dir: &Path) -> bool {
    // The systemd loader keeps this marker until reboot, even after it stops.
    // An unreadable or malformed marker can only tighten policy.
    !matches!(
        fs::symlink_metadata(runtime_dir.join(AIRGAP_MARKER)),
        Err(err) if err.kind() == ErrorKind::NotFound
    )
}

#[cfg(any(test, target_os = "linux"))]
fn service_known_inactive(status: &str) -> bool {
    status
        .lines()
        .any(|line| matches!(line, "LoadState=loaded" | "LoadState=masked"))
        && status.lines().any(|line| line == "ActiveState=inactive")
}

fn system_airgap_asserted() -> bool {
    #[cfg(target_os = "linux")]
    {
        !crate::run_fixed_argv_with_timeout(
            "/usr/bin/systemctl",
            &[
                "--system",
                "--no-pager",
                "--property=LoadState",
                "--property=ActiveState",
                "show",
                "ai-os-airgap.service",
            ],
            std::time::Duration::from_millis(500),
        )
        .is_ok_and(|status| service_known_inactive(&status))
    }
    #[cfg(not(target_os = "linux"))]
    true
}

pub fn respond(
    request: &str,
    runtime_dir: &str,
    taint_state: &ServerTaintState,
    caller: &CallerContext,
) -> String {
    let method = RpcMethod::GetEgressPolicy;
    // This is a challenge to echo, never a source of policy or taint.
    let Some(nonce) = crate::extract_json_str(request, "nonce").filter(|value| {
        value.len() == 32
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) else {
        return format_response_json(method, false, r#"{"error":"invalid_egress_nonce"}"#);
    };
    if caller.peer_uid.is_none() || caller.cgroup_path.is_none() {
        return format_response_json(method, false, r#"{"error":"egress_caller_unknown"}"#);
    }
    let Ok(since_epoch) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return format_response_json(method, false, r#"{"error":"egress_clock_unavailable"}"#);
    };
    let issued_at_ms = since_epoch.as_millis() as u64;
    let expires_at_ms = issued_at_ms + CONTEXT_TTL_MS;
    let policy = load_policy(Path::new(crate::breaker_state_dir(runtime_dir))).unwrap_or_default();
    let airgap_active = policy.airgap_active
        || (runtime_dir == crate::DEFAULT_RUNTIME_DIR && system_airgap_asserted())
        || runtime_airgap_asserted(Path::new(runtime_dir));
    let taint_mask = taint_state.egress_taint_mask(caller, runtime_dir);
    let seq = CONTEXT_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
    let payload = format!(
        concat!(
            "{{\"version\":1,\"nonce\":\"{}\",\"seq\":{},",
            "\"issued_at_ms\":{},\"expires_at_ms\":{},",
            "\"airgap_active\":{},\"taint_mask\":{},",
            "\"discovery_opt_in\":{},\"huggingface_opt_in\":{},",
            "\"overflow_opt_in\":{},\"telemetry_opt_in\":{}}}"
        ),
        nonce,
        seq,
        issued_at_ms,
        expires_at_ms,
        airgap_active,
        taint_mask,
        policy.discovery_opt_in,
        policy.huggingface_opt_in,
        policy.overflow_opt_in,
        policy.telemetry_opt_in
    );
    format_response_json(method, true, &payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_policy_parser_rejects_ambiguous_or_malformed_consent() {
        let closed = EgressPolicy::parse(r#"{"version":1}"#).unwrap();
        assert!(closed.airgap_active);
        assert!(!closed.telemetry_opt_in);
        for invalid in [
            r#"{"airgap_active":false,"overflow_opt_in":true}"#,
            r#"{"version":2,"airgap_active":false}"#,
            r#"{"version":1,"airgap_active":"false"}"#,
            r#"{"version":1,"overflow_opt_in":true x}"#,
            r#"{"version":1,"airgap_active":false,"airgap_active":true}"#,
            r#"{"version":1,"nested":{"airgap_active":false}}"#,
            r#"{"version":1,"telemetry_opt_in":true,}"#,
        ] {
            assert!(EgressPolicy::parse(invalid).is_none(), "{invalid}");
        }
    }

    #[test]
    fn airgap_service_must_be_known_inactive() {
        assert!(service_known_inactive("ActiveState=inactive\nLoadState=loaded"));
        for unknown_or_active in [
            "",
            "ActiveState=inactive",
            "LoadState=not-found\nActiveState=inactive",
            "LoadState=loaded\nActiveState=active",
            "LoadState=loaded\nActiveState=failed",
            "LoadState=loaded\nActiveState=activating",
        ] {
            assert!(!service_known_inactive(unknown_or_active));
        }
    }
}
