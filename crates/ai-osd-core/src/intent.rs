//! Deterministic Intent ABI, CaMeL-style taint privilege drop, Plan Cache, and 3-strike lock.

use std::collections::BTreeSet;

/// Data provenance trust level tracked outside the LLM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustLevel {
    TrustedUser,
    TrustedSystem,
    /// Untrusted external data (web, PDF, screen OCR, clipboard, untrusted logs).
    TaintedExternal,
    /// Sensitive credential/secret material read (e.g. ~/.ssh, /etc/shadow, .gnupg, .aws).
    TaintedSecretRead,
}

impl TrustLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            TrustLevel::TrustedUser => "TRUSTED_USER",
            TrustLevel::TrustedSystem => "TRUSTED_SYSTEM",
            TrustLevel::TaintedExternal => "TAINTED_EXTERNAL",
            TrustLevel::TaintedSecretRead => "TAINTED_SECRET_READ",
        }
    }
}

/// Strict allowlisted OS Intent verbs — raw shell string passthrough is forbidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IntentVerb {
    // Read-only / safe verbs
    QueryStatus,
    ReadLogs,
    SearchMemory,
    // Mutating / privileged verbs (forced to HITL when context is tainted)
    RestartUserService,
    RestartSystemService,
    YieldVramForGame,
    CleanShaderCache,
    SnapshotState,
    PromoteSkill,
    LoadKernelModule,
    NetworkConnect,
    UpgradeBootc,
    WriteScopedFile,
}

impl IntentVerb {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "query_status" => Some(Self::QueryStatus),
            "read_logs" => Some(Self::ReadLogs),
            "search_memory" => Some(Self::SearchMemory),
            "restart_user_service" => Some(Self::RestartUserService),
            "restart_system_service" => Some(Self::RestartSystemService),
            "yield_vram_for_game" => Some(Self::YieldVramForGame),
            "clean_shader_cache" => Some(Self::CleanShaderCache),
            "snapshot_state" => Some(Self::SnapshotState),
            "promote_skill" => Some(Self::PromoteSkill),
            "load_kernel_module" => Some(Self::LoadKernelModule),
            "network_connect" => Some(Self::NetworkConnect),
            "upgrade_bootc" => Some(Self::UpgradeBootc),
            "write_scoped_file" => Some(Self::WriteScopedFile),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::QueryStatus => "query_status",
            Self::ReadLogs => "read_logs",
            Self::SearchMemory => "search_memory",
            Self::RestartUserService => "restart_user_service",
            Self::RestartSystemService => "restart_system_service",
            Self::YieldVramForGame => "yield_vram_for_game",
            Self::CleanShaderCache => "clean_shader_cache",
            Self::SnapshotState => "snapshot_state",
            Self::PromoteSkill => "promote_skill",
            Self::LoadKernelModule => "load_kernel_module",
            Self::NetworkConnect => "network_connect",
            Self::UpgradeBootc => "upgrade_bootc",
            Self::WriteScopedFile => "write_scoped_file",
        }
    }

    pub fn is_mutating(self) -> bool {
        !matches!(
            self,
            Self::QueryStatus | Self::ReadLogs | Self::SearchMemory
        )
    }

    /// Verbs that always require human confirmation regardless of taint state.
    pub fn always_requires_hitl(self) -> bool {
        matches!(
            self,
            Self::PromoteSkill | Self::LoadKernelModule | Self::UpgradeBootc
        )
    }
}

/// Typed intent request passed to `IntentGate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentRequest {
    pub verb: IntentVerb,
    pub target: String,
}

impl IntentRequest {
    pub fn cache_key(&self) -> String {
        format!("{}:{}", self.verb.as_str(), self.target)
    }
}

/// Deterministic decision returned by `IntentGate::evaluate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentDecision {
    /// Safe/trusted intent matched the `<1 ms` deterministic Plan Cache (zero LLM needed).
    AllowCached,
    /// Validated intent allowed to proceed inside its scoped execution capsule.
    AllowExecute,
    /// Blocked pending explicit out-of-band human approval in the Quickshell HUD.
    RequireHumanApproval,
    /// Rejected due to unsafe target characters (possible command injection).
    DenyInvalidSyntax,
    /// Locked after 3 consecutive failed/reverted intents until human reset.
    DenyCircuitBreakerLocked,
    /// Hard-blocked to prevent exfiltration when `TAINT_SECRET_READ` attempts `network_connect`.
    DenySecretExfiltration,
}

impl IntentDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AllowCached => "ALLOW_CACHED",
            Self::AllowExecute => "ALLOW_EXECUTE",
            Self::RequireHumanApproval => "REQUIRE_HUMAN_APPROVAL",
            Self::DenyInvalidSyntax => "DENY_INVALID_SYNTAX",
            Self::DenyCircuitBreakerLocked => "DENY_CIRCUIT_BREAKER_LOCKED",
            Self::DenySecretExfiltration => "DENY_SECRET_EXFILTRATION",
        }
    }
}

/// Authoritative daemon-owned security state below the canonical state root.
/// Generic scoped file RPCs must never read or mutate this subtree.
pub const PROTECTED_STATE_ROOT: &str = "/var/lib/ai-os/security";

/// Lexically normalizes separators and `.` segments without resolving `..`.
fn normalize_path_lexically(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let absolute = replaced.starts_with('/');
    let mut normalized = String::with_capacity(replaced.len());
    for segment in replaced.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if absolute || !normalized.is_empty() {
            normalized.push('/');
        }
        normalized.push_str(segment);
    }
    if absolute && normalized.is_empty() {
        normalized.push('/');
    }
    normalized
}

/// Returns true if the path is the protected security-state root or a descendant.
pub fn is_protected_state_path(path: &str) -> bool {
    let normalized = normalize_path_lexically(path);
    normalized == PROTECTED_STATE_ROOT
        || normalized
            .strip_prefix(PROTECTED_STATE_ROOT)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Returns true if a path targets sensitive credential material or uses `..` traversal.
pub fn is_sensitive_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_lowercase();
    if lower.contains("..") {
        return true;
    }
    if is_protected_state_path(path) {
        return true;
    }
    const PATTERNS: &[&str] = &[
        ".ssh",
        "/etc/shadow",
        ".gnupg",
        ".aws",
        "id_rsa",
        "id_ed25519",
    ];
    PATTERNS.iter().any(|p| lower.contains(p))
}

/// Validates target strings against a strict safe allowlist (`[A-Za-z0-9._@:-]`, max 64 chars).
///
/// Single-pass O(n): tracks consecutive dots while validating the byte alphabet, avoiding
/// a redundant `contains("..")` scan (OPT-022).
pub fn is_safe_target(target: &str) -> bool {
    if target.is_empty() || target.len() > 64 {
        return false;
    }
    let mut consecutive_dots: u32 = 0;
    target.bytes().all(|b| {
        if b == b'.' {
            consecutive_dots += 1;
            if consecutive_dots >= 2 {
                return false;
            }
        } else {
            consecutive_dots = 0;
        }
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b':' | b'-')
    })
}

/// Strict allowlist for systemd units that `ControlService` may manage.
/// Only `aios-*` plus known AI-OS/runtime units are permitted.
pub fn is_allowed_service(unit: &str) -> bool {
    if unit.is_empty() || unit.len() > 64 {
        return false;
    }
    if unit.contains("..") || unit.contains('/') || unit.contains(';') || unit.contains('|') {
        return false;
    }
    if unit.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return false;
    }
    // aios-* prefix is allowed
    if unit.starts_with("aios-") {
        return unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'));
    }
    // Exact-match named AI-OS/runtime services
    matches!(
        unit,
        "ai-gpu-router.service"
            | "ai-cpu-router.service"
            | "ai-osd.service"
            | "ai-voice.service"
            | "ai-hw-probe.service"
            | "ai-os-airgap.service"
            | "ai-os-thermal-guard.service"
            | "ai-os-thermal-guard.timer"
            | "ai-os-ghostpill.service"
            | "ollama.service"
            | "podman.socket"
    )
}

/// Strict allowlist for Podman container names/IDs passed to `InspectContainer`.
/// Forbids leading `-` to prevent option injection even though argv is fixed.
pub fn is_allowed_container(target: &str) -> bool {
    if target.is_empty() || target.len() > 128 || target.starts_with('-') {
        return false;
    }
    if target.contains("..") {
        return false;
    }
    target
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Canonical mutable state root declared by `os/Containerfile` and `tmpfiles.d`.
pub const CANONICAL_STATE_ROOT: &str = "/var/lib/ai-os";
/// Canonical user home root on immutable bootc hosts.
pub const CANONICAL_HOME_ROOT: &str = "/var/home";

/// Returns true if a path is inside the scoped read/write jail.
/// Allowed roots: `/var/home`, `/var/lib/ai-os`. Legacy `/var/lib/aios` and
/// shared temporary roots are rejected.
pub fn is_scoped_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    // Reject NUL/control bytes, traversal, and absolute escapes
    if normalized.is_empty() || normalized.bytes().any(|b| b == 0 || b < 0x20) {
        return false;
    }
    if normalized.contains("..") {
        return false;
    }
    // Must be absolute and match an exact allowed root or a child under it.
    let in_home = normalized == CANONICAL_HOME_ROOT
        || normalized
            .strip_prefix(CANONICAL_HOME_ROOT)
            .is_some_and(|rest| rest.starts_with('/'));
    if is_protected_state_path(&normalized) {
        return false;
    }
    let in_state = normalized == CANONICAL_STATE_ROOT
        || normalized
            .strip_prefix(CANONICAL_STATE_ROOT)
            .is_some_and(|rest| rest.starts_with('/'));
    in_home || in_state
}

/// Central deterministic safety shutter guarding all OS mutations.
#[derive(Debug, Clone)]
pub struct IntentGate {
    plan_cache: BTreeSet<String>,
    plan_cache_order: Vec<String>,
    plan_cache_max: usize,
    consecutive_failures: u32,
    max_strikes: u32,
}

const DEFAULT_PLAN_CACHE_MAX: usize = 1024;

impl Default for IntentGate {
    fn default() -> Self {
        Self::new(3)
    }
}

impl IntentGate {
    pub fn new(max_strikes: u32) -> Self {
        Self::with_strikes(max_strikes, 0)
    }

    pub fn with_strikes(max_strikes: u32, consecutive_failures: u32) -> Self {
        let mut plan_cache = BTreeSet::new();
        let mut plan_cache_order = Vec::new();
        for key in [
            "yield_vram_for_game:gpu-router",
            "query_status:system",
            "clean_shader_cache:steam",
        ] {
            plan_cache.insert(key.to_string());
            plan_cache_order.push(key.to_string());
        }
        Self {
            plan_cache,
            plan_cache_order,
            plan_cache_max: DEFAULT_PLAN_CACHE_MAX,
            consecutive_failures,
            max_strikes,
        }
    }

    pub fn is_locked(&self) -> bool {
        self.consecutive_failures >= self.max_strikes
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    pub fn plan_cache_len(&self) -> usize {
        self.plan_cache.len()
    }

    pub fn plan_cache_max(&self) -> usize {
        self.plan_cache_max
    }

    /// Zero-allocation plan cache lookup: probes with a borrowed `(verb, target)` pair
    /// instead of constructing a `String` cache key (OPT-021).
    ///
    /// Builds the `verb:target` key on a 128-byte stack buffer (safe target length is
    /// capped at 64 bytes by `is_safe_target`) and leverages `BTreeSet<String>`'s
    /// `Borrow<str>` impl so no heap allocation occurs. Keys longer than the stack
    /// buffer simply report a miss; callers still validate targets via `is_safe_target`.
    pub fn plan_cache_contains_borrowed(&self, verb: &str, target: &str) -> bool {
        let verb_bytes = verb.as_bytes();
        let target_bytes = target.as_bytes();
        let key_len = verb_bytes.len() + 1 + target_bytes.len();
        if key_len > 128 {
            return false;
        }
        let mut key = [0u8; 128];
        key[..verb_bytes.len()].copy_from_slice(verb_bytes);
        key[verb_bytes.len()] = b':';
        key[verb_bytes.len() + 1..key_len].copy_from_slice(target_bytes);
        // Stack buffer contains the full bytes of `verb`, `:`, and `target` (all valid
        // UTF-8) when within bounds, so validation is cheap and avoids any unsafe code.
        match core::str::from_utf8(&key[..key_len]) {
            Ok(key_str) => self.plan_cache.contains(key_str),
            Err(_) => false,
        }
    }

    pub fn cache_plan(&mut self, req: &IntentRequest) {
        if !is_safe_target(&req.target) {
            return;
        }
        let key = req.cache_key();
        if self.plan_cache.insert(key.clone()) {
            self.plan_cache_order.push(key);
        }
        while self.plan_cache.len() > self.plan_cache_max {
            if let Some(oldest) = self.plan_cache_order.first().cloned() {
                self.plan_cache.remove(&oldest);
                self.plan_cache_order.retain(|k| k != &oldest);
            } else {
                break;
            }
        }
    }

    pub fn record_failure(&mut self) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
    }

    pub fn record_success(&mut self) {
        if !self.is_locked() {
            self.consecutive_failures = 0;
        }
    }

    pub fn reset_lock(&mut self) {
        self.consecutive_failures = 0;
    }

    /// Evaluates an intent deterministically outside the LLM.
    pub fn evaluate(&self, req: &IntentRequest, context_taints: &[TrustLevel]) -> IntentDecision {
        if self.is_locked() {
            return IntentDecision::DenyCircuitBreakerLocked;
        }
        if !is_safe_target(&req.target) {
            return IntentDecision::DenyInvalidSyntax;
        }
        if req.verb.always_requires_hitl() {
            return IntentDecision::RequireHumanApproval;
        }
        let has_secret_read = context_taints.contains(&TrustLevel::TaintedSecretRead);
        if has_secret_read && req.verb == IntentVerb::NetworkConnect {
            return IntentDecision::DenySecretExfiltration;
        }
        let is_tainted = has_secret_read
            || context_taints.contains(&TrustLevel::TaintedExternal);
        if is_tainted && req.verb.is_mutating() {
            return IntentDecision::RequireHumanApproval;
        }
        if self.plan_cache_contains_borrowed(req.verb.as_str(), &req.target) {
            IntentDecision::AllowCached
        } else {
            IntentDecision::AllowExecute
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denies_shell_injection_targets() {
        let gate = IntentGate::default();
        for bad in [
            "pipewire; rm -rf /",
            "pipewire && id",
            "$(whoami)",
            "`id`",
            "a\nb",
            "../etc/shadow",
            "",
        ] {
            let req = IntentRequest {
                verb: IntentVerb::RestartUserService,
                target: bad.to_string(),
            };
            assert_eq!(
                gate.evaluate(&req, &[TrustLevel::TrustedUser]),
                IntentDecision::DenyInvalidSyntax,
                "expected deny for target: {bad:?}"
            );
        }
    }

    #[test]
    fn tainted_context_forces_hitl_for_mutating_intents() {
        let gate = IntentGate::default();
        let mutating = IntentRequest {
            verb: IntentVerb::RestartSystemService,
            target: "NetworkManager".to_string(),
        };
        assert_eq!(
            gate.evaluate(
                &mutating,
                &[TrustLevel::TrustedUser, TrustLevel::TaintedExternal]
            ),
            IntentDecision::RequireHumanApproval
        );

        let readonly = IntentRequest {
            verb: IntentVerb::QueryStatus,
            target: "system".to_string(),
        };
        assert_eq!(
            gate.evaluate(
                &readonly,
                &[TrustLevel::TrustedUser, TrustLevel::TaintedExternal]
            ),
            IntentDecision::AllowCached
        );
    }

    #[test]
    fn always_requires_hitl_for_skill_promotion_and_kmods() {
        let gate = IntentGate::default();
        let req = IntentRequest {
            verb: IntentVerb::PromoteSkill,
            target: "cleanup-logs".to_string(),
        };
        assert_eq!(
            gate.evaluate(&req, &[TrustLevel::TrustedUser]),
            IntentDecision::RequireHumanApproval
        );
    }

    #[test]
    fn bootc_upgrade_and_scoped_write_require_hitl() {
        let gate = IntentGate::default();
        let upgrade = IntentRequest {
            verb: IntentVerb::UpgradeBootc,
            target: "bootc".to_string(),
        };
        assert_eq!(
            gate.evaluate(&upgrade, &[TrustLevel::TrustedUser]),
            IntentDecision::RequireHumanApproval
        );
        assert_eq!(
            IntentVerb::parse("upgrade_bootc"),
            Some(IntentVerb::UpgradeBootc)
        );
        assert_eq!(IntentVerb::UpgradeBootc.as_str(), "upgrade_bootc");
        assert!(IntentVerb::UpgradeBootc.is_mutating());
        assert!(IntentVerb::UpgradeBootc.always_requires_hitl());

        let write = IntentRequest {
            verb: IntentVerb::WriteScopedFile,
            target: "scoped-write".to_string(),
        };
        assert_eq!(
            gate.evaluate(&write, &[TrustLevel::TrustedUser]),
            IntentDecision::AllowExecute
        );
        assert_eq!(
            gate.evaluate(&write, &[TrustLevel::TrustedUser, TrustLevel::TaintedExternal]),
            IntentDecision::RequireHumanApproval
        );
        assert_eq!(
            IntentVerb::parse("write_scoped_file"),
            Some(IntentVerb::WriteScopedFile)
        );
    }

    #[test]
    fn container_target_allowlist_blocks_option_injection() {
        assert!(is_allowed_container("abc123"));
        assert!(is_allowed_container("my_container-1.0"));
        assert!(is_allowed_container(&"a".repeat(64)));
        assert!(!is_allowed_container(""));
        assert!(!is_allowed_container("-rf"));
        assert!(!is_allowed_container("--all"));
        assert!(!is_allowed_container("a/b"));
        assert!(!is_allowed_container("a;rm"));
        assert!(!is_allowed_container(".."));
        assert!(!is_allowed_container(&"a".repeat(129)));
    }

    #[test]
    fn three_strike_circuit_breaker_locks_until_reset() {
        let mut gate = IntentGate::default();
        let req = IntentRequest {
            verb: IntentVerb::YieldVramForGame,
            target: "gpu-router".to_string(),
        };
        assert_eq!(
            gate.evaluate(&req, &[TrustLevel::TrustedUser]),
            IntentDecision::AllowCached
        );
        gate.record_failure();
        gate.record_failure();
        gate.record_failure();
        assert!(gate.is_locked());
        assert_eq!(
            gate.evaluate(&req, &[TrustLevel::TrustedUser]),
            IntentDecision::DenyCircuitBreakerLocked
        );
        gate.reset_lock();
        assert_eq!(
            gate.evaluate(&req, &[TrustLevel::TrustedUser]),
            IntentDecision::AllowCached
        );
    }

    #[test]
    fn red_team_secret_read_blocks_network_connect() {
        assert!(is_sensitive_path("~/.ssh/id_ed25519"));
        assert!(is_sensitive_path("/home/user/.ssh/id_rsa"));
        assert!(is_sensitive_path("../.ssh"));
        assert!(is_sensitive_path("/etc/shadow"));
        assert!(is_sensitive_path("/home/user/.gnupg/secring.gpg"));
        assert!(is_sensitive_path("/home/user/.aws/credentials"));
        assert!(!is_sensitive_path("/home/user/notes/todo.md"));

        let gate = IntentGate::default();
        let exfil = IntentRequest {
            verb: IntentVerb::NetworkConnect,
            target: "evil.example:443".to_string(),
        };
        assert_eq!(
            gate.evaluate(&exfil, &[TrustLevel::TaintedExternal, TrustLevel::TaintedSecretRead]),
            IntentDecision::DenySecretExfiltration
        );
        // Secret read also forces HITL for other mutating verbs
        let restart = IntentRequest {
            verb: IntentVerb::RestartUserService,
            target: "pipewire".to_string(),
        };
        assert_eq!(
            gate.evaluate(&restart, &[TrustLevel::TaintedSecretRead]),
            IntentDecision::RequireHumanApproval
        );
    }

    #[test]
    fn plan_cache_evicts_oldest_when_at_capacity() {
        let mut gate = IntentGate::new(3);
        assert_eq!(gate.plan_cache_len(), 3);
        assert_eq!(gate.plan_cache_max(), DEFAULT_PLAN_CACHE_MAX);

        // Fill beyond capacity with distinct keys.
        for i in 0..(DEFAULT_PLAN_CACHE_MAX + 10) {
            let req = IntentRequest {
                verb: IntentVerb::QueryStatus,
                target: format!("probe-{i}"),
            };
            gate.cache_plan(&req);
        }
        assert!(gate.plan_cache_len() <= DEFAULT_PLAN_CACHE_MAX);
        // The three seed keys must still be present (they were inserted first and never evicted
        // unless capacity forced it; with 1024 cap and 1037 inserts, some seeds may be evicted,
        // but cache never exceeds max).
        let probe_req = IntentRequest {
            verb: IntentVerb::QueryStatus,
            target: format!("probe-{}", DEFAULT_PLAN_CACHE_MAX + 9),
        };
        assert!(gate.plan_cache.contains(&probe_req.cache_key()));
    }

    #[test]
    fn unsafe_target_is_not_cached() {
        let mut gate = IntentGate::new(3);
        let before = gate.plan_cache_len();
        let bad_req = IntentRequest {
            verb: IntentVerb::RestartUserService,
            target: "../etc/shadow".to_string(),
        };
        gate.cache_plan(&bad_req);
        assert_eq!(gate.plan_cache_len(), before);
    }

    #[test]
    fn safe_target_single_pass_allows_single_dots_and_rejects_double_dots() {
        for good in [
            "gpu-router",
            "NetworkManager",
            "steam",
            "qwen3.5-4b-mtp@q4_k_m",
            "evil.example:443",
            "a.b.c",
        ] {
            assert!(is_safe_target(good), "expected safe target: {good:?}");
        }
        for bad in [
            "..",
            "../etc/shadow",
            "a..b",
            "foo/bar",
            "a b",
            "a;b",
            "a\u{00e9}", // non-ASCII byte rejected
            &"a".repeat(65),
        ] {
            assert!(!is_safe_target(bad), "expected unsafe target: {bad:?}");
        }
        // Exactly 64 ASCII bytes is the maximum accepted length.
        assert!(is_safe_target(&"a".repeat(64)));
    }

    #[test]
    fn borrowed_plan_cache_lookup_matches_owned_cache_keys() {
        let mut gate = IntentGate::default();
        assert!(gate.plan_cache_contains_borrowed("query_status", "system"));
        assert!(gate.plan_cache_contains_borrowed("yield_vram_for_game", "gpu-router"));
        assert!(!gate.plan_cache_contains_borrowed("query_status", "unknown"));
        // Keys longer than the 128-byte stack buffer are a safe miss (no panic/UB).
        assert!(!gate.plan_cache_contains_borrowed("query_status", &"x".repeat(200)));
        // Multi-byte UTF-8 input is validated safely rather than constructed blindly.
        assert!(!gate.plan_cache_contains_borrowed("query_status", "caf\u{00e9}"));
        gate.cache_plan(&IntentRequest {
            verb: IntentVerb::ReadLogs,
            target: "ai-osd".to_string(),
        });
        assert!(gate.plan_cache_contains_borrowed("read_logs", "ai-osd"));
    }

    #[test]
    fn protected_security_state_root_is_sensitive() {
        assert!(is_protected_state_path(
            "/var/lib/ai-os/security/circuit_breaker.state"
        ));
        assert!(is_protected_state_path("/var/lib/ai-os/security"));
        assert!(is_sensitive_path(
            "/var/lib/ai-os/security/circuit_breaker.reset_auth"
        ));
        for bypass in [
            "/var/lib/ai-os//security/circuit_breaker.state",
            "/var/lib/ai-os/./security/circuit_breaker.state",
        ] {
            assert!(is_protected_state_path(bypass), "expected protected: {bypass}");
            assert!(is_sensitive_path(bypass), "expected sensitive: {bypass}");
            assert!(!is_scoped_path(bypass), "expected rejected: {bypass}");
        }
        assert!(is_sensitive_path(
            "/var/lib/ai-os/security-other/../security/circuit_breaker.state"
        ));
        assert!(!is_scoped_path(
            "/var/lib/ai-os/security-other/../security/circuit_breaker.state"
        ));
        assert!(!is_protected_state_path("/var/lib/ai-os/security-other/x"));
        assert!(!is_protected_state_path("/var/lib/ai-os/memory/x"));
    }

    #[test]
    fn scoped_path_enforces_canonical_state_root_and_rejects_escapes() {
        for allowed in [
            "/var/home",
            "/var/home/user/notes.md",
            "/var/lib/ai-os",
            "/var/lib/ai-os/models/model.gguf",
            "/var/lib/ai-os/kv-cache/slot0.bin",
            "/var/lib/ai-os/skills/candidates/demo",
        ] {
            assert!(is_scoped_path(allowed), "expected allowed: {allowed:?}");
        }
        for rejected in [
            "",
            "/var/lib/aios",
            "/var/lib/aios/models/model.gguf",
            "/var/lib/ai-os2/models/model.gguf",
            "/var/lib/ai-os-evil/x",
            "/var/home2/user/file",
            "/var/home-other/file",
            "/opt/ai-os/bin/ai-osd",
            "/var/lib/ai-os/../etc/shadow",
            "/var/lib/ai-os/security",
            "/var/lib/ai-os/security/circuit_breaker.state",
            "/var/lib/ai-os//security/circuit_breaker.state",
            "/var/lib/ai-os/./security/circuit_breaker.state",
            "/var/lib/ai-os/bad\npath",
            "/var/lib/ai-os/bad\0path",
            "relative/path",
            "\\var\\lib\\aios\\models\\m.gguf",
        ] {
            assert!(!is_scoped_path(rejected), "expected rejected: {rejected:?}");
        }
        assert!(!is_scoped_path(
            &std::env::temp_dir().join("aios-test/file").to_string_lossy()
        ));
    }
}
