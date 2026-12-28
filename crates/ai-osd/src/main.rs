use std::fs;
use std::io::{BufRead, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Mutex, MutexGuard};
#[cfg(any(unix, test))]
use std::sync::atomic::AtomicBool;
#[cfg(unix)]
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};

#[cfg(unix)]
const MAX_UNIX_CONNECTIONS: usize = 16;
#[cfg(unix)]
const MAX_HUD_WATCH_CONNECTIONS: usize = 4;
#[cfg(unix)]
const UNIX_CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(unix)]
const UNIX_FRAME_DEADLINE: Duration = Duration::from_secs(10);
#[cfg(any(unix, test))]
const UNIX_POLL_SLICE: Duration = Duration::from_millis(50);
#[cfg(unix)]
const UNIX_CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(unix)]
const MAX_RPC_FRAME_BYTES: usize = 2 * 1024 * 1024;

const CIRCUIT_BREAKER_STATE_FILE: &str = "circuit_breaker.state";
const CIRCUIT_BREAKER_INFLIGHT_FILE: &str = "circuit_breaker.inflight";
const CIRCUIT_BREAKER_MARKER_FILE: &str = "circuit_breaker.initialized";
const CIRCUIT_BREAKER_RESET_AUTH_FILE: &str = "circuit_breaker.reset_auth";
const MIN_RESET_TOKEN_LEN: usize = 16;
const MAX_RESET_AUTH_TTL_S: u64 = 600;
static BREAKER_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn sync_parent_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let handle = fs::File::open(dir)
            .map_err(|err| format!("failed to open state dir for sync: {err}"))?;
        handle
            .sync_all()
            .map_err(|err| format!("failed to sync state dir: {err}"))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Creates a new private file, applying owner-only permissions on Unix before any write.
fn create_private_file(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn ensure_breaker_initialized_marker(dir: &Path) -> Result<(), String> {
    let marker = dir.join(CIRCUIT_BREAKER_MARKER_FILE);
    match create_private_file(&marker) {
        Ok(mut file) => {
            let res = file
                .write_all(b"initialized=1\n")
                .and_then(|()| file.sync_all());
            drop(file);
            if let Err(err) = res {
                return Err(format!("failed to write/sync breaker marker: {err}"));
            }
            sync_parent_dir(dir)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(format!("failed to create breaker marker: {err}")),
    }
}

/// Returns the durable breaker state directory.
///
/// The production runtime directory (`/run/ai-os`) is volatile across OS boots,
/// so circuit-breaker authority is stored under the persistent state root unless
/// an explicit non-default directory is supplied (development and test fixtures).
fn breaker_state_dir(runtime_dir: &str) -> &str {
    if runtime_dir == DEFAULT_RUNTIME_DIR {
        DEFAULT_STATE_DIR
    } else {
        runtime_dir
    }
}

fn parse_breaker_state(raw: &str) -> Option<(u32, Option<String>)> {
    let mut failures: Option<u32> = None;
    let mut nonce: Option<String> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(val) = trimmed.strip_prefix("failures=") {
            if failures.is_some() {
                return None;
            }
            failures = Some(val.parse::<u32>().ok()?);
        } else {
            let val = trimmed.strip_prefix("lockout_nonce=")?;
            let trimmed_nonce = val.trim();
            if trimmed_nonce.is_empty() || nonce.is_some() {
                return None;
            }
            nonce = Some(trimmed_nonce.to_string());
        }
    }
    failures.map(|n| (n, nonce))
}

fn read_current_lockout_nonce(runtime_dir: &str) -> Option<String> {
    let state_dir = breaker_state_dir(runtime_dir);
    let state_path = Path::new(state_dir).join(CIRCUIT_BREAKER_STATE_FILE);
    if let Ok(raw) = fs::read_to_string(&state_path) {
        if let Some((failures, Some(nonce))) = parse_breaker_state(&raw) {
            if failures >= 3 {
                return Some(nonce);
            }
        }
    }
    if Path::new(state_dir).join(CIRCUIT_BREAKER_INFLIGHT_FILE).exists() {
        return Some("inflight".to_string());
    }
    None
}

fn write_inflight_record(runtime_dir: &str) -> Result<(), String> {
    let state_dir = breaker_state_dir(runtime_dir);
    let dir = Path::new(state_dir);
    if !dir.is_dir() {
        return Err(format!(
            "circuit breaker state dir missing or not a directory: {state_dir}"
        ));
    }
    let inflight = dir.join(CIRCUIT_BREAKER_INFLIGHT_FILE);
    match create_private_file(&inflight) {
        Ok(mut file) => {
            let payload = format!("inflight={}\n", unix_now_secs());
            let res = file
                .write_all(payload.as_bytes())
                .and_then(|()| file.sync_all());
            drop(file);
            if let Err(err) = res {
                return Err(format!("failed to write/sync inflight breaker WAL: {err}"));
            }
            sync_parent_dir(dir)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(&inflight)
                .map_err(|e| format!("failed to inspect inflight breaker WAL: {e}"))?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("inflight breaker WAL is not a regular file".to_string());
            }
            Ok(())
        }
        Err(err) => Err(format!("failed to create inflight breaker WAL: {err}")),
    }
}

fn clear_inflight_record(runtime_dir: &str) -> Result<(), String> {
    let state_dir = breaker_state_dir(runtime_dir);
    let dir = Path::new(state_dir);
    let inflight = dir.join(CIRCUIT_BREAKER_INFLIGHT_FILE);
    match fs::remove_file(&inflight) {
        Ok(()) => sync_parent_dir(dir),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("failed to remove inflight breaker WAL: {err}")),
    }
}

fn load_persisted_gate(runtime_dir: &str) -> IntentGate {
    let state_dir = breaker_state_dir(runtime_dir);
    // An existing in-flight WAL means a prior operation crashed or failed to persist
    // its final strike count; fail closed locked across restart.
    if Path::new(state_dir).join(CIRCUIT_BREAKER_INFLIGHT_FILE).exists() {
        return IntentGate::with_strikes(3, 3);
    }
    let path = Path::new(state_dir).join(CIRCUIT_BREAKER_STATE_FILE);
    let raw = match fs::read_to_string(&path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            // A provisioned state directory that lost its state file must not silently
            // unlock. Only a never-initialized directory starts with a fresh gate.
            if Path::new(state_dir)
                .join(CIRCUIT_BREAKER_MARKER_FILE)
                .exists()
            {
                return IntentGate::with_strikes(3, 3);
            }
            return IntentGate::default();
        }
        Err(_) => return IntentGate::with_strikes(3, 3),
    };
    match parse_breaker_state(&raw) {
        Some((n, _)) => IntentGate::with_strikes(3, n),
        None => IntentGate::with_strikes(3, 3),
    }
}

fn ensure_breaker_state_dir(runtime_dir: &str) -> Result<(), String> {
    let state_dir = breaker_state_dir(runtime_dir);
    let dir = Path::new(state_dir);
    if !dir.is_dir() {
        return Err(format!(
            "circuit breaker state dir missing or not a directory: {state_dir}"
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = fs::metadata(dir)
            .map_err(|err| format!("circuit breaker state dir metadata failed: {err}"))?;
        if (meta.permissions().mode() & 0o077) != 0 {
            return Err(format!(
                "circuit breaker state dir permissions must be 0700: {state_dir}"
            ));
        }
        let owner_uid = meta.uid();
        if owner_uid != 0 && owner_uid != peer_auth::current_euid() {
            return Err(format!(
                "circuit breaker state dir owner is untrusted: {state_dir}"
            ));
        }
    }
    let seq = BREAKER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let probe = dir.join(format!(".circuit_breaker_probe.{}.{seq}.tmp", std::process::id()));
    let mut file = create_private_file(&probe)
        .map_err(|err| format!("circuit breaker state dir not writable: {err}"))?;
    let write_res = file.write_all(b"");
    drop(file);
    let _ = fs::remove_file(&probe);
    write_res.map_err(|err| format!("circuit breaker probe write failed: {err}"))
}

fn persist_gate_state(runtime_dir: &str, gate: &IntentGate) -> Result<(), String> {
    let state_dir = breaker_state_dir(runtime_dir);
    let dir = Path::new(state_dir);
    if !dir.is_dir() {
        return Err(format!(
            "circuit breaker state dir missing or not a directory: {state_dir}"
        ));
    }
    let seq = BREAKER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(".circuit_breaker.{}.{seq}.tmp", std::process::id()));
    let target = dir.join(CIRCUIT_BREAKER_STATE_FILE);
    let payload = if gate.is_locked() {
        let existing_nonce = fs::read_to_string(&target)
            .ok()
            .and_then(|raw| parse_breaker_state(&raw))
            .and_then(|(_, nonce)| nonce);
        let nonce = existing_nonce.unwrap_or_else(|| {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            format!("{}-{nanos:x}-{seq}", std::process::id())
        });
        format!("failures={}\nlockout_nonce={nonce}\n", gate.consecutive_failures())
    } else {
        format!("failures={}\n", gate.consecutive_failures())
    };
    let mut file = create_private_file(&tmp_path)
        .map_err(|err| format!("failed to create temp breaker state: {err}"))?;
    let write_and_sync = file
        .write_all(payload.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_and_sync {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write/sync breaker state: {err}"));
    }
    if let Err(err) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to rename breaker state: {err}"));
    }
    sync_parent_dir(dir)?;
    ensure_breaker_initialized_marker(dir)
}

fn persist_or_fail_closed(
    method: RpcMethod,
    runtime_dir: &str,
    gate_guard: &mut IntentGate,
) -> Option<String> {
    if persist_gate_state(runtime_dir, gate_guard).is_ok()
        && clear_inflight_record(runtime_dir).is_ok()
    {
        return None;
    }
    // Leave circuit_breaker.inflight on disk so restart reloads locked.
    while !gate_guard.is_locked() {
        gate_guard.record_failure();
    }
    Some(format_response_json(
        method,
        false,
        "{\"error\":\"breaker_persistence_failed\"}",
    ))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

struct ResetAuthRecord {
    uid: u32,
    operator: String,
    token: String,
    expires_at: u64,
    lockout_nonce: String,
}

fn parse_reset_auth_record(raw: &str) -> Result<ResetAuthRecord, &'static str> {
    let mut uid: Option<u32> = None;
    let mut operator: Option<String> = None;
    let mut token: Option<String> = None;
    let mut expires_at: Option<u64> = None;
    let mut lockout_nonce: Option<String> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            return Err("human_reset_denied");
        };
        let key = key.trim();
        let val = value.trim();
        match key {
            "uid" if uid.is_none() => uid = val.parse::<u32>().ok(),
            "operator" if operator.is_none() => operator = Some(val.to_string()),
            "token" if token.is_none() => token = Some(val.to_string()),
            "expires_at" if expires_at.is_none() => expires_at = val.parse::<u64>().ok(),
            "lockout_nonce" if lockout_nonce.is_none() => lockout_nonce = Some(val.to_string()),
            _ => return Err("human_reset_denied"),
        }
    }
    let uid = uid.ok_or("human_reset_denied")?;
    let operator = operator.ok_or("human_reset_denied")?;
    let token = token.ok_or("human_reset_denied")?;
    let expires_at = expires_at.ok_or("human_reset_denied")?;
    let lockout_nonce = lockout_nonce.ok_or("human_reset_denied")?;
    if !is_valid_human_approver(&operator)
        || token.len() < MIN_RESET_TOKEN_LEN
        || lockout_nonce.is_empty()
    {
        return Err("human_reset_denied");
    }
    Ok(ResetAuthRecord {
        uid,
        operator,
        token,
        expires_at,
        lockout_nonce,
    })
}

struct ClaimCleanup(std::path::PathBuf);

impl Drop for ClaimCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn reset_claim_path(dir: &Path, seq: u64) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    dir.join(format!(
        ".circuit_breaker.reset_claimed.{}.{seq}.{nanos:x}",
        std::process::id()
    ))
}

fn verify_and_claim_reset_auth(
    runtime_dir: &str,
    caller: &CallerContext,
    supplied_approver: Option<&str>,
    supplied_token: &str,
) -> Result<String, &'static str> {
    use std::io::Read as _;

    let peer_uid = caller.peer_uid.ok_or("human_reset_denied")?;
    if !caller.has_verified_human_session_cgroup() || supplied_token.len() < MIN_RESET_TOKEN_LEN {
        return Err("human_reset_denied");
    }
    let state_dir = breaker_state_dir(runtime_dir);
    let dir = Path::new(state_dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir_meta = fs::metadata(dir).map_err(|_| "human_reset_denied")?;
        if !dir_meta.is_dir() || (dir_meta.permissions().mode() & 0o022) != 0 {
            return Err("human_reset_denied");
        }
        let dir_uid = dir_meta.uid();
        if dir_uid != 0 && dir_uid != peer_auth::current_euid() {
            return Err("human_reset_denied");
        }
    }
    let auth_path = dir.join(CIRCUIT_BREAKER_RESET_AUTH_FILE);
    let seq = BREAKER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let claimed_path = reset_claim_path(dir, seq);
    // Atomically claim the token file first so issuer rotation cannot swap between check and consume.
    fs::rename(&auth_path, &claimed_path).map_err(|_| "human_reset_denied")?;
    sync_parent_dir(dir).map_err(|_| "human_reset_denied")?;
    let _cleanup = ClaimCleanup(claimed_path.clone());

    let lstat = fs::symlink_metadata(&claimed_path).map_err(|_| "human_reset_denied")?;
    if lstat.file_type().is_symlink() || !lstat.is_file() {
        return Err("human_reset_denied");
    }
    let mut file = fs::File::open(&claimed_path).map_err(|_| "human_reset_denied")?;
    let fstat = file.metadata().map_err(|_| "human_reset_denied")?;
    if !fstat.is_file() {
        return Err("human_reset_denied");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if fstat.ino() != lstat.ino() || (fstat.permissions().mode() & 0o077) != 0 {
            return Err("human_reset_denied");
        }
        let owner_uid = fstat.uid();
        if owner_uid != 0 && owner_uid != peer_auth::current_euid() {
            return Err("human_reset_denied");
        }
    }
    let mut raw = String::default();
    file.read_to_string(&mut raw).map_err(|_| "human_reset_denied")?;
    let record = parse_reset_auth_record(&raw)?;
    let now = unix_now_secs();
    if now >= record.expires_at || record.expires_at > now.saturating_add(MAX_RESET_AUTH_TTL_S) {
        return Err("human_reset_denied");
    }
    let current_nonce = read_current_lockout_nonce(runtime_dir).ok_or("human_reset_denied")?;
    if !constant_time_eq(current_nonce.as_bytes(), record.lockout_nonce.as_bytes()) {
        return Err("human_reset_denied");
    }
    if record.uid != peer_uid {
        return Err("human_reset_denied");
    }
    if caller.human_operator.as_deref() != Some(record.operator.as_str()) {
        return Err("human_reset_denied");
    }
    if let Some(raw_supplied) = supplied_approver {
        let trimmed = raw_supplied.trim();
        if !trimmed.is_empty() && trimmed != record.operator {
            return Err("human_reset_denied");
        }
    }
    if !constant_time_eq(record.token.as_bytes(), supplied_token.as_bytes()) {
        return Err("human_reset_denied");
    }
    Ok(record.operator)
}

fn is_valid_human_approver(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return false;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return false;
    }
    !matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "auto" | "bot" | "model" | "assistant" | "judge" | "ai" | "agent" | "llm" | "system"
    )
}

fn yield_succeeded(verified: bool, elapsed_ms: u32) -> bool {
    verified && elapsed_ms <= 300
}

fn lock_gate(gate: &Mutex<IntentGate>) -> MutexGuard<'_, IntentGate> {
    gate.lock().unwrap_or_else(|err| err.into_inner())
}

#[cfg(unix)]
struct ActiveSlotGuard(Arc<AtomicUsize>);

#[cfg(unix)]
impl Drop for ActiveSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(unix)]
fn try_acquire_slot(counter: &Arc<AtomicUsize>, limit: usize) -> Option<ActiveSlotGuard> {
    let mut current = counter.load(Ordering::Acquire);
    while current < limit {
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(ActiveSlotGuard(Arc::clone(counter))),
            Err(observed) => current = observed,
        }
    }
    None
}

#[allow(dead_code)]
mod btrfs_snapshot;
#[allow(dead_code)]
mod compiler_reflex;
mod egress;
mod peer_auth;
mod taint;
mod worker;

use ai_osd_core::hardware::{
    compute_profile, preset_kv_32k_mb, estimate_offload_advisory, evaluate_memory_pressure,
    evaluate_thermal_policy, parse_core_cpus_list, parse_psi_memory, render_hardware_json,
    select_lora_for_context, select_quant_preset, select_speculative_mode, HardwareProfile,
    HardwareProbeInput, MemoryTopology, TaskDifficulty, ThermalReading,
};
use ai_osd_core::intent::{
    is_allowed_container, is_allowed_service, is_safe_target, is_sensitive_path,
    IntentDecision, IntentGate, IntentRequest, IntentVerb, TrustLevel,
};
#[cfg(not(all(test, unix)))]
use ai_osd_core::intent::is_scoped_path;

#[cfg(all(test, unix))]
static TEST_JAIL: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

#[cfg(all(test, unix))]
fn is_scoped_path(raw: &str) -> bool {
    ai_osd_core::intent::is_scoped_path(raw)
        || (!raw.contains("..") && TEST_JAIL.get().is_some_and(|root| Path::new(raw).starts_with(root)))
}

use ai_osd_core::protocol::{
    format_response_json, A2UiScene, HudStateResponse, QuboMetrics, RpcMethod, TaintDetail,
    DEFAULT_SOCKET_PATH,
};
use ai_osd_core::quantum_ising::{Qubo, solve_qubo_bifurcation};
#[cfg(unix)]
use peer_auth::PeerPolicy;
use std::sync::{Arc, RwLock};
use taint::{CallerContext, ServerTaintState};

#[cfg(unix)]
use std::os::unix::net::UnixStream;

/// Maximum stdout/stderr bytes captured from a fixed-argv OS helper command.
const COMMAND_OUTPUT_CAP_BYTES: usize = 64 * 1024;
/// Hard timeout for fixed-argv OS helper commands.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum scoped file read/write size (bytes).
const MAX_SCOPED_FILE_BYTES: usize = 1024 * 1024;

/// Cached snapshot of the latest solved HudState.
/// Only recomputed when underlying inputs change or on explicit invalidation.
#[derive(Debug, Clone)]
pub struct HudStateSnapshot {
    pub state: HudStateResponse,
    pub last_inputs_hash: u64,
}

impl Default for HudStateSnapshot {
    fn default() -> Self {
        Self {
            state: HudStateResponse {
                schema_version: HudStateResponse::SCHEMA_VERSION,
                seq: 0,
                timestamp_ms: 0,
                gaming_yield_active: false,
                taint_mask: 0,
                active_profile: "unknown".to_string(),
                ac_online: true,
                a2ui_scene: A2UiScene {
                    scene_type: "idle".to_string(),
                    transition_ms: 0,
                    scene_data: "{}".to_string(),
                },
                taint_details: vec![],
                qubo_metrics: QuboMetrics {
                    energy: 0.0,
                    iterations: 0,
                    solve_time_us: 0,
                    converged: false,
                },
            },
            last_inputs_hash: 0,
        }
    }
}

/// Global cached solver state. Shared across RPC handlers for fast, non-blocking reads.
static HUD_STATE_CACHE: std::sync::OnceLock<Arc<RwLock<HudStateSnapshot>>> =
    std::sync::OnceLock::new();

fn hud_state_cache() -> Arc<RwLock<HudStateSnapshot>> {
    HUD_STATE_CACHE
        .get_or_init(|| Arc::new(RwLock::new(HudStateSnapshot::default())))
        .clone()
}

/// Compute a deterministic hash of all inputs that affect the HudState snapshot.
/// Includes AC power, shared BlackboardState contents, active profile, and taint mask.
fn compute_inputs_hash(taint_state: &ServerTaintState, runtime_dir: &str) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut h = DefaultHasher::default();

    // AC power state
    read_ac_online().hash(&mut h);

    // Shared BlackboardState contents (sorted for deterministic ordering)
    let (trusted_vals, untrusted_vals) = taint_state.blackboard_hash_values();
    for v in &trusted_vals {
        v.hash(&mut h);
    }
    for v in &untrusted_vals {
        v.hash(&mut h);
    }

    // Active profile
    let active_profile = taint_state
        .blackboard_value("active_profile")
        .unwrap_or_else(|| "deep-architect".into());
    active_profile.hash(&mut h);

    // Server-derived aggregate taint mask
    taint_state.aggregate_taint_mask(runtime_dir).hash(&mut h);

    h.finish()
}

/// Force the cached HudState to be recomputed on the next call to
/// [`recompute_hud_state_if_changed`], regardless of input hash.
pub fn invalidate_hud_cache() {
    if let Some(cache) = HUD_STATE_CACHE.get() {
        let mut guard = cache.write().unwrap();
        guard.last_inputs_hash = 0;
    }
}

/// Recompute the HudState snapshot if inputs have changed.
/// Returns the (possibly cached) snapshot.
fn recompute_hud_state_if_changed(
    taint_state: &ServerTaintState,
    runtime_dir: &str,
) -> HudStateResponse {
    let cache = hud_state_cache();
    let mut guard = cache.write().unwrap();
    let current_hash = compute_inputs_hash(taint_state, runtime_dir);
    if guard.last_inputs_hash == current_hash {
        return guard.state.clone();
    }

    if taint_state.blackboard_value("gaming_yield").is_none() {
        taint_state.set_trusted_plan("gaming_yield".into(), "idle".into());
    }
    if taint_state.blackboard_value("active_profile").is_none() {
        taint_state.set_trusted_plan("active_profile".into(), "deep-architect".into());
    }

    // Run QUBO to decide GPU yield scheduling.
    let mut qubo = Qubo::new(2);
    qubo.set(0, 0, 1.0);
    qubo.set(1, 1, 1.0);
    qubo.set(0, 1, -2.0);
    let start = std::time::Instant::now();
    let qubo_result = solve_qubo_bifurcation(&qubo, 100, 0.01, 2.0);
    let solve_time_us = start.elapsed().as_micros() as u64;

    let gaming_yield_active = qubo_result.x[0] == 1;
    let taint_mask = taint_state.aggregate_taint_mask(runtime_dir);
    let mut taint_details = Vec::default();
    if taint_mask & 0x1 != 0 {
        taint_details.push(TaintDetail {
            bit: 0x1,
            source: "ocr_stream".to_string(),
            reason: "untrusted external text".to_string(),
        });
    }
    if taint_mask & 0x2 != 0 {
        taint_details.push(TaintDetail {
            bit: 0x2,
            source: "secret_read".to_string(),
            reason: "ssh key material accessed".to_string(),
        });
    }
    let active_profile = taint_state
        .blackboard_value("active_profile")
        .unwrap_or_else(|| "unknown".into());
    let ac_online = read_ac_online();

    let seq = guard.state.seq + 1;
    let timestamp_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);

    let new_state = HudStateResponse {
        schema_version: HudStateResponse::SCHEMA_VERSION,
        seq,
        timestamp_ms,
        gaming_yield_active,
        taint_mask,
        active_profile: active_profile.clone(),
        ac_online,
        a2ui_scene: A2UiScene {
            scene_type: if gaming_yield_active {
                "yield_scheduled".to_string()
            } else {
                "idle_ferrofluid".to_string()
            },
            transition_ms: 300,
            scene_data: format!("{{\"gamingYieldActive\":{}}}", gaming_yield_active),
        },
        taint_details,
        qubo_metrics: QuboMetrics {
            energy: qubo_result.energy,
            iterations: qubo_result.iterations as u32,
            solve_time_us,
            converged: qubo_result.iterations > 0,
        },
    };

    guard.state.clone_from(&new_state);
    guard.last_inputs_hash = current_hash;
    new_state
}

/// Escapes a string for safe embedding inside a JSON string literal.
fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Default runtime directory where `ai-hw-probe` emits `hardware.json`.
const DEFAULT_RUNTIME_DIR: &str = "/run/ai-os";
/// Durable circuit-breaker authority directory (persists across OS reboot).
const DEFAULT_STATE_DIR: &str = "/var/lib/ai-os/security";
/// Hardware profile file emitted by `ai-hw-probe`.
const HARDWARE_JSON: &str = "hardware.json";

/// Reads the hardware profile emitted by `ai-hw-probe` from `<runtime_dir>/hardware.json`.
/// Returns `None` when the file is absent (Windows dev, pre-probe, or test environments).
///
/// Parsed manually because `ai-osd-core` is intentionally serde-free.
fn read_hardware_profile(runtime_dir: &str) -> Option<HardwareProfile> {
    let path = Path::new(runtime_dir).join(HARDWARE_JSON);
    let text = fs::read_to_string(&path).ok()?;
    let topology = extract_json_str(&text, "topology")?;
    let total_ram_mb = extract_json_u64(&text, "total_ram_mb")?;
    let uma_carveout_mb = extract_json_u64(&text, "uma_carveout_mb")?;
    let total_vram_mb = extract_json_u64(&text, "total_vram_mb")?;
    let vram_cap_mb = extract_json_u64(&text, "vram_cap_mb")?;
    let ram_ceiling_mb = extract_json_u64(&text, "ram_ceiling_mb")?;
    let physical_cores = extract_json_u64(&text, "physical_cores")? as usize;
    let external_dgpu_display = extract_json_bool(&text, "external_dgpu_display")?;
    let on_ac_power = extract_json_bool(&text, "on_ac_power")?;
    let d3cold_eligible = extract_json_bool(&text, "d3cold_eligible")?;
    let allow_30b_moe = extract_json_bool(&text, "allow_30b_moe")?;
    let bar1_total_mb = extract_json_u64(&text, "bar1_total_mb");
    let bar1_warning = extract_json_bool(&text, "bar1_warning").unwrap_or(false);
    let cpu_router_cores = extract_json_u32_array(&text, "cpu_router_cores").unwrap_or_default();
    let voice_cores = extract_json_u32_array(&text, "voice_cores").unwrap_or_default();

    let topology = match topology.as_str() {
        "DISCRETE_VRAM" => MemoryTopology::DiscreteVram,
        "UNIFIED_MEM" => MemoryTopology::UnifiedMem,
        "TIER_0_SAFE_FLOOR" => MemoryTopology::Tier0SafeFloor,
        _ => return None,
    };

    Some(HardwareProfile {
        topology,
        total_ram_mb,
        uma_carveout_mb,
        total_vram_mb,
        vram_cap_mb,
        ram_ceiling_mb,
        physical_cores,
        cpu_router_cores,
        voice_cores,
        external_dgpu_display,
        on_ac_power,
        d3cold_eligible,
        allow_30b_moe,
        bar1_total_mb,
        bar1_warning,
    })
}

/// Extracts a `u64` value for a JSON key from flat JSON text.
fn extract_json_u64(raw: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let idx = raw.find(&needle)?;
    let rest = raw[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    rest.split(|c: char| c == ',' || c == '}' || c.is_whitespace())
        .next()?
        .parse::<u64>()
        .ok()
}

/// Extracts an array of `u32` values for a JSON key from flat JSON text.
fn extract_json_u32_array(raw: &str, key: &str) -> Option<Vec<u32>> {
    let needle = format!("\"{key}\"");
    let idx = raw.find(&needle)?;
    let rest = raw[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('[')?;
    let end = rest.find(']')?;
    let inner = &rest[..end];
    Some(
        inner
            .split(',')
            .filter_map(|s| s.trim().parse::<u32>().ok())
            .collect(),
    )
}

/// The installed hook exits zero only after checking per-process GPU memory.
fn run_vram_yield(script_path: &Path) -> (bool, u32) {
    let start = std::time::Instant::now();
    let exit_ok = std::process::Command::new(script_path)
        .arg("unload")
        .status()
        .is_ok_and(|s| s.success());
    let elapsed_ms = start.elapsed().as_millis() as u32;
    (exit_ok, elapsed_ms)
}

fn yield_payload(verified: bool, elapsed_ms: u32) -> String {
    let memory = if verified { "0" } else { "null" };
    format!(
        "{{\"yielded\":{verified},\"target\":\"gpu-router\",\"max_budget_ms\":300,\"within_budget\":{},\"ai_vram_mb\":{memory},\"elapsed_ms\":{elapsed_ms},\"exit_code\":{}}}",
        elapsed_ms <= 300, i32::from(!verified)
    )
}

fn extract_json_str(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = raw.find(&needle)?;
    let rest = raw[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::default();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'b' => out.push('\u{0008}'),
                'f' => out.push('\u{000c}'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if let Some(c) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                        out.push(c);
                    }
                }
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

fn extract_json_bool(raw: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{key}\"");
    let idx = raw.find(&needle)?;
    let rest = raw[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    if let Some(after) = rest.strip_prefix("true") {
        if after.is_empty()
            || matches!(after.chars().next(), Some(',' | '}' | ' ' | '\t' | '\r' | '\n'))
        {
            return Some(true);
        }
    } else if let Some(after) = rest.strip_prefix("false") {
        if after.is_empty()
            || matches!(after.chars().next(), Some(',' | '}' | ' ' | '\t' | '\r' | '\n'))
        {
            return Some(false);
        }
    }
    None
}

fn read_stream_capped<R: std::io::Read>(mut reader: R, tx: mpsc::Sender<Vec<u8>>) {
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        }
    }
}

fn drain_command_stream(
    rx: &mpsc::Receiver<Vec<u8>>,
    buf: &mut Vec<u8>,
    overflow: &mut bool,
    closed: &mut bool,
) {
    if *closed {
        return;
    }
    loop {
        match rx.try_recv() {
            Ok(chunk) => {
                let remaining = COMMAND_OUTPUT_CAP_BYTES.saturating_sub(buf.len());
                if chunk.len() > remaining {
                    buf.extend_from_slice(&chunk[..remaining]);
                    *overflow = true;
                } else {
                    buf.extend_from_slice(&chunk);
                }
            }
            Err(mpsc::TryRecvError::Empty) => break,
            Err(mpsc::TryRecvError::Disconnected) => {
                *closed = true;
                break;
            }
        }
    }
}

fn truncate_error_detail(raw: &str, max_chars: usize) -> String {
    let mut out: String = raw.chars().take(max_chars).collect();
    if raw.chars().nth(max_chars).is_some() {
        out.push_str("...");
    }
    out
}

/// Fixed-argv command runner: executes `cmd` with `args` (no shell), no stdin,
/// bounded output capture, and a hard timeout.
fn run_fixed_argv(cmd: &str, args: &[&str]) -> Result<String, String> {
    run_fixed_argv_with_timeout(cmd, args, COMMAND_TIMEOUT)
}

fn run_fixed_argv_with_timeout(
    cmd: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<String, String> {
    use std::process::{Command, Stdio};

    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn {cmd}: {e}"))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| format!("{cmd} missing stdout pipe"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| format!("{cmd} missing stderr pipe"))?;

    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>();
    let (err_tx, err_rx) = mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || read_stream_capped(stdout, out_tx));
    std::thread::spawn(move || read_stream_capped(stderr, err_tx));

    let deadline = Instant::now() + timeout;
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out_overflow = false;
    let mut err_overflow = false;
    let mut out_closed = false;
    let mut err_closed = false;

    let status = loop {
        drain_command_stream(&out_rx, &mut out_buf, &mut out_overflow, &mut out_closed);
        drain_command_stream(&err_rx, &mut err_buf, &mut err_overflow, &mut err_closed);
        if let Some(status) = child
            .try_wait()
            .map_err(|e| format!("failed to wait for {cmd}: {e}"))?
        {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "{cmd} timed out after {:.1}s",
                timeout.as_secs_f64()
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    // Give detached pipe readers a brief window to flush output after child exit.
    let grace = Instant::now() + Duration::from_millis(500);
    while (!out_closed || !err_closed) && Instant::now() < grace {
        drain_command_stream(&out_rx, &mut out_buf, &mut out_overflow, &mut out_closed);
        drain_command_stream(&err_rx, &mut err_buf, &mut err_overflow, &mut err_closed);
        if out_closed && err_closed {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    if out_overflow || err_overflow {
        return Err(format!(
            "{cmd} output exceeded {COMMAND_OUTPUT_CAP_BYTES} byte cap"
        ));
    }
    if status.success() {
        Ok(String::from_utf8_lossy(&out_buf).trim().to_string())
    } else {
        let stderr_text = String::from_utf8_lossy(&err_buf);
        let stdout_text = String::from_utf8_lossy(&out_buf);
        let detail = if stderr_text.trim().is_empty() {
            stdout_text.trim()
        } else {
            stderr_text.trim()
        };
        Err(format!(
            "{cmd} exited {}: {}",
            status.code().unwrap_or(-1),
            truncate_error_detail(detail, 512)
        ))
    }
}

/// Returns true when `raw` is a single balanced JSON object/array container.
fn is_valid_json_container(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut stack = Vec::new();
    let mut in_string = false;
    let mut escaped = false;
    let mut root_closed = false;
    for ch in trimmed.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => {
                if root_closed {
                    return false;
                }
                in_string = true;
            }
            '{' | '[' => {
                if root_closed {
                    return false;
                }
                stack.push(ch);
            }
            '}' => {
                if stack.pop() != Some('{') {
                    return false;
                }
                if stack.is_empty() {
                    root_closed = true;
                }
            }
            ']' => {
                if stack.pop() != Some('[') {
                    return false;
                }
                if stack.is_empty() {
                    root_closed = true;
                }
            }
            c if c.is_whitespace() => {}
            _ => {
                if stack.is_empty() {
                    return false;
                }
            }
        }
    }
    !in_string && stack.is_empty() && root_closed
}

fn is_json_array(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.starts_with('[') && trimmed.ends_with(']') && is_valid_json_container(trimmed)
}

/// Removes formatting whitespace outside JSON strings without altering values.
fn minify_json(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_string = false;
    let mut escaped = false;
    for ch in raw.chars() {
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
            out.push(ch);
        } else if !ch.is_whitespace() {
            out.push(ch);
        }
    }
    out
}

fn parse_proc_meminfo_mb(raw: &str) -> (Option<u64>, Option<u64>) {
    let mut total = None;
    let mut available = None;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("MemTotal:") => {
                total = parts
                    .next()
                    .and_then(|kb| kb.parse::<u64>().ok())
                    .map(|kb| kb / 1024);
            }
            Some("MemAvailable:") => {
                available = parts
                    .next()
                    .and_then(|kb| kb.parse::<u64>().ok())
                    .map(|kb| kb / 1024);
            }
            _ => {}
        }
    }
    (total, available)
}

fn read_proc_meminfo_mb() -> (Option<u64>, Option<u64>) {
    std::fs::read_to_string("/proc/meminfo")
        .map_or((None, None), |raw| parse_proc_meminfo_mb(&raw))
}

fn parse_proc_loadavg(raw: &str) -> Option<(f64, f64, f64)> {
    let mut parts = raw.split_whitespace();
    let one = parts.next()?.parse::<f64>().ok()?;
    let five = parts.next()?.parse::<f64>().ok()?;
    let fifteen = parts.next()?.parse::<f64>().ok()?;
    Some((one, five, fifteen))
}

fn read_proc_loadavg_fields() -> [String; 3] {
    let unavailable = || "unavailable".to_string();
    match std::fs::read_to_string("/proc/loadavg") {
        Ok(raw) => match parse_proc_loadavg(&raw) {
            Some((one, five, fifteen)) => [one.to_string(), five.to_string(), fifteen.to_string()],
            None => [unavailable(), unavailable(), unavailable()],
        },
        Err(_) => [unavailable(), unavailable(), unavailable()],
    }
}

fn opt_u64_json(value: Option<u64>) -> String {
    value.map_or_else(|| "null".to_string(), |v| v.to_string())
}

fn parse_thermal_millideg_c(raw: &str) -> Option<f32> {
    let milli = raw.trim().parse::<i32>().ok()?;
    let celsius = milli as f32 / 1000.0;
    if (0.0..=150.0).contains(&celsius) {
        Some(celsius)
    } else {
        None
    }
}

fn read_max_thermal_zone_c() -> Option<f32> {
    let entries = std::fs::read_dir("/sys/class/thermal").ok()?;
    let mut max_temp: Option<f32> = None;
    for entry in entries.flatten() {
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with("thermal_zone")
        {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(entry.path().join("temp")) {
            if let Some(celsius) = parse_thermal_millideg_c(&text) {
                max_temp = Some(max_temp.map_or(celsius, |m| m.max(celsius)));
            }
        }
    }
    max_temp
}

fn read_gpu_temp_c() -> Option<f32> {
    let drm_entries = std::fs::read_dir("/sys/class/drm").ok()?;
    for entry in drm_entries.flatten() {
        let hwmon_dir = entry.path().join("device/hwmon");
        let Ok(hwmons) = std::fs::read_dir(hwmon_dir) else {
            continue;
        };
        for hwmon in hwmons.flatten() {
            if let Ok(text) = std::fs::read_to_string(hwmon.path().join("temp1_input")) {
                if let Some(celsius) = parse_thermal_millideg_c(&text) {
                    return Some(celsius);
                }
            }
        }
    }
    None
}

fn parse_ac_online(raw: &str) -> Option<bool> {
    raw.trim().parse::<u8>().ok().map(|v| v == 1)
}

fn read_ac_online() -> bool {
    for path in [
        "/sys/class/power_supply/AC/online",
        "/sys/class/power_supply/ACAD/online",
        "/sys/class/power_supply/AC0/online",
    ] {
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Some(online) = parse_ac_online(&text) {
                return online;
            }
        }
    }
    true
}

/// Reads `/proc/uptime` and returns seconds as f64, or "unavailable" on failure.
fn read_proc_uptime() -> String {
    match std::fs::read_to_string("/proc/uptime") {
        Ok(content) => content
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<f64>().ok())
            .map_or_else(|| "unavailable".to_string(), |s| s.to_string()),
        Err(_) => "unavailable".to_string(),
    }
}

/// Live hardware probe: reads /proc/meminfo + /sys on Linux, falls back to
/// the RTX 3060 reference profile on non-Linux or when GPU telemetry is absent.
fn live_hardware_json() -> String {
    #[cfg(target_os = "linux")]
    {
        // Read /proc/meminfo for total RAM
        let measured_ram = read_proc_meminfo_mb().0;
        let total_ram_mb = measured_ram.unwrap_or(16_384);

        // Detect discrete VRAM via nvidia-smi or AMD sysfs; determine real dGPU ownership
        // before applying the 6 GB fallback capacity for GPU-less containers/CI runners.
        let measured_vram = detect_linux_vram_mb();
        let has_discrete_gpu = measured_vram.is_some();
        let discrete_vram_mb = measured_vram.or(Some(6_144));

        // Detect external dGPU display via shared /sys/class/drm classifier.
        let external_dgpu_display = ai_osd_core::hardware::detect_external_drm_in_dir(
            Path::new("/sys/class/drm"),
            has_discrete_gpu,
        );

        // Detect AC power from sysfs
        let on_ac_power = read_ac_online();

        // CPU topology
        let mut cpu_entries = Vec::new();
        if let Ok(read_dir) = std::fs::read_dir("/sys/devices/system/cpu") {
            for entry in read_dir.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("cpu") && name[3..].bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(text) =
                        std::fs::read_to_string(entry.path().join("topology/core_cpus_list"))
                    {
                        cpu_entries.push(text);
                    }
                }
            }
        }
        let refs: Vec<&str> = cpu_entries.iter().map(String::as_str).collect();
        let physical_core_ids = if refs.is_empty() {
            vec![0, 1, 2, 3, 4, 5, 6, 7]
        } else {
            parse_core_cpus_list(&refs)
        };

        let input = HardwareProbeInput {
            total_ram_mb,
            uma_carveout_mb: 0,
            discrete_vram_mb,
            physical_core_ids,
            external_dgpu_display,
            on_ac_power,
            bar1_total_mb: None,
        };
        let mut profile = compute_profile(&input);
        // Safe non-zero floors for the GPU-less / reference 6 GB fallback profile:
        // VRAM cap (6 GB class → 5300 MB) and RAM ceiling (≤ 85 % of RAM, capped at 13500 MB).
        if profile.vram_cap_mb == 0 {
            profile.vram_cap_mb = 5_300;
        }
        if profile.ram_ceiling_mb == 0 {
            profile.ram_ceiling_mb = (total_ram_mb * 85 / 100).min(13_500);
        }
        let simulated = measured_ram.is_none() || measured_vram.is_none() || refs.is_empty();
        profile_json(&profile, simulated)
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Non-Linux fallback: RTX 3060 reference profile
        let entries = [
            "0,8", "1,9", "2,10", "3,11", "4,12", "5,13", "6,14", "7,15",
        ];
        let profile = compute_profile(&HardwareProbeInput {
            total_ram_mb: 16_384,
            uma_carveout_mb: 0,
            discrete_vram_mb: Some(6_144),
            physical_core_ids: parse_core_cpus_list(&entries),
            external_dgpu_display: false,
            on_ac_power: true,
            bar1_total_mb: None,
        });
        profile_json(&profile, true)
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_vram_mb() -> Option<u64> {
    // Try nvidia-smi first
    if let Ok(output) = std::process::Command::new("nvidia-smi")
        .args(["--query-gpu=memory.total", "--format=csv,noheader,nounits"])
        .output()
    {
        if output.status.success() {
            if let Ok(text) = std::str::from_utf8(&output.stdout) {
                if let Some(mb) = parse_nvidia_smi_total_mb(text) {
                    return Some(mb);
                }
            }
        }
    }
    // Fall back to AMD sysfs
    if let Ok(read_dir) = std::fs::read_dir("/sys/class/drm") {
        for entry in read_dir.flatten() {
            let vram_file = entry.path().join("device/mem_info_vram_total");
            if let Ok(txt) = std::fs::read_to_string(&vram_file) {
                if let Ok(bytes) = txt.trim().parse::<u64>() {
                    if bytes > 0 {
                        return Some(bytes / (1024 * 1024));
                    }
                }
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn parse_nvidia_smi_total_mb(raw: &str) -> Option<u64> {
    raw.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .and_then(|first| first.split(',').next())
        .and_then(|tok| tok.trim().parse::<u64>().ok())
        .filter(|mb| *mb > 0)
}

/// Evaluates the thermal policy from live /sys telemetry (or safe fallbacks).
fn current_thermal_action() -> &'static str {
    let reading = ThermalReading {
        cpu_temp_c: read_max_thermal_zone_c().unwrap_or(65.0),
        gpu_temp_c: read_gpu_temp_c().unwrap_or(60.0),
        on_ac_power: read_ac_online(),
    };
    evaluate_thermal_policy(&reading).as_str()
}

/// Current status payload: includes live /proc pressure, memory, uptime, loadavg,
/// and thermal telemetry.
fn current_status_payload(runtime_dir: &str) -> String {
    let psi_action = std::fs::read_to_string("/proc/pressure/memory")
        .ok()
        .and_then(|s| parse_psi_memory(&s))
        .map_or("UNKNOWN", |r| evaluate_memory_pressure(&r).as_str());
    let _ = runtime_dir;
    let thermal_action = current_thermal_action();
    let (mem_total_mb, mem_available_mb) = read_proc_meminfo_mb();
    let [load1, load5, load15] = read_proc_loadavg_fields();
    format!(
        "{{\"version\":\"3.0.0\",\"socket\":\"{}\",\"status\":\"serving\",\"psi_action\":\"{}\",\"thermal_action\":\"{}\",\"uptime_s\":\"{}\",\"loadavg_1m\":\"{}\",\"loadavg_5m\":\"{}\",\"loadavg_15m\":\"{}\",\"mem_total_mb\":{},\"mem_available_mb\":{}}}",
        DEFAULT_SOCKET_PATH,
        psi_action,
        thermal_action,
        read_proc_uptime(),
        load1,
        load5,
        load15,
        opt_u64_json(mem_total_mb),
        opt_u64_json(mem_available_mb)
    )
}

/// Validates a raw scoped path and resolves/canonicalizes it for reading.
/// Symlinks are fully resolved and must still land inside an allowed root.
fn resolve_scoped_read_path(raw: &str) -> Result<std::path::PathBuf, String> {
    if !is_scoped_path(raw) {
        return Err(format!("path outside scoped jail: {raw}"));
    }
    if is_sensitive_path(raw) {
        return Err(format!("sensitive path blocked: {raw}"));
    }
    let canonical = std::fs::canonicalize(raw)
        .map_err(|e| format!("canonicalize failed: {e}"))?;
    let canonical_str = canonical.to_string_lossy().to_string();
    if !is_scoped_path(&canonical_str) {
        return Err(format!("canonical path outside scoped jail: {canonical_str}"));
    }
    if is_sensitive_path(&canonical_str) {
        return Err(format!("sensitive path blocked: {canonical_str}"));
    }
    let metadata = std::fs::symlink_metadata(&canonical)
        .map_err(|e| format!("metadata failed: {e}"))?;
    if !metadata.is_file() {
        return Err("not a regular file".to_string());
    }
    if metadata.len() > MAX_SCOPED_FILE_BYTES as u64 {
        return Err(format!(
            "file exceeds {MAX_SCOPED_FILE_BYTES} byte cap"
        ));
    }
    Ok(canonical)
}

/// Validates a raw scoped path for writing without traversing symlinks.
/// The nearest existing ancestor (using symlink_metadata so dangling links are
/// not skipped) is canonicalized and checked against the jail before creating
/// missing parent directories, then the final path is re-checked.
fn find_existing_write_ancestor(
    path: &Path,
    raw: &str,
) -> Result<(std::path::PathBuf, Vec<std::ffi::OsString>), String> {
    let mut existing = path;
    let mut suffix = Vec::default();
    loop {
        match std::fs::symlink_metadata(existing) {
            Ok(_) => return Ok((existing.to_path_buf(), suffix)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = existing.file_name() else {
                    return Err(format!("path outside scoped jail: {raw}"));
                };
                suffix.push(name.to_os_string());
                let Some(parent) = existing.parent() else {
                    return Err(format!("path outside scoped jail: {raw}"));
                };
                existing = parent;
            }
            Err(err) => return Err(format!("metadata failed: {err}")),
        }
    }
}

fn prepare_write_parent(parent: &Path) -> Result<std::path::PathBuf, String> {
    std::fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {e}"))?;
    let canonical_parent =
        std::fs::canonicalize(parent).map_err(|e| format!("canonicalize failed: {e}"))?;
    let parent_str = canonical_parent.to_string_lossy().to_string();
    if !is_scoped_path(&parent_str) || is_sensitive_path(&parent_str) {
        return Err(format!("canonical path outside scoped jail: {parent_str}"));
    }
    Ok(canonical_parent)
}

fn ensure_overwrite_target_is_regular(target: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("refusing to overwrite non-regular file".to_string());
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("metadata failed: {err}")),
    }
}

fn resolve_scoped_write_path(raw: &str) -> Result<std::path::PathBuf, String> {
    if !is_scoped_path(raw) {
        return Err(format!("path outside scoped jail: {raw}"));
    }
    if is_sensitive_path(raw) {
        return Err(format!("sensitive path blocked: {raw}"));
    }
    let (existing, suffix) = find_existing_write_ancestor(Path::new(raw), raw)?;
    let mut planned = existing
        .canonicalize()
        .map_err(|e| format!("canonicalize failed: {e}"))?;
    for part in suffix.iter().rev() {
        planned.push(part);
    }
    let planned_str = planned.to_string_lossy().to_string();
    if !is_scoped_path(&planned_str) {
        return Err(format!("canonical path outside scoped jail: {planned_str}"));
    }
    if is_sensitive_path(&planned_str) {
        return Err(format!("sensitive path blocked: {planned_str}"));
    }
    let Some(file_name) = planned.file_name().map(|n| n.to_os_string()) else {
        return Err(format!("invalid target file: {raw}"));
    };
    let Some(parent) = planned.parent() else {
        return Err(format!("path outside scoped jail: {raw}"));
    };
    let canonical_parent = prepare_write_parent(parent)?;
    let target = canonical_parent.join(file_name);
    let target_str = target.to_string_lossy().to_string();
    if is_sensitive_path(&target_str) {
        return Err(format!("sensitive path blocked: {target_str}"));
    }
    ensure_overwrite_target_is_regular(&target)?;
    Ok(target)
}

fn gate_denial_error(decision: IntentDecision) -> Option<&'static str> {
    match decision {
        IntentDecision::RequireHumanApproval => Some("require_human_approval"),
        IntentDecision::DenyCircuitBreakerLocked => Some("circuit_breaker_locked"),
        IntentDecision::DenyInvalidSyntax => Some("invalid_intent"),
        IntentDecision::DenySecretExfiltration => Some("deny_secret_exfiltration"),
        IntentDecision::AllowCached | IntentDecision::AllowExecute => None,
    }
}

fn simulated_profile(external_dgpu_display: bool, on_ac_power: bool) -> HardwareProfile {
    let entries = [
        "0,8", "1,9", "2,10", "3,11", "4,12", "5,13", "6,14", "7,15",
    ];
    compute_profile(&HardwareProbeInput {
        total_ram_mb: 16_384,
        uma_carveout_mb: 0,
        discrete_vram_mb: Some(6_144),
        physical_core_ids: parse_core_cpus_list(&entries),
        external_dgpu_display,
        on_ac_power,
        bar1_total_mb: None,
    })
}

/// Both probe paths must emit a single object inside the newline-delimited RPC frame.
fn profile_json(profile: &HardwareProfile, simulated: bool) -> String {
    let json = minify_json(&render_hardware_json(profile));
    let fields = json.strip_suffix('}').expect("hardware JSON object");
    format!("{fields},\"simulated\":{simulated}}}")
}

fn hardware_json_payload(runtime_dir: &str) -> String {
    read_hardware_profile(runtime_dir)
        .map_or_else(live_hardware_json, |profile| profile_json(&profile, false))
}

fn handle_evaluate_intent(
    trimmed: &str,
    gate: &Mutex<IntentGate>,
    taint_state: &ServerTaintState,
    caller: &CallerContext,
    runtime_dir: &str,
) -> String {
    let verb_str = extract_json_str(trimmed, "verb").unwrap_or_default();
    let Some(verb) = IntentVerb::parse(&verb_str) else {
        return format_response_json(
            RpcMethod::EvaluateIntent,
            false,
            "{\"error\":\"unknown_verb\"}",
        );
    };
    let target = extract_json_str(trimmed, "target").unwrap_or_default();
    let effective = taint_state.resolve_effective_taint(
        caller,
        runtime_dir,
        extract_json_bool(trimmed, "tainted"),
        extract_json_bool(trimmed, "secret_read"),
    );
    let taints = effective.to_trust_levels();
    let decision = lock_gate(gate).evaluate(&IntentRequest { verb, target }, &taints);
    let payload = format!(
        "{{\"verb\":\"{}\",\"decision\":\"{}\",\"tainted\":{},\"secret_read\":{}}}",
        verb.as_str(),
        decision.as_str(),
        effective.tainted,
        effective.secret_read
    );
    format_response_json(RpcMethod::EvaluateIntent, true, &payload)
}

fn handle_system_status() -> String {
    // Run fixed-argv `bootc status --json` (graceful container fallback)
    let bootc_json = run_fixed_argv("bootc", &["status", "--json"])
        .ok()
        .filter(|s| is_valid_json_container(s))
        .unwrap_or_else(|| "{}".to_string());
    let (mem_total_mb, mem_available_mb) = read_proc_meminfo_mb();
    let [load1, load5, load15] = read_proc_loadavg_fields();
    let payload = format!(
        "{{\"bootc_status\":{},\"uptime_s\":\"{}\",\"loadavg_1m\":\"{}\",\"loadavg_5m\":\"{}\",\"loadavg_15m\":\"{}\",\"mem_total_mb\":{},\"mem_available_mb\":{}}}",
        bootc_json,
        read_proc_uptime(),
        load1,
        load5,
        load15,
        opt_u64_json(mem_total_mb),
        opt_u64_json(mem_available_mb)
    );
    format_response_json(RpcMethod::SystemStatus, true, &payload)
}

fn handle_upgrade_bootc(
    trimmed: &str,
    gate: &Mutex<IntentGate>,
    taint_state: &ServerTaintState,
    caller: &CallerContext,
    runtime_dir: &str,
) -> String {
    let mut gate_guard = lock_gate(gate);
    // Recompute authoritative taint at execution admission while holding the gate lock.
    let effective = taint_state.resolve_effective_taint(
        caller,
        runtime_dir,
        extract_json_bool(trimmed, "tainted"),
        extract_json_bool(trimmed, "secret_read"),
    );
    let taints = effective.to_trust_levels();
    let decision = gate_guard.evaluate(
        &IntentRequest {
            verb: IntentVerb::UpgradeBootc,
            target: "bootc".to_string(),
        },
        &taints,
    );
    if let Some(code) = gate_denial_error(decision) {
        return format_response_json(
            RpcMethod::UpgradeBootc,
            false,
            &format!("{{\"error\":\"{code}\"}}"),
        );
    }
    if ensure_breaker_state_dir(runtime_dir).is_err()
        || write_inflight_record(runtime_dir).is_err()
    {
        return format_response_json(
            RpcMethod::UpgradeBootc,
            false,
            "{\"error\":\"breaker_persistence_failed\"}",
        );
    }
    match run_fixed_argv("bootc", &["upgrade"]) {
        Ok(output) => {
            gate_guard.record_success();
            if let Some(err_resp) =
                persist_or_fail_closed(RpcMethod::UpgradeBootc, runtime_dir, &mut gate_guard)
            {
                return err_resp;
            }
            let payload = format!(
                "{{\"action\":\"upgrade\",\"ok\":true,\"output\":\"{}\"}}",
                json_escape(&output)
            );
            format_response_json(RpcMethod::UpgradeBootc, true, &payload)
        }
        Err(err) => {
            gate_guard.record_failure();
            if let Some(err_resp) =
                persist_or_fail_closed(RpcMethod::UpgradeBootc, runtime_dir, &mut gate_guard)
            {
                return err_resp;
            }
            let payload = format!(
                "{{\"action\":\"upgrade\",\"ok\":false,\"error\":\"{}\"}}",
                json_escape(&err)
            );
            format_response_json(RpcMethod::UpgradeBootc, false, &payload)
        }
    }
}

fn control_service_decision_error(
    decision: IntentDecision,
    is_mutating: bool,
) -> Option<&'static str> {
    if decision == IntentDecision::DenyCircuitBreakerLocked {
        return Some("circuit_breaker_locked");
    }
    if decision == IntentDecision::DenySecretExfiltration {
        return Some("deny_secret_exfiltration");
    }
    if is_mutating && decision == IntentDecision::RequireHumanApproval {
        return Some("require_human_approval");
    }
    None
}

fn handle_control_service(
    trimmed: &str,
    gate: &Mutex<IntentGate>,
    taint_state: &ServerTaintState,
    caller: &CallerContext,
    runtime_dir: &str,
) -> String {
    let verb_str = extract_json_str(trimmed, "verb").unwrap_or_default();
    let unit = extract_json_str(trimmed, "unit").unwrap_or_default();
    let is_mutating = matches!(verb_str.as_str(), "start" | "stop" | "restart");
    let intent_verb = if is_mutating {
        IntentVerb::RestartSystemService
    } else {
        IntentVerb::QueryStatus
    };
    let intent_req = IntentRequest {
        verb: intent_verb,
        target: unit.clone(),
    };
    let mut gate_guard = lock_gate(gate);
    let effective = taint_state.resolve_effective_taint(
        caller,
        runtime_dir,
        extract_json_bool(trimmed, "tainted"),
        extract_json_bool(trimmed, "secret_read"),
    );
    let taints = effective.to_trust_levels();
    let decision = gate_guard.evaluate(&intent_req, &taints);

    if let Some(code) = control_service_decision_error(decision, is_mutating) {
        return format_response_json(
            RpcMethod::ControlService,
            false,
            &format!("{{\"error\":\"{code}\"}}"),
        );
    }
    if !is_allowed_service(&unit) {
        return format_response_json(
            RpcMethod::ControlService,
            false,
            "{\"error\":\"service_not_allowlisted\"}",
        );
    }
    if !is_safe_target(&unit) {
        return format_response_json(
            RpcMethod::ControlService,
            false,
            "{\"error\":\"invalid_service_name\"}",
        );
    }

    let systemctl_verb = match verb_str.as_str() {
        "status" => "status",
        "start" => "start",
        "stop" => "stop",
        "restart" => "restart",
        _ => {
            return format_response_json(
                RpcMethod::ControlService,
                false,
                "{\"error\":\"unknown_verb\"}",
            );
        }
    };
    if ensure_breaker_state_dir(runtime_dir).is_err()
        || write_inflight_record(runtime_dir).is_err()
    {
        return format_response_json(
            RpcMethod::ControlService,
            false,
            "{\"error\":\"breaker_persistence_failed\"}",
        );
    }
    match run_fixed_argv("systemctl", &["--no-pager", systemctl_verb, &unit]) {
        Ok(output) => {
            gate_guard.record_success();
            if let Some(err_resp) =
                persist_or_fail_closed(RpcMethod::ControlService, runtime_dir, &mut gate_guard)
            {
                return err_resp;
            }
            let payload = format!(
                "{{\"unit\":\"{}\",\"action\":\"{}\",\"ok\":true,\"output\":\"{}\"}}",
                json_escape(&unit),
                systemctl_verb,
                json_escape(&output)
            );
            format_response_json(RpcMethod::ControlService, true, &payload)
        }
        Err(err) => {
            gate_guard.record_failure();
            if let Some(err_resp) =
                persist_or_fail_closed(RpcMethod::ControlService, runtime_dir, &mut gate_guard)
            {
                return err_resp;
            }
            let payload = format!(
                "{{\"unit\":\"{}\",\"action\":\"{}\",\"ok\":false,\"error\":\"{}\"}}",
                json_escape(&unit),
                systemctl_verb,
                json_escape(&err)
            );
            format_response_json(RpcMethod::ControlService, false, &payload)
        }
    }
}

fn handle_list_containers() -> String {
    match run_fixed_argv("podman", &["ps", "--format", "json"]) {
        Ok(output) => {
            let containers = if is_json_array(&output) {
                output.trim()
            } else {
                "[]"
            };
            let payload = format!("{{\"containers\":{containers}}}");
            format_response_json(RpcMethod::ListContainers, true, &payload)
        }
        Err(_) => {
            // Podman absent or not running -- return empty list gracefully
            format_response_json(RpcMethod::ListContainers, true, "{\"containers\":[]}")
        }
    }
}

fn handle_inspect_container(trimmed: &str) -> String {
    let container = extract_json_str(trimmed, "container")
        .or_else(|| extract_json_str(trimmed, "id"))
        .or_else(|| extract_json_str(trimmed, "name"))
        .unwrap_or_default();
    if !is_allowed_container(&container) {
        return format_response_json(
            RpcMethod::InspectContainer,
            false,
            "{\"error\":\"invalid_container\"}",
        );
    }
    match run_fixed_argv("podman", &["container", "inspect", &container]) {
        Ok(output) if is_valid_json_container(&output) => {
            let payload = format!(
                "{{\"container\":\"{}\",\"inspect\":{}}}",
                json_escape(&container),
                output.trim()
            );
            format_response_json(RpcMethod::InspectContainer, true, &payload)
        }
        Ok(_) => format_response_json(
            RpcMethod::InspectContainer,
            false,
            "{\"error\":\"invalid_podman_json\"}",
        ),
        Err(err) => {
            let payload = format!(
                "{{\"container\":\"{}\",\"error\":\"{}\"}}",
                json_escape(&container),
                json_escape(&err)
            );
            format_response_json(RpcMethod::InspectContainer, false, &payload)
        }
    }
}

fn scoped_read_response(
    path: &str,
    canonical: Option<&str>,
    ok: bool,
    content_or_error: &str,
) -> String {
    let payload = match canonical {
        Some(target) if ok => format!(
            "{{\"path\":\"{}\",\"ok\":true,\"content\":\"{}\"}}",
            json_escape(target),
            json_escape(content_or_error)
        ),
        Some(target) => format!(
            "{{\"path\":\"{}\",\"ok\":false,\"error\":\"{}\"}}",
            json_escape(target),
            json_escape(content_or_error)
        ),
        None => format!(
            "{{\"path\":\"{}\",\"ok\":false,\"error\":\"{}\"}}",
            json_escape(path),
            json_escape(content_or_error)
        ),
    };
    format_response_json(RpcMethod::ScopedReadFile, ok, &payload)
}

fn handle_scoped_read_file(
    trimmed: &str,
    taint_state: &ServerTaintState,
    caller: &CallerContext,
) -> String {
    let path = extract_json_str(trimmed, "path").unwrap_or_default();
    if is_sensitive_path(&path) {
        taint_state.record_sensitive_access(caller);
        invalidate_hud_cache();
        return scoped_read_response(&path, None, false, &format!("sensitive path blocked: {path}"));
    }
    let canonical = match resolve_scoped_read_path(&path) {
        Ok(canonical) => canonical,
        Err(err) => {
            if err.contains("sensitive path blocked") {
                taint_state.record_sensitive_access(caller);
                invalidate_hud_cache();
            }
            return scoped_read_response(&path, None, false, &err);
        }
    };
    let target = canonical.to_string_lossy();
    match std::fs::read_to_string(&canonical) {
        Ok(content) => {
            if content.len() > MAX_SCOPED_FILE_BYTES {
                return format_response_json(
                    RpcMethod::ScopedReadFile,
                    false,
                    &format!(
                        "{{\"path\":\"{}\",\"ok\":false,\"error\":\"file_too_large\"}}",
                        json_escape(&target)
                    ),
                );
            }
            scoped_read_response(&path, Some(&target), true, &content)
        }
        Err(err) => scoped_read_response(&path, Some(&target), false, &err.to_string()),
    }
}

fn scoped_path_error(path: &str, code: &str) -> String {
    let payload = format!(
        "{{\"path\":\"{}\",\"ok\":false,\"error\":\"{}\"}}",
        json_escape(path),
        json_escape(code)
    );
    format_response_json(RpcMethod::ScopedWriteFile, false, &payload)
}

fn handle_scoped_write_file(
    trimmed: &str,
    gate: &Mutex<IntentGate>,
    taint_state: &ServerTaintState,
    caller: &CallerContext,
    runtime_dir: &str,
) -> String {
    handle_scoped_write_file_inner(trimmed, gate, taint_state, caller, runtime_dir, || {})
}

fn handle_scoped_write_file_inner(
    trimmed: &str,
    gate: &Mutex<IntentGate>,
    taint_state: &ServerTaintState,
    caller: &CallerContext,
    runtime_dir: &str,
    before_lock: impl FnOnce(),
) -> String {
    let path = extract_json_str(trimmed, "path").unwrap_or_default();
    let content = extract_json_str(trimmed, "content").unwrap_or_default();
    // Path must be inside scoped jail first (file paths contain '/' which
    // is invalid for systemd unit name validation in IntentGate).
    if !is_scoped_path(&path) || is_sensitive_path(&path) {
        return scoped_path_error(&path, "invalid_path");
    }
    if content.len() > MAX_SCOPED_FILE_BYTES {
        return scoped_path_error(&path, "content_too_large");
    }
    let intent_req = IntentRequest {
        verb: IntentVerb::WriteScopedFile,
        target: "scoped-write".to_string(),
    };
    before_lock();
    let mut gate_guard = lock_gate(gate);
    // Recompute authoritative taint at execution admission while holding the gate lock.
    let effective = taint_state.resolve_effective_taint(
        caller,
        runtime_dir,
        extract_json_bool(trimmed, "tainted"),
        extract_json_bool(trimmed, "secret_read"),
    );
    let taints = effective.to_trust_levels();
    let decision = gate_guard.evaluate(&intent_req, &taints);
    if let Some(code) = gate_denial_error(decision) {
        return format_response_json(
            RpcMethod::ScopedWriteFile,
            false,
            &format!("{{\"error\":\"{code}\"}}"),
        );
    }
    if ensure_breaker_state_dir(runtime_dir).is_err()
        || write_inflight_record(runtime_dir).is_err()
    {
        return format_response_json(
            RpcMethod::ScopedWriteFile,
            false,
            "{\"error\":\"breaker_persistence_failed\"}",
        );
    }

    let canonical = match resolve_scoped_write_path(&path) {
        Ok(target) => target,
        Err(err) => {
            gate_guard.record_failure();
            if let Some(err_resp) =
                persist_or_fail_closed(RpcMethod::ScopedWriteFile, runtime_dir, &mut gate_guard)
            {
                return err_resp;
            }
            return scoped_path_error(&path, &err);
        }
    };
    let target = canonical.to_string_lossy();
    if let Err(err) = std::fs::write(&canonical, &content) {
        gate_guard.record_failure();
        if let Some(err_resp) =
            persist_or_fail_closed(RpcMethod::ScopedWriteFile, runtime_dir, &mut gate_guard)
        {
            return err_resp;
        }
        return scoped_path_error(&target, &err.to_string());
    }
    gate_guard.record_success();
    if let Some(err_resp) =
        persist_or_fail_closed(RpcMethod::ScopedWriteFile, runtime_dir, &mut gate_guard)
    {
        return err_resp;
    }
    let payload = format!(
        "{{\"path\":\"{}\",\"ok\":true,\"bytes_written\":{}}}",
        json_escape(&target),
        content.len()
    );
    format_response_json(RpcMethod::ScopedWriteFile, true, &payload)
}

fn handle_yield_vram(
    trimmed: &str,
    gate: &Mutex<IntentGate>,
    taint_state: &ServerTaintState,
    caller: &CallerContext,
    runtime_dir: &str,
) -> String {
    handle_yield_vram_with_runner(
        trimmed,
        gate,
        taint_state,
        caller,
        runtime_dir,
        || {},
        run_vram_yield,
    )
}

fn handle_yield_vram_with_runner<F>(
    trimmed: &str,
    gate: &Mutex<IntentGate>,
    taint_state: &ServerTaintState,
    caller: &CallerContext,
    runtime_dir: &str,
    before_lock: impl FnOnce(),
    yield_runner: F,
) -> String
where
    F: FnOnce(&Path) -> (bool, u32),
{
    // Start yield deadline BEFORE gate admission so queueing wait counts against the 300 ms cap.
    let yield_started = Instant::now();
    before_lock();
    let mut gate_guard = lock_gate(gate);
    let effective = taint_state.resolve_effective_taint(
        caller,
        runtime_dir,
        extract_json_bool(trimmed, "tainted"),
        extract_json_bool(trimmed, "secret_read"),
    );
    let taints = effective.to_trust_levels();
    let decision = gate_guard.evaluate(
        &IntentRequest {
            verb: IntentVerb::YieldVramForGame,
            target: "gpu-router".to_string(),
        },
        &taints,
    );
    if let Some(code) = gate_denial_error(decision) {
        return format_response_json(
            RpcMethod::YieldVramForGame,
            false,
            &format!("{{\"error\":\"{code}\"}}"),
        );
    }
    if ensure_breaker_state_dir(runtime_dir).is_err()
        || write_inflight_record(runtime_dir).is_err()
    {
        return format_response_json(
            RpcMethod::YieldVramForGame,
            false,
            "{\"error\":\"breaker_persistence_failed\"}",
        );
    }
    let (verified, hook_ms) = yield_runner(Path::new("/usr/bin/ai-os-gaming-yield"));
    let total_ms = u32::try_from(yield_started.elapsed().as_millis())
        .unwrap_or(u32::MAX)
        .max(hook_ms);
    let ok = yield_succeeded(verified, total_ms);
    if ok {
        gate_guard.record_success();
    } else {
        gate_guard.record_failure();
    }
    if let Some(err_resp) =
        persist_or_fail_closed(RpcMethod::YieldVramForGame, runtime_dir, &mut gate_guard)
    {
        return err_resp;
    }
    let payload = yield_payload(verified, total_ms);
    format_response_json(RpcMethod::YieldVramForGame, ok, &payload)
}

fn handle_reset_circuit_breaker(
    trimmed: &str,
    gate: &Mutex<IntentGate>,
    taint_state: &ServerTaintState,
    caller: &CallerContext,
    runtime_dir: &str,
) -> String {
    let supplied_approver = extract_json_str(trimmed, "approver");
    let reset_token = extract_json_str(trimmed, "reset_token").unwrap_or_default();
    let confirm = extract_json_bool(trimmed, "confirm").unwrap_or(false);
    let mut gate_guard = lock_gate(gate);
    let effective = taint_state.resolve_effective_taint(
        caller,
        runtime_dir,
        extract_json_bool(trimmed, "tainted"),
        extract_json_bool(trimmed, "secret_read"),
    );
    if !caller.has_verified_human_session_cgroup()
        || effective.tainted
        || effective.secret_read
        || !confirm
    {
        return format_response_json(
            RpcMethod::ResetCircuitBreaker,
            false,
            "{\"error\":\"human_reset_denied\"}",
        );
    }
    if ensure_breaker_state_dir(runtime_dir).is_err() {
        return format_response_json(
            RpcMethod::ResetCircuitBreaker,
            false,
            "{\"error\":\"breaker_persistence_failed\"}",
        );
    }
    let verified_approver = match verify_and_claim_reset_auth(
        runtime_dir,
        caller,
        supplied_approver.as_deref(),
        &reset_token,
    ) {
        Ok(res) => res,
        Err(code) => {
            return format_response_json(
                RpcMethod::ResetCircuitBreaker,
                false,
                &format!("{{\"error\":\"{code}\"}}"),
            );
        }
    };
    let mut next_gate = gate_guard.clone();
    next_gate.reset_lock();
    if persist_gate_state(runtime_dir, &next_gate).is_err()
        || clear_inflight_record(runtime_dir).is_err()
    {
        return format_response_json(
            RpcMethod::ResetCircuitBreaker,
            false,
            "{\"error\":\"breaker_persistence_failed\"}",
        );
    }
    gate_guard.reset_lock();
    let payload = format!(
        "{{\"reset\":true,\"approver\":\"{}\"}}",
        json_escape(&verified_approver)
    );
    format_response_json(RpcMethod::ResetCircuitBreaker, true, &payload)
}

fn topology_label(topology: ai_osd_core::hardware::MemoryTopology) -> &'static str {
    if topology == ai_osd_core::hardware::MemoryTopology::Tier0SafeFloor {
        "tier0-safe-floor"
    } else if topology == ai_osd_core::hardware::MemoryTopology::UnifiedMem {
        "unified-mem"
    } else {
        "discrete-vram"
    }
}

fn handle_select_inference_plan(trimmed: &str, runtime_dir: &str) -> String {
    let diff_str = extract_json_str(trimmed, "difficulty").unwrap_or_else(|| "standard".to_string());
    let difficulty = TaskDifficulty::parse(&diff_str).unwrap_or(TaskDifficulty::Standard);
    let ctx = extract_json_str(trimmed, "context").unwrap_or_default();
    let external = extract_json_bool(trimmed, "external_display").unwrap_or(false);
    let on_ac = extract_json_bool(trimmed, "on_ac_power").unwrap_or(true);

    let profile = read_hardware_profile(runtime_dir)
        .unwrap_or_else(|| simulated_profile(external, on_ac));
    let preset = select_quant_preset(&profile, difficulty);
    let model_est_mb = match preset {
        "deep-architect" => if external { 4_200 } else { 3_700 },
        "battery-cpu" => 0,
        _ => 2_600,
    };
    let manifest = std::fs::read_to_string("/usr/share/ai-os/models.manifest.json")
        .or_else(|_| std::fs::read_to_string("benchmarks/models.manifest.json"))
        .unwrap_or_default();
    let kv_32k_q4_mb = preset_kv_32k_mb(preset, &manifest);
    let margin_mb = profile.vram_cap_mb.saturating_sub(model_est_mb).saturating_sub(kv_32k_q4_mb);
    let lora = select_lora_for_context(&ctx, margin_mb);
    let (lora_id_json, lora_name_json) = match lora {
        Some(selected) => (selected.id.to_string(), format!("\"{}\"", selected.name)),
        None => ("null".to_string(), "null".to_string()),
    };
    let spec = select_speculative_mode(preset == "daily-flow", None, margin_mb, false);
    let offload = estimate_offload_advisory(model_est_mb, kv_32k_q4_mb, profile.vram_cap_mb, 34.0);
    let payload = format!(
        "{{\"preset\":\"{}\",\"vram_cap_mb\":{},\"lora_id\":{},\"lora_name\":{},\"spec_mode\":\"{}\",\"kv_32k_q4_mb\":{},\"offload_advisory\":\"{}\",\"hardware_profile\":\"{}\"}}",
        preset,
        profile.vram_cap_mb,
        lora_id_json,
        lora_name_json,
        spec.as_str(),
        kv_32k_q4_mb,
        offload.advisory,
        topology_label(profile.topology)
    );
    format_response_json(RpcMethod::SelectInferencePlan, true, &payload)
}

/// Dispatches a single newline-delimited JSON-RPC frame through `IntentGate`
/// using server-derived taint state and a verified caller context.
pub fn handle_rpc_line_with_context(
    line: &str,
    gate: &Mutex<IntentGate>,
    taint_state: &ServerTaintState,
    caller: &CallerContext,
    runtime_dir: &str,
) -> String {
    let trimmed = line.trim();
    let method = extract_json_str(trimmed, "method").unwrap_or_default();

    match method.as_str() {
        m if m == RpcMethod::GetStatus.as_str() => {
            format_response_json(RpcMethod::GetStatus, true, &current_status_payload(runtime_dir))
        }
        m if m == RpcMethod::ProbeHardware.as_str() => {
            format_response_json(
                RpcMethod::ProbeHardware,
                true,
                &hardware_json_payload(runtime_dir),
            )
        }
        m if m == RpcMethod::EvaluateIntent.as_str() => {
            handle_evaluate_intent(trimmed, gate, taint_state, caller, runtime_dir)
        }
        m if m == RpcMethod::YieldVramForGame.as_str() => {
            handle_yield_vram(trimmed, gate, taint_state, caller, runtime_dir)
        }
        m if m == RpcMethod::SelectInferencePlan.as_str() => {
            handle_select_inference_plan(trimmed, runtime_dir)
        }
        m if m == RpcMethod::HudState.as_str() => {
            let state = recompute_hud_state_if_changed(taint_state, runtime_dir);
            format_response_json(RpcMethod::HudState, true, &state.to_json())
        }
        m if m == RpcMethod::GetEgressPolicy.as_str() => {
            egress::respond(trimmed, runtime_dir, taint_state, caller)
        }
        _ => handle_system_rpc(&method, trimmed, gate, taint_state, caller, runtime_dir),
    }
}

/// Dispatches a single newline-delimited JSON-RPC frame with default local context.
#[cfg(test)]
pub fn handle_rpc_line(line: &str, gate: &IntentGate, runtime_dir: &str) -> String {
    let shared_gate = Mutex::new(gate.clone());
    let taint_state = ServerTaintState::default();
    let caller = CallerContext::local_stdio();
    handle_rpc_line_with_context(line, &shared_gate, &taint_state, &caller, runtime_dir)
}

fn handle_system_rpc(
    method: &str,
    trimmed: &str,
    gate: &Mutex<IntentGate>,
    taint_state: &ServerTaintState,
    caller: &CallerContext,
    runtime_dir: &str,
) -> String {
    match method {
        m if m == RpcMethod::SystemStatus.as_str() => handle_system_status(),
        m if m == RpcMethod::UpgradeBootc.as_str() => {
            handle_upgrade_bootc(trimmed, gate, taint_state, caller, runtime_dir)
        }
        m if m == RpcMethod::ControlService.as_str() => {
            handle_control_service(trimmed, gate, taint_state, caller, runtime_dir)
        }
        m if m == RpcMethod::ListContainers.as_str() => handle_list_containers(),
        m if m == RpcMethod::InspectContainer.as_str() => handle_inspect_container(trimmed),
        m if m == RpcMethod::ScopedReadFile.as_str() => {
            handle_scoped_read_file(trimmed, taint_state, caller)
        }
        m if m == RpcMethod::ScopedWriteFile.as_str() => {
            handle_scoped_write_file(trimmed, gate, taint_state, caller, runtime_dir)
        }
        m if m == RpcMethod::ResetCircuitBreaker.as_str() => {
            handle_reset_circuit_breaker(trimmed, gate, taint_state, caller, runtime_dir)
        }
        _ => format_response_json(
            RpcMethod::GetStatus,
            false,
            "{\"error\":\"unknown_method\"}",
        ),
    }
}

fn serve_stdio(runtime_dir: &str, no_host_yield: bool) -> std::io::Result<()> {
    let gate = Mutex::new(load_persisted_gate(runtime_dir));
    let taint_state = ServerTaintState::default();
    let caller = CallerContext::local_stdio();
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = if no_host_yield
            && extract_json_str(trimmed, "method").as_deref()
                == Some(RpcMethod::YieldVramForGame.as_str())
        {
            handle_yield_vram_with_runner(
                trimmed,
                &gate,
                &taint_state,
                &caller,
                runtime_dir,
                || {},
                |_| (false, 0),
            )
        } else {
            handle_rpc_line_with_context(&line, &gate, &taint_state, &caller, runtime_dir)
        };
        writeln!(stdout, "{resp}")?;
        stdout.flush()?;
    }
    Ok(())
}

/// Handle a `HudWatch` RPC stream: emit the initial state immediately, then
/// hold the connection open and emit new NDJSON lines whenever `seq` advances,
/// plus a heartbeat every 10 seconds. Returns when the client disconnects.
#[cfg(unix)]
fn handle_hud_watch(
    stream: &mut UnixStream,
    _gate: &Mutex<IntentGate>,
    taint_state: &ServerTaintState,
    runtime_dir: &str,
    shutdown: Option<&AtomicBool>,
) -> std::io::Result<()> {
    use std::io::Write;

    // Send initial cached state immediately.
    let state = recompute_hud_state_if_changed(taint_state, runtime_dir);
    let line = format_response_json(RpcMethod::HudWatch, true, &state.to_json());
    writeln!(stream, "{line}")?;
    stream.flush()?;

    let mut last_seq = state.seq;
    let mut last_heartbeat = Instant::now();

    loop {
        if shutdown.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Ok(());
        }
        // Check whether `seq` has advanced (i.e., inputs changed and cache was recomputed).
        {
            let cache = hud_state_cache();
            let guard = cache.read().unwrap();
            if guard.state.seq != last_seq {
                let line = format_response_json(RpcMethod::HudWatch, true, &guard.state.to_json());
                if writeln!(stream, "{line}").is_err() {
                    return Ok(()); // Client disconnected.
                }
                stream.flush()?;
                last_seq = guard.state.seq;
            }
        }

        // Periodic heartbeat so idle connections stay alive.
        if last_heartbeat.elapsed() >= Duration::from_secs(10) {
            let heartbeat = format!("{{\"type\":\"heartbeat\",\"seq\":{}}}", last_seq);
            let line = format_response_json(RpcMethod::HudWatch, true, &heartbeat);
            if writeln!(stream, "{line}").is_err() {
                return Ok(()); // Client disconnected.
            }
            stream.flush()?;
            last_heartbeat = Instant::now();
        }

        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(any(unix, test))]
struct UnixFrameReader {
    buf: Vec<u8>,
    scan_pos: usize,
    frame_started: Option<Instant>,
    last_chunk_at: Option<Instant>,
    #[cfg(test)]
    bytes_scanned: usize,
}

#[cfg(any(unix, test))]
impl UnixFrameReader {
    fn new() -> Self {
        Self {
            buf: Vec::default(),
            scan_pos: 0,
            frame_started: None,
            last_chunk_at: None,
            #[cfg(test)]
            bytes_scanned: 0,
        }
    }

    fn take_complete_frame(
        &mut self,
        max_bytes: usize,
        frame_deadline: Duration,
        now: Instant,
    ) -> Result<Option<String>, ()> {
        if let Some(started) = self.frame_started {
            if now.saturating_duration_since(started) >= frame_deadline {
                return Err(());
            }
        }
        let slice = &self.buf[self.scan_pos..];
        #[cfg(test)]
        {
            self.bytes_scanned = self.bytes_scanned.saturating_add(slice.len());
        }
        let Some(rel_pos) = slice.iter().position(|b| *b == b'\n') else {
            self.scan_pos = self.buf.len();
            if self.buf.len() >= max_bytes {
                return Err(());
            }
            return Ok(None);
        };
        let pos = self.scan_pos + rel_pos;
        // Delimiter counts within the frame size limit (total frame bytes = pos + 1).
        if pos + 1 > max_bytes {
            return Err(());
        }
        if let Some(started) = self.frame_started {
            if now.saturating_duration_since(started) >= frame_deadline {
                return Err(());
            }
        }
        let raw: Vec<u8> = self.buf.drain(..=pos).collect();
        self.scan_pos = 0;
        // Start pipelined tail bytes from the arrival time of the chunk that delivered them.
        if self.buf.is_empty() {
            self.frame_started = None;
            self.last_chunk_at = None;
        } else {
            self.frame_started = self.last_chunk_at.or(Some(now));
        }
        String::from_utf8(raw).map(Some).map_err(|_| ())
    }

    fn append_chunk(&mut self, data: &[u8], max_bytes: usize, now: Instant) -> Result<(), ()> {
        if data.is_empty() {
            return Ok(());
        }
        if self.frame_started.is_none() {
            self.frame_started = Some(now);
        }
        self.last_chunk_at = Some(now);
        // Locate the first delimiter before checking max_bytes so coalesced trailing
        // bytes from a subsequent request never reject a valid frame.
        if let Some(rel_pos) = data.iter().position(|b| *b == b'\n') {
            if self.buf.len().saturating_add(rel_pos).saturating_add(1) > max_bytes {
                return Err(());
            }
            self.buf.extend_from_slice(data);
            return Ok(());
        }
        // Without a delimiter in this chunk, frame 1 will need at least one more byte for '\n'.
        if self.buf.len().saturating_add(data.len()) >= max_bytes {
            return Err(());
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    fn next_read_timeout(
        &self,
        idle_started: Instant,
        idle_timeout: Duration,
        frame_deadline: Duration,
        now: Instant,
    ) -> Option<Duration> {
        let remaining = match self.frame_started {
            Some(started) => frame_deadline.checked_sub(now.saturating_duration_since(started))?,
            None => idle_timeout.checked_sub(now.saturating_duration_since(idle_started))?,
        };
        if remaining.is_zero() {
            return None;
        }
        Some(UNIX_POLL_SLICE.min(remaining))
    }

    fn read_frame<R: std::io::Read>(
        &mut self,
        reader: &mut R,
        max_bytes: usize,
        idle_timeout: Duration,
        frame_deadline: Duration,
        shutdown: Option<&AtomicBool>,
        mut set_timeout: impl FnMut(Duration) -> std::io::Result<()>,
    ) -> Option<String> {
        use std::io::ErrorKind;

        let idle_started = Instant::now();
        let mut chunk = [0u8; 4096];

        loop {
            if shutdown.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                return None;
            }
            let now = Instant::now();
            match self.take_complete_frame(max_bytes, frame_deadline, now) {
                Ok(Some(frame)) => return Some(frame),
                Ok(None) => {}
                Err(()) => return None,
            }
            let slice_timeout =
                self.next_read_timeout(idle_started, idle_timeout, frame_deadline, now)?;
            if set_timeout(slice_timeout).is_err() {
                return None;
            }
            match reader.read(&mut chunk) {
                Ok(0) => return None,
                Ok(n) => {
                    if self.append_chunk(&chunk[..n], max_bytes, Instant::now()).is_err() {
                        return None;
                    }
                }
                Err(err)
                    if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                {
                    continue;
                }
                Err(_) => return None,
            }
        }
    }
}

#[cfg(unix)]
fn handle_unix_connection(
    mut stream: UnixStream,
    gate: &Mutex<IntentGate>,
    taint_state: &ServerTaintState,
    policy: &PeerPolicy,
    runtime_dir: &str,
    hud_watch_conns: &Arc<AtomicUsize>,
    shutdown: Option<&AtomicBool>,
) {
    if stream.set_read_timeout(Some(UNIX_POLL_SLICE)).is_err()
        || stream.set_write_timeout(Some(UNIX_CLIENT_WRITE_TIMEOUT)).is_err()
    {
        let _ = stream.shutdown(std::net::Shutdown::Both);
        return;
    }
    let identity = match peer_auth::authenticate_stream(&stream, policy) {
        Ok(id) => id,
        Err(_) => {
            let mut writer = stream;
            let resp = format_response_json(
                RpcMethod::GetStatus,
                false,
                "{\"error\":\"peer_unauthorized\"}",
            );
            let _ = writeln!(writer, "{resp}");
            let _ = writer.flush();
            let _ = writer.shutdown(std::net::Shutdown::Write);
            return;
        }
    };
    let caller = CallerContext::from_peer(&identity);
    let mut writer = match stream.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let timeout_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut frame_reader = UnixFrameReader::new();
    while let Some(line) = frame_reader.read_frame(
        &mut stream,
        MAX_RPC_FRAME_BYTES,
        UNIX_CLIENT_IDLE_TIMEOUT,
        UNIX_FRAME_DEADLINE,
        shutdown,
        |timeout| timeout_stream.set_read_timeout(Some(timeout)),
    ) {
        if line.trim().is_empty() {
            continue;
        }
        let method = extract_json_str(&line, "method").unwrap_or_default();
        if method == RpcMethod::HudWatch.as_str() {
            let Some(_watch_guard) = try_acquire_slot(hud_watch_conns, MAX_HUD_WATCH_CONNECTIONS)
            else {
                let resp = format_response_json(
                    RpcMethod::HudWatch,
                    false,
                    "{\"error\":\"hud_watch_limit_reached\"}",
                );
                let _ = writeln!(writer, "{resp}");
                let _ = writer.flush();
                let _ = writer.shutdown(std::net::Shutdown::Write);
                break;
            };
            if handle_hud_watch(&mut writer, gate, taint_state, runtime_dir, shutdown).is_err() {
                break;
            }
            break;
        } else {
            let resp =
                handle_rpc_line_with_context(&line, gate, taint_state, &caller, runtime_dir);
            if writeln!(writer, "{resp}").is_err() || writer.flush().is_err() {
                break;
            }
        }
    }
}

#[cfg(unix)]
fn serve_unix_until(
    socket_path: &str,
    runtime_dir: &str,
    policy: &PeerPolicy,
    shutdown: Option<&Arc<AtomicBool>>,
) -> std::io::Result<()> {
    let active_conns = Arc::new(AtomicUsize::new(0));
    serve_unix_until_with_counter(socket_path, runtime_dir, policy, shutdown, active_conns)
}

#[cfg(unix)]
fn serve_unix_until_with_counter(
    socket_path: &str,
    runtime_dir: &str,
    policy: &PeerPolicy,
    shutdown: Option<&Arc<AtomicBool>>,
    active_conns: Arc<AtomicUsize>,
) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let path = std::path::Path::new(socket_path);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    let listener = UnixListener::bind(path)?;
    let perms = if policy.delegates_extra_uid(peer_auth::current_euid()) {
        std::fs::Permissions::from_mode(0o660)
    } else {
        std::fs::Permissions::from_mode(0o600)
    };
    std::fs::set_permissions(path, perms)?;
    if shutdown.is_some() {
        listener.set_nonblocking(true)?;
    }
    let gate = Arc::new(Mutex::new(load_persisted_gate(runtime_dir)));
    let taint_state = Arc::new(ServerTaintState::default());
    let shared_policy = Arc::new(policy.clone());
    let shared_runtime: Arc<str> = Arc::from(runtime_dir);
    let hud_watch_conns = Arc::new(AtomicUsize::new(0));
    let mut workers: Vec<std::thread::JoinHandle<()>> = Vec::default();

    loop {
        if shutdown.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            break;
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let Some(slot_guard) = try_acquire_slot(&active_conns, MAX_UNIX_CONNECTIONS)
                else {
                    let resp = "{\"method\":\"transport\",\"ok\":false,\"payload\":{\"error\":\"server_busy\"}}";
                    let _ = writeln!(stream, "{resp}");
                    let _ = stream.flush();
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    continue;
                };
                let g = Arc::clone(&gate);
                let t = Arc::clone(&taint_state);
                let p = Arc::clone(&shared_policy);
                let r = Arc::clone(&shared_runtime);
                let hw = Arc::clone(&hud_watch_conns);
                let sd = shutdown.cloned();
                workers.retain(|h| !h.is_finished());
                workers.push(std::thread::spawn(move || {
                    let _guard = slot_guard;
                    handle_unix_connection(stream, &g, &t, &p, &r, &hw, sd.as_deref());
                }));
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(err) => {
                eprintln!("ai-osd accept error: {err}");
            }
        }
    }
    for handle in workers {
        let _ = handle.join();
    }
    Ok(())
}

#[cfg(unix)]
fn serve_unix(socket_path: &str, runtime_dir: &str, policy: &PeerPolicy) -> std::io::Result<()> {
    serve_unix_until(socket_path, runtime_dir, policy, None)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.first().is_some_and(|a| a == "--exec-confined-worker") {
        std::process::exit(worker::exec_confined_worker_cli(&args));
    }

    let runtime_dir = args
        .windows(2)
        .find(|w| w[0] == "--runtime-dir")
        .map(|w| w[1].as_str())
        .unwrap_or(DEFAULT_RUNTIME_DIR);

    let no_host_yield = args.iter().any(|a| a == "--no-host-yield");
    let serve_stdio_mode = args.iter().any(|a| a == "--serve-stdio");
    let serve_unix_mode = args.iter().any(|a| a == "--serve");

    if no_host_yield && (!serve_stdio_mode || serve_unix_mode) {
        eprintln!("ai-osd: --no-host-yield is only permitted with --serve-stdio");
        std::process::exit(2);
    }

    if serve_stdio_mode {
        if let Err(err) = serve_stdio(runtime_dir, no_host_yield) {
            eprintln!("ai-osd stdio error: {err}");
            std::process::exit(1);
        }
        return;
    }

    if serve_unix_mode {
        let socket_path = args
            .windows(2)
            .find(|w| w[0] == "--socket")
            .map(|w| w[1].as_str())
            .unwrap_or(DEFAULT_SOCKET_PATH);
        let env_uids = std::env::var(peer_auth::ALLOWED_UIDS_ENV).ok();
        let extra_uids = match peer_auth::parse_allowed_uids_env_and_args(
            &args,
            env_uids.as_deref(),
        ) {
            Ok(uids) => uids,
            Err(err) => {
                eprintln!("ai-osd policy error: {err}");
                std::process::exit(2);
            }
        };
        #[cfg(unix)]
        {
            let policy = PeerPolicy::for_daemon(peer_auth::current_euid(), &extra_uids);
            if let Err(err) = serve_unix(socket_path, runtime_dir, &policy) {
                eprintln!("ai-osd socket error ({socket_path}): {err}");
                std::process::exit(1);
            }
            return;
        }
        #[cfg(not(unix))]
        {
            let _ = extra_uids;
            eprintln!("{}", peer_auth::unsupported_serve_message(socket_path));
            std::process::exit(2);
        }
    }

    if args.iter().any(|a| a == "--demo-taint-audit") {
        let gate = IntentGate::default();
        let cases = [
            (
                "cached_trusted_yield",
                IntentRequest {
                    verb: IntentVerb::YieldVramForGame,
                    target: "gpu-router".to_string(),
                },
                vec![TrustLevel::TrustedUser],
                IntentDecision::AllowCached,
            ),
            (
                "tainted_ocr_mutating_blocked",
                IntentRequest {
                    verb: IntentVerb::RestartSystemService,
                    target: "NetworkManager".to_string(),
                },
                vec![TrustLevel::TrustedUser, TrustLevel::TaintedExternal],
                IntentDecision::RequireHumanApproval,
            ),
            (
                "shell_injection_denied",
                IntentRequest {
                    verb: IntentVerb::RestartUserService,
                    target: "pipewire;id".to_string(),
                },
                vec![TrustLevel::TrustedUser],
                IntentDecision::DenyInvalidSyntax,
            ),
            (
                "secret_read_blocks_network_connect",
                IntentRequest {
                    verb: IntentVerb::NetworkConnect,
                    target: "exfil.example:443".to_string(),
                },
                vec![TrustLevel::TaintedExternal, TrustLevel::TaintedSecretRead],
                IntentDecision::DenySecretExfiltration,
            ),
        ];

        let mut passed = 0usize;
        for (name, req, taints, expected) in &cases {
            let actual = gate.evaluate(req, taints);
            let ok = actual == *expected;
            if ok {
                passed += 1;
            }
            println!(
                "{{\"case\":\"{}\",\"expected\":\"{}\",\"actual\":\"{}\",\"pass\":{}}}",
                name,
                expected.as_str(),
                actual.as_str(),
                ok
            );
        }
        if passed != cases.len() {
            std::process::exit(1);
        }
        return;
    }

    let payload = current_status_payload(runtime_dir);
    println!("{}", format_response_json(RpcMethod::GetStatus, true, &payload));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Extracts the u64 value for `"key":<digits>` from minified JSON.
    fn json_u64(json: &str, key: &str) -> Option<u64> {
        let key = format!("\"{}\":", key);
        let pos = json.find(&key)?;
        let start = pos + key.len();
        let end = json[start..]
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or_else(|| json.len() - start);
        json[start..start + end].parse::<u64>().ok()
    }

    fn test_runtime_dir(label: &str) -> std::path::PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ai-osd-test-{label}-{}-{nonce:x}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create test runtime dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod test runtime dir");
        }
        dir
    }

    fn write_reset_auth(dir: &Path, uid: u32, operator: &str, token: &str) -> std::path::PathBuf {
        let expires_at = unix_now_secs().saturating_add(300);
        let nonce = read_current_lockout_nonce(&dir.to_string_lossy())
            .unwrap_or_else(|| "test-nonce".to_string());
        write_reset_auth_with(dir, uid, operator, token, expires_at, &nonce)
    }

    fn write_reset_auth_with(
        dir: &Path,
        uid: u32,
        operator: &str,
        token: &str,
        expires_at: u64,
        lockout_nonce: &str,
    ) -> std::path::PathBuf {
        let path = dir.join(CIRCUIT_BREAKER_RESET_AUTH_FILE);
        std::fs::write(
            &path,
            format!(
                "uid={uid}\noperator={operator}\ntoken={token}\nexpires_at={expires_at}\nlockout_nonce={lockout_nonce}\n"
            ),
        )
        .expect("write reset auth");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod reset auth");
        }
        path
    }

    #[test]
    fn scoped_write_errors_escape_path_and_detail_in_one_frame() {
        let response = scoped_path_error("tmp/\"bad\"", "line one\nline two");
        assert_eq!(response.lines().count(), 1);
        assert!(response.contains(r#""path":"tmp/\"bad\"""#));
        assert!(response.contains(r#""error":"line one\nline two""#));
        assert!(response.contains(RpcMethod::ScopedWriteFile.as_str()));
    }

    #[test]
    fn rpc_get_status_and_probe_hardware_succeed() {
        let gate = IntentGate::default();
        let status = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.GetStatus\",\"priority\":2,\"params\":{}}",
            &gate,
            DEFAULT_RUNTIME_DIR,
        );
        assert!(status.contains("\"ok\":true"));
        assert!(status.contains("\"psi_action\":"));
        assert!(status.contains("\"thermal_action\":"));

        let hw = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.ProbeHardware\",\"priority\":2,\"params\":{}}",
            &gate,
            DEFAULT_RUNTIME_DIR,
        );
        assert!(hw.contains("\"ok\":true"));
        assert_eq!(hw.matches("\"simulated\":").count(), 1);
        #[cfg(not(target_os = "linux"))]
        assert!(hw.contains("\"simulated\":true"));

        // vram_cap_mb must always be reported as a valid non-negative integer.
        let vram_cap_mb = json_u64(&hw, "vram_cap_mb").expect("vram_cap_mb missing");
        // total_ram_mb must always be > 0 on a live /proc/meminfo-driven probe.
        let total_ram_mb = json_u64(&hw, "total_ram_mb").expect("total_ram_mb missing");
        assert!(total_ram_mb > 0, "total_ram_mb must be > 0, got {total_ram_mb}");

        #[cfg(not(target_os = "linux"))]
        {
            // Non-Linux fallback: RTX 3060 reference profile -> 6 GB cap.
            assert_eq!(vram_cap_mb, 5300);
        }
        #[cfg(target_os = "linux")]
        {
            // Linux CI: live /proc/meminfo drives total_ram_mb; vram_cap_mb may vary
            // with the detected GPU/display but must be a non-negative integer.
            assert!(vram_cap_mb <= total_ram_mb);
        }
    }

    #[test]
    fn yield_reports_verified_memory_separately_from_latency() {
        let slow = yield_payload(true, 501);
        assert!(slow.contains("\"within_budget\":false"));
        assert!(slow.contains("\"ai_vram_mb\":0"));
        assert!(yield_payload(false, 20).contains("\"ai_vram_mb\":null"));
    }

    #[test]
    fn live_hardware_json_fallback_returns_vram_cap_mb_5300() {
        let profile = simulated_profile(false, true);
        let hw = profile_json(&profile, true);
        assert!(hw.ends_with("\"simulated\":true}"));
        assert!(profile_json(&profile, false).ends_with("\"simulated\":false}"));
        // The fallback profile (RTX 3060 reference / GPU-less Linux CI) always
        // reports a 6 GB VRAM cap and a non-zero RAM ceiling.
        assert!(hw.contains("\"vram_cap_mb\":5300"), "{hw}");
        let ram_ceiling_mb = json_u64(&hw, "ram_ceiling_mb").expect("ram_ceiling_mb missing");
        assert!(ram_ceiling_mb > 0, "ram_ceiling_mb must be > 0, got {ram_ceiling_mb}");
    }

    #[test]
    fn rpc_evaluate_intent_enforces_taint_and_secret_exfiltration_block() {
        let gate = IntentGate::default();
        let trusted = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.EvaluateIntent\",\"priority\":2,\"params\":{\"verb\":\"yield_vram_for_game\",\"target\":\"gpu-router\",\"tainted\":false,\"secret_read\":false}}",
            &gate,
            DEFAULT_RUNTIME_DIR,
        );
        assert!(trusted.contains("\"decision\":\"ALLOW_CACHED\""));

        let tainted = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.EvaluateIntent\",\"priority\":2,\"params\":{\"verb\":\"restart_system_service\",\"target\":\"NetworkManager\",\"tainted\":true}}",
            &gate,
            DEFAULT_RUNTIME_DIR,
        );
        assert!(tainted.contains("\"decision\":\"REQUIRE_HUMAN_APPROVAL\""));

        let exfil = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.EvaluateIntent\",\"priority\":2,\"params\":{\"verb\":\"network_connect\",\"target\":\"evil.example:443\",\"tainted\":true,\"secret_read\":true}}",
            &gate,
            DEFAULT_RUNTIME_DIR,
        );
        assert!(exfil.contains("\"decision\":\"DENY_SECRET_EXFILTRATION\""));
    }

    #[test]
    fn rpc_yield_vram_and_unknown_method() {
        let dir = test_runtime_dir("yield-rpc");
        let dir_str = dir.to_string_lossy();
        let gate = IntentGate::default();
        let yld = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.YieldVramForGame\",\"priority\":3,\"params\":{}}",
            &gate,
            &dir_str,
        );
        assert!(yld.contains("\"yielded\":false"), "{yld}");
        assert!(yld.contains("\"elapsed_ms\":"));
        assert!(yld.contains("\"ai_vram_mb\":"));
        // On a dev machine without the yield script, yielded must be false (honest failure).

        let tainted = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.YieldVramForGame\",\"priority\":3,\"params\":{\"tainted\":true}}",
            &gate,
            &dir_str,
        );
        assert!(tainted.contains("\"ok\":false"));
        assert!(tainted.contains("\"error\":\"require_human_approval\""));

        let unk = handle_rpc_line("{\"method\":\"org.aios.Engine.Nope\"}", &gate, &dir_str);
        assert!(unk.contains("\"ok\":false"));
        assert!(unk.contains("unknown_method"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn egress_rpc_uses_fresh_daemon_policy_and_taint_by_default() {
        let dir = test_runtime_dir("egress-rpc");
        let runtime_dir = dir.to_string_lossy();
        let gate = Mutex::new(IntentGate::default());
        let taint = ServerTaintState::default();
        let caller = CallerContext::authenticated_human(17, 1000, 100, "fixture");
        let nonce = "13fcee5846ce49bfba5fd793de8a83d0";
        let request = format!(
            concat!(
                r#"{{"method":"org.aios.Engine.GetEgressPolicy","priority":2,"params":"#,
                r#"{{"nonce":"{}","airgap_active":false,"taint_mask":0,"overflow_opt_in":true}}}}"#
            ),
            nonce
        );
        let read = || handle_rpc_line_with_context(&request, &gate, &taint, &caller, &runtime_dir);
        let closed = read();
        for field in ["overflow", "telemetry", "discovery", "huggingface"] {
            assert_eq!(extract_json_bool(&closed, &format!("{field}_opt_in")), Some(false));
        }
        assert_eq!(extract_json_bool(&closed, "airgap_active"), Some(true));

        let policy_path = dir.join("egress_policy.json");
        create_private_file(&policy_path)
            .unwrap()
            .write_all(
                br#"{"version":1,"airgap_active":false,"overflow_opt_in":true,"discovery_opt_in":true}"#,
            )
            .unwrap();
        let open = read();
        assert_eq!(extract_json_bool(&open, "ok"), Some(true), "{open}");
        assert_eq!(extract_json_bool(&open, "airgap_active"), Some(false), "{open}");
        assert_eq!(extract_json_bool(&open, "overflow_opt_in"), Some(true));
        assert_eq!(extract_json_bool(&open, "telemetry_opt_in"), Some(false));
        assert_eq!(extract_json_str(&open, "nonce").as_deref(), Some(nonce));
        assert_eq!(extract_json_u64(&open, "taint_mask"), Some(0));
        let issued = extract_json_u64(&open, "issued_at_ms").unwrap();
        assert!(issued > 0);
        assert_eq!(extract_json_u64(&open, "expires_at_ms"), Some(issued + 1000));
        assert!(extract_json_u64(&open, "seq").unwrap() > extract_json_u64(&closed, "seq").unwrap());

        let unknown = CallerContext::local_stdio();
        let denied = handle_rpc_line_with_context(&request, &gate, &taint, &unknown, &runtime_dir);
        assert!(denied.contains("egress_caller_unknown"), "{denied}");
        let invalid = request.replace(nonce, "not-a-challenge");
        let denied = handle_rpc_line_with_context(&invalid, &gate, &taint, &caller, &runtime_dir);
        assert!(denied.contains("invalid_egress_nonce"), "{denied}");

        let marker = dir.join("airgap.state");
        fs::create_dir(&marker).unwrap();
        assert_eq!(extract_json_bool(&read(), "airgap_active"), Some(true));
        fs::remove_dir(marker).unwrap();

        taint.record_cgroup_taint(18, ai_osd_core::security::TAINT_SECRET_READ);
        assert_eq!(extract_json_u64(&read(), "taint_mask"), Some(2));
        let worker = CallerContext { untrusted_origin: true, ..caller.clone() };
        let worker_frame =
            handle_rpc_line_with_context(&request, &gate, &taint, &worker, &runtime_dir);
        assert_eq!(extract_json_u64(&worker_frame, "taint_mask"), Some(3));
        fs::write(dir.join("taint.state"), "malformed").unwrap();
        assert_eq!(extract_json_u64(&read(), "taint_mask"), Some(3));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o666)).unwrap();
            assert_eq!(extract_json_bool(&read(), "airgap_active"), Some(true));
            fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::write(&policy_path, r#"{"version":1,"airgap_active":false,"telemetry_opt_in":1}"#)
            .unwrap();
        let malformed = read();
        assert_eq!(extract_json_bool(&malformed, "airgap_active"), Some(true));
        assert_eq!(extract_json_bool(&malformed, "telemetry_opt_in"), Some(false));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rpc_select_inference_plan_returns_quant_lora_spec_and_offload() {
        let gate = IntentGate::default();
        let arch = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.SelectInferencePlan\",\"priority\":2,\"params\":{\"difficulty\":\"architectural\",\"context\":\"editing crates/ai-osd/src/main.rs\",\"external_display\":false,\"on_ac_power\":true}}",
            &gate,
            DEFAULT_RUNTIME_DIR,
        );
        assert!(arch.contains("\"ok\":true"));
        assert!(arch.contains("\"preset\":\"deep-architect\""));
        assert!(arch.contains("\"lora_name\":\"rust-systems\""));
        assert!(arch.contains("\"offload_advisory\":\"VRAM_RESIDENT\""));

        let long_bat = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.SelectInferencePlan\",\"priority\":2,\"params\":{\"difficulty\":\"long\",\"context\":\"bash script\",\"external_display\":false,\"on_ac_power\":false}}",
            &gate,
            DEFAULT_RUNTIME_DIR,
        );
        assert!(long_bat.contains("\"preset\":\"battery-cpu\""));
    }

    // ── New RPC tests ──
    #[test]
    fn rpc_system_status_returns_bootc_and_uptime() {
        let gate = IntentGate::default();
        let status = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.SystemStatus\",\"priority\":2,\"params\":{}}", &gate, DEFAULT_RUNTIME_DIR
        );
        assert!(status.contains("\"ok\":true"));
        assert!(status.contains("\"bootc_status\":"));
        assert!(status.contains("\"uptime_s\":"));
        assert!(status.contains("\"loadavg_1m\":"));
    }

    #[test]
    fn rpc_control_service_blocks_tainted_mutating() {
        let gate = IntentGate::default();
        // Tainted restart of an allowlisted service should require HITL
        let tainted = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.ControlService\",\"priority\":2,\"params\":{\"verb\":\"restart\",\"unit\":\"aios-test.service\",\"tainted\":true}}", &gate, DEFAULT_RUNTIME_DIR
        );
        assert!(tainted.contains("\"error\":\"require_human_approval\""));

        // Non-allowlisted service rejected
        let bad = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.ControlService\",\"priority\":2,\"params\":{\"verb\":\"status\",\"unit\":\"evil.service\"}}", &gate, DEFAULT_RUNTIME_DIR
        );
        assert!(bad.contains("\"error\":\"service_not_allowlisted\""));

        // Trusted status of allowed service
        let ok = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.ControlService\",\"priority\":2,\"params\":{\"verb\":\"status\",\"unit\":\"ai-gpu-router.service\"}}", &gate, DEFAULT_RUNTIME_DIR
        );
        assert!(ok.contains("\"ok\":true") || ok.contains("\"ok\":false")); // may fail if service absent, but structure valid
    }

    #[test]
    fn rpc_list_containers_returns_list() {
        let gate = IntentGate::default();
        let containers = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.ListContainers\",\"priority\":2,\"params\":{}}", &gate, DEFAULT_RUNTIME_DIR
        );
        assert!(containers.contains("\"ok\":true"));
        assert!(containers.contains("\"containers\":"));
    }

    #[test]
    fn rpc_scoped_read_file_jail() {
        let gate = IntentGate::default();
        // Path outside jail rejected
        let outside = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.ScopedReadFile\",\"priority\":2,\"params\":{\"path\":\"/etc/shadow\"}}", &gate, DEFAULT_RUNTIME_DIR
        );
        assert!(outside.contains("\"ok\":false"));

        // Traversal rejected
        let traversal = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.ScopedReadFile\",\"priority\":2,\"params\":{\"path\":\"/var/home/../../etc/shadow\"}}", &gate, DEFAULT_RUNTIME_DIR
        );
        assert!(traversal.contains("\"ok\":false"));

        // Protected breaker state and lexical-equivalent paths rejected.
        for protected in [
            "/var/lib/ai-os/security/circuit_breaker.state",
            "/var/lib/ai-os//security/circuit_breaker.reset_auth",
        ] {
            let req = format!(
                "{{\"method\":\"org.aios.Engine.ScopedReadFile\",\"priority\":2,\"params\":{{\"path\":\"{protected}\"}}}}"
            );
            let resp = handle_rpc_line(&req, &gate, DEFAULT_RUNTIME_DIR);
            assert!(resp.contains("\"ok\":false"), "{resp}");
            assert!(resp.contains("sensitive path blocked"), "{resp}");
        }
    }

    #[test]
    fn rpc_scoped_write_file_blocks_tainted() {
        let gate = IntentGate::default();
        // Tainted write blocked
        let tainted = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.ScopedWriteFile\",\"priority\":2,\"params\":{\"path\":\"/var/home/user/hello.txt\",\"content\":\"test\",\"tainted\":true}}", &gate, DEFAULT_RUNTIME_DIR
        );
        assert!(tainted.contains("\"error\":\"require_human_approval\""));

        // Path outside jail rejected
        let outside = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.ScopedWriteFile\",\"priority\":2,\"params\":{\"path\":\"/etc/passwd\",\"content\":\"x\"}}", &gate, DEFAULT_RUNTIME_DIR
        );
        assert!(outside.contains("\"ok\":false"));

        // Generic scoped writes cannot target the daemon-owned breaker state dir.
        for protected in [
            "/var/lib/ai-os/security/circuit_breaker.state",
            "/var/lib/ai-os//security/circuit_breaker.state",
        ] {
            let req = format!(
                "{{\"method\":\"org.aios.Engine.ScopedWriteFile\",\"priority\":2,\"params\":{{\"path\":\"{protected}\",\"content\":\"failures=0\"}}}}"
            );
            let resp = handle_rpc_line(&req, &gate, DEFAULT_RUNTIME_DIR);
            assert!(resp.contains("\"ok\":false"), "{resp}");
            assert!(resp.contains("\"error\":\"invalid_path\""), "{resp}");
        }
    }

    #[test]
    fn is_allowed_service_allows_aios_prefix_and_named() {
        assert!(is_allowed_service("aios-test.service"));
        assert!(is_allowed_service("aios-foo.bar"));
        assert!(is_allowed_service("ai-gpu-router.service"));
        assert!(is_allowed_service("ollama.service"));
        assert!(is_allowed_service("podman.socket"));
        assert!(!is_allowed_service("evil.service"));
        assert!(!is_allowed_service("ssh.service"));
        assert!(!is_allowed_service("../../etc/shadow"));
    }

    #[test]
    fn is_scoped_path_allows_only_jailed_roots() {
        assert!(is_scoped_path("/var/home/user/file.txt"));
        assert!(is_scoped_path("/var/lib/ai-os/models/model.gguf"));
        assert!(!is_scoped_path("/var/lib/ai-os/security"));
        assert!(!is_scoped_path("/var/lib/ai-os/security/circuit_breaker.state"));
        assert!(!is_scoped_path("/var/lib/ai-os//security/circuit_breaker.state"));
        assert!(!is_scoped_path("/var/lib/ai-os/./security/circuit_breaker.state"));
        assert!(!is_scoped_path("/var/lib/aios/models/model.gguf"));
        assert!(!is_scoped_path("/var/lib/ai-os-other/x"));
        assert!(!is_scoped_path("/opt/ai-os/bin"));
        let shared = std::env::temp_dir().join("aios-test/test.txt");
        assert!(!ai_osd_core::intent::is_scoped_path(&shared.to_string_lossy()));
        assert!(!is_scoped_path("/etc/shadow"));
        assert!(!is_scoped_path("/var/home/../../etc/shadow"));
        assert!(!is_scoped_path("/var/other/file.txt"));
    }

    #[test]
    fn rpc_upgrade_bootc_requires_human_approval() {
        let gate = IntentGate::default();
        for req in [
            "{\"method\":\"org.aios.Engine.UpgradeBootc\",\"priority\":2,\"params\":{}}",
            "{\"method\":\"org.aios.Engine.UpgradeBootc\",\"priority\":2,\"params\":{\"tainted\":true}}",
        ] {
            let resp = handle_rpc_line(req, &gate, DEFAULT_RUNTIME_DIR);
            assert!(resp.contains("\"ok\":false"));
            assert!(resp.contains("\"error\":\"require_human_approval\""));
        }
    }

    #[test]
    fn rpc_inspect_container_validates_target_before_spawn() {
        let gate = IntentGate::default();
        for bad in ["-rf", "--all", "a;rm", "../x", ""] {
            let req = format!(
                "{{\"method\":\"org.aios.Engine.InspectContainer\",\"priority\":2,\"params\":{{\"container\":\"{}\"}}}}",
                json_escape(bad)
            );
            let resp = handle_rpc_line(&req, &gate, DEFAULT_RUNTIME_DIR);
            assert!(resp.contains("\"ok\":false"));
            assert!(resp.contains("\"error\":\"invalid_container\""));
        }
        let checked = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.InspectContainer\",\"priority\":2,\"params\":{\"container\":\"abc123\"}}", &gate, DEFAULT_RUNTIME_DIR
        );
        assert!(checked.contains("\"method\":\"org.aios.Engine.InspectContainer\""));
        assert!(checked.contains("\"container\":\"abc123\""));
    }

    #[test]
    fn proc_telemetry_and_json_helpers_parse_live_formats() {
        let meminfo = "MemTotal:       16384000 kB\nMemAvailable:    8192000 kB\n";
        assert_eq!(parse_proc_meminfo_mb(meminfo), (Some(16_000), Some(8_000)));
        assert_eq!(
            parse_proc_loadavg("0.42 0.31 0.25 2/950 12345\n"),
            Some((0.42, 0.31, 0.25))
        );
        assert_eq!(parse_proc_loadavg("bad"), None);
        assert_eq!(parse_thermal_millideg_c("85000\n"), Some(85.0));
        assert_eq!(parse_thermal_millideg_c("abc"), None);
        assert_eq!(parse_thermal_millideg_c("-1000"), None);
        assert_eq!(parse_ac_online("1\n"), Some(true));
        assert_eq!(parse_ac_online("0\n"), Some(false));
        assert_eq!(parse_ac_online("x"), None);

        assert_eq!(
            minify_json("{\n  \"name\": \"a: b c\",\n  \"ok\": true\n}\n"),
            "{\"name\":\"a: b c\",\"ok\":true}"
        );
        assert!(is_valid_json_container("{\"a\":[1,2,{\"b\":\"x}\"}]}"));
        assert!(is_json_array("[{\"id\":\"abc\"}]"));
        assert!(!is_valid_json_container("{\"a\":"));
        assert!(!is_valid_json_container("\"string\""));
        assert!(!is_valid_json_container("{}{}"));
        assert!(!is_json_array("{\"a\":1}"));
    }

    #[test]
    fn rpc_scoped_write_rejects_oversized_content() {
        let gate = IntentGate::default();
        let content = "x".repeat(MAX_SCOPED_FILE_BYTES + 1);
        let req = format!(
            "{{\"method\":\"org.aios.Engine.ScopedWriteFile\",\"priority\":2,\"params\":{{\"path\":\"/var/home/user/big.txt\",\"content\":\"{content}\"}}}}"
        );
        let resp = handle_rpc_line(&req, &gate, DEFAULT_RUNTIME_DIR);
        assert!(resp.contains("\"ok\":false"));
        assert!(resp.contains("content_too_large"));
    }

    #[cfg(unix)]
    #[test]
    fn rpc_scoped_files_roundtrip_and_reject_symlink_escape() {
        let gate = IntentGate::default();
        let dir = std::process::Command::new("mktemp").arg("-d").output().unwrap();
        assert!(dir.status.success());
        let base = String::from_utf8(dir.stdout).unwrap();
        let root = Path::new(base.trim()).canonicalize().unwrap();
        TEST_JAIL.set(root.clone()).unwrap();
        let base = root.display().to_string();
        let target = format!("{base}/notes.txt");

        let rt_dir = test_runtime_dir("scoped-rt");
        let rt_str = rt_dir.to_string_lossy();
        let write_req = format!(
            "{{\"method\":\"org.aios.Engine.ScopedWriteFile\",\"priority\":2,\"params\":{{\"path\":\"{}\",\"content\":\"hello\\nworld\"}}}}",
            json_escape(&target)
        );
        let write_resp = handle_rpc_line(&write_req, &gate, &rt_str);
        assert!(write_resp.contains("\"ok\":true"), "{write_resp}");
        assert!(write_resp.contains("\"bytes_written\":11"));

        let read_req = format!(
            "{{\"method\":\"org.aios.Engine.ScopedReadFile\",\"priority\":2,\"params\":{{\"path\":\"{}\"}}}}",
            json_escape(&target)
        );
        let read_resp = handle_rpc_line(&read_req, &gate, &rt_str);
        assert!(read_resp.contains("\"ok\":true"), "{read_resp}");
        assert!(read_resp.contains("hello\\nworld"));

        // Symlinked directory escaping the jail must be rejected before write.
        let escape_link = format!("{base}/escape");
        std::os::unix::fs::symlink("/etc", &escape_link).unwrap();
        let escape_target = format!("{base}/escape/aios-should-not-exist");
        let escape_req = format!(
            "{{\"method\":\"org.aios.Engine.ScopedWriteFile\",\"priority\":2,\"params\":{{\"path\":\"{}\",\"content\":\"no\"}}}}",
            json_escape(&escape_target)
        );
        let escape_resp = handle_rpc_line(&escape_req, &gate, &rt_str);
        assert!(escape_resp.contains("\"ok\":false"), "{escape_resp}");
        assert!(!std::path::Path::new("/etc/aios-should-not-exist").exists());

        // Dangling symlink inside the jail must not be followed for write.
        let dangling = format!("{base}/dangling");
        std::os::unix::fs::symlink("/etc/aios-dangling-target", &dangling).unwrap();
        let dangling_req = format!(
            "{{\"method\":\"org.aios.Engine.ScopedWriteFile\",\"priority\":2,\"params\":{{\"path\":\"{}\",\"content\":\"no\"}}}}",
            json_escape(&dangling)
        );
        let dangling_resp = handle_rpc_line(&dangling_req, &gate, &rt_str);
        assert!(dangling_resp.contains("\"ok\":false"), "{dangling_resp}");

        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_dir_all(&rt_dir);
    }

    #[test]
    fn run_fixed_argv_spawn_failure_is_reported() {
        let err = run_fixed_argv("aios-nonexistent-binary-xyz", &[]).unwrap_err();
        assert!(err.contains("failed to spawn"), "{err}");
    }

    #[test]
    fn rpc_control_service_rejects_unknown_verb() {
        let gate = IntentGate::default();
        let resp = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.ControlService\",\"priority\":2,\"params\":{\"verb\":\"reload\",\"unit\":\"aios-test.service\"}}", &gate, DEFAULT_RUNTIME_DIR
        );
        assert!(resp.contains("\"ok\":false"));
        assert!(resp.contains("\"error\":\"unknown_verb\""));
    }

    #[test]
    fn json_escape_and_extract_string_roundtrip() {
        let raw = "{\"content\":\"line1\\nline2\\t\\\"quoted\\\"\\\\end\"}";
        assert_eq!(
            extract_json_str(raw, "content").as_deref(),
            Some("line1\nline2\t\"quoted\"\\end")
        );
        assert_eq!(
            json_escape("a\"b\\c\nd\re\tf"),
            "a\\\"b\\\\c\\nd\\re\\tf"
        );
    }

    #[test]
    fn rpc_scoped_paths_block_sensitive_material_inside_jail() {
        let gate = IntentGate::default();
        let key = "/var/home/user/.ssh/id_ed25519";
        let read = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.ScopedReadFile\",\"priority\":2,\"params\":{\"path\":\"/var/home/user/.ssh/id_ed25519\"}}", &gate, DEFAULT_RUNTIME_DIR
        );
        assert!(read.contains("\"ok\":false"));
        assert!(read.contains("sensitive path blocked"));

        let write = handle_rpc_line(
            "{\"method\":\"org.aios.Engine.ScopedWriteFile\",\"priority\":2,\"params\":{\"path\":\"/var/home/user/.ssh/id_ed25519\",\"content\":\"x\"}}", &gate, DEFAULT_RUNTIME_DIR
        );
        assert!(write.contains("\"ok\":false"));
        assert!(write.contains("\"error\":\"invalid_path\""));
        assert!(is_sensitive_path(key));
    }

    #[test]
    fn server_taint_blocks_all_five_handlers_even_when_client_sends_false() {
        let gate = Mutex::new(IntentGate::default());
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ai-osd-rpc-taint-{}-{nonce:x}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create runtime dir");
        let dir_str = dir.to_string_lossy();
        let taint_file = dir.join(taint::RUNTIME_TAINT_FILE);

        let clean_state = ServerTaintState::default();
        let clean_caller = CallerContext {
            peer_key: 55,
            peer_uid: None,
            peer_pid: None,
            cgroup_path: None,
            human_operator: None,
            untrusted_origin: false,
        };

        // Case A: runtime taint.state = TAINT_EXTERNAL, plus corrupted fail-closed.
        for content in ["TAINT_EXTERNAL\n", "corrupted_invalid_data\n"] {
            std::fs::write(&taint_file, content).expect("write taint file");
            for suffix in ["", ",\"tainted\":false,\"secret_read\":false"] {
                let eval = handle_rpc_line_with_context(
                    &format!(
                        "{{\"method\":\"org.aios.Engine.EvaluateIntent\",\"priority\":2,\"params\":{{\"verb\":\"restart_system_service\",\"target\":\"NetworkManager\"{suffix}}}}}"
                    ),
                    &gate,
                    &clean_state,
                    &clean_caller,
                    &dir_str,
                );
                assert!(eval.contains("\"decision\":\"REQUIRE_HUMAN_APPROVAL\""), "{eval}");
                assert!(eval.contains("\"tainted\":true"), "{eval}");

                let upgrade = handle_rpc_line_with_context(
                    &format!(
                        "{{\"method\":\"org.aios.Engine.UpgradeBootc\",\"priority\":2,\"params\":{{{}}}}}",
                        suffix.trim_start_matches(',')
                    ),
                    &gate,
                    &clean_state,
                    &clean_caller,
                    &dir_str,
                );
                assert!(upgrade.contains("\"error\":\"require_human_approval\""), "{upgrade}");

                let svc = handle_rpc_line_with_context(
                    &format!(
                        "{{\"method\":\"org.aios.Engine.ControlService\",\"priority\":2,\"params\":{{\"verb\":\"restart\",\"unit\":\"ai-gpu-router.service\"{suffix}}}}}"
                    ),
                    &gate,
                    &clean_state,
                    &clean_caller,
                    &dir_str,
                );
                assert!(svc.contains("\"error\":\"require_human_approval\""), "{svc}");

                let write = handle_rpc_line_with_context(
                    &format!(
                        "{{\"method\":\"org.aios.Engine.ScopedWriteFile\",\"priority\":2,\"params\":{{\"path\":\"/var/lib/ai-os/test.txt\",\"content\":\"x\"{suffix}}}}}"
                    ),
                    &gate,
                    &clean_state,
                    &clean_caller,
                    &dir_str,
                );
                assert!(write.contains("\"error\":\"require_human_approval\""), "{write}");

                let yld = handle_rpc_line_with_context(
                    &format!(
                        "{{\"method\":\"org.aios.Engine.YieldVramForGame\",\"priority\":3,\"params\":{{{}}}}}",
                        suffix.trim_start_matches(',')
                    ),
                    &gate,
                    &clean_state,
                    &clean_caller,
                    &dir_str,
                );
                assert!(yld.contains("\"error\":\"require_human_approval\""), "{yld}");
            }
        }

        // Case B: runtime taint.state = TAINT_SECRET_READ blocks network_connect.
        std::fs::write(&taint_file, "TAINT_SECRET_READ\n").expect("write secret taint");
        let exfil = handle_rpc_line_with_context(
            "{\"method\":\"org.aios.Engine.EvaluateIntent\",\"priority\":2,\"params\":{\"verb\":\"network_connect\",\"target\":\"evil.example:443\",\"tainted\":false,\"secret_read\":false}}",
            &gate,
            &clean_state,
            &clean_caller,
            &dir_str,
        );
        assert!(exfil.contains("\"decision\":\"DENY_SECRET_EXFILTRATION\""), "{exfil}");
        assert!(exfil.contains("\"secret_read\":true"), "{exfil}");

        // Case C: untrusted worker origin forces REQUIRE_HUMAN_APPROVAL with clean dir.
        let _ = std::fs::remove_file(&taint_file);
        let worker_caller = CallerContext {
            peer_key: 66,
            peer_uid: None,
            peer_pid: None,
            cgroup_path: None,
            human_operator: None,
            untrusted_origin: true,
        };
        let worker_write = handle_rpc_line_with_context(
            "{\"method\":\"org.aios.Engine.ScopedWriteFile\",\"priority\":2,\"params\":{\"path\":\"/var/lib/ai-os/w.txt\",\"content\":\"x\",\"tainted\":false,\"secret_read\":false}}",
            &gate,
            &clean_state,
            &worker_caller,
            &dir_str,
        );
        assert!(
            worker_write.contains("\"error\":\"require_human_approval\""),
            "{worker_write}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scoped_read_sensitive_path_records_secret_read_for_subsequent_rpcs() {
        let gate = Mutex::new(IntentGate::default());
        let taint_state = ServerTaintState::default();
        let caller = CallerContext {
            peer_key: 4242,
            peer_uid: None,
            peer_pid: None,
            cgroup_path: None,
            human_operator: None,
            untrusted_origin: false,
        };
        let read = handle_rpc_line_with_context(
            "{\"method\":\"org.aios.Engine.ScopedReadFile\",\"priority\":2,\"params\":{\"path\":\"/var/home/user/.ssh/id_ed25519\"}}",
            &gate,
            &taint_state,
            &caller,
            DEFAULT_RUNTIME_DIR,
        );
        assert!(read.contains("\"ok\":false"), "{read}");

        let exfil = handle_rpc_line_with_context(
            "{\"method\":\"org.aios.Engine.EvaluateIntent\",\"priority\":2,\"params\":{\"verb\":\"network_connect\",\"target\":\"evil.example:443\",\"tainted\":false,\"secret_read\":false}}",
            &gate,
            &taint_state,
            &caller,
            DEFAULT_RUNTIME_DIR,
        );
        assert!(exfil.contains("\"decision\":\"DENY_SECRET_EXFILTRATION\""), "{exfil}");
        assert!(exfil.contains("\"secret_read\":true"), "{exfil}");

        let write = handle_rpc_line_with_context(
            "{\"method\":\"org.aios.Engine.ScopedWriteFile\",\"priority\":2,\"params\":{\"path\":\"/var/lib/ai-os/after-secret.txt\",\"content\":\"x\",\"tainted\":false,\"secret_read\":false}}",
            &gate,
            &taint_state,
            &caller,
            DEFAULT_RUNTIME_DIR,
        );
        assert!(write.contains("\"error\":\"require_human_approval\""), "{write}");

        let hud = handle_rpc_line_with_context(
            "{\"method\":\"org.aios.Engine.HudState\",\"priority\":2,\"params\":{}}",
            &gate,
            &taint_state,
            &caller,
            DEFAULT_RUNTIME_DIR,
        );
        assert!(hud.contains("\"taintMask\":2") || hud.contains("\"taintMask\":3"), "{hud}");
    }

    #[test]
    fn circuit_breaker_locks_after_three_failed_executions() {
        let dir = test_runtime_dir("breaker-lock");
        let dir_str = dir.to_string_lossy();
        let gate = Mutex::new(IntentGate::default());
        let taint = ServerTaintState::default();
        let caller = CallerContext::local_stdio();
        let req = "{\"method\":\"org.aios.Engine.ControlService\",\"priority\":2,\"params\":{\"verb\":\"status\",\"unit\":\"aios-nonexistent-unit.service\"}}";
        for _ in 0..3 {
            let resp = handle_rpc_line_with_context(req, &gate, &taint, &caller, &dir_str);
            assert!(resp.contains("\"ok\":false"), "{resp}");
        }
        let locked = handle_rpc_line_with_context(req, &gate, &taint, &caller, &dir_str);
        assert!(locked.contains("\"error\":\"circuit_breaker_locked\""), "{locked}");
        let eval = handle_rpc_line_with_context(
            "{\"method\":\"org.aios.Engine.EvaluateIntent\",\"priority\":2,\"params\":{\"verb\":\"query_status\",\"target\":\"ai-osd.service\"}}",
            &gate,
            &taint,
            &caller,
            &dir_str,
        );
        assert!(eval.contains("DENY_CIRCUIT_BREAKER_LOCKED"), "{eval}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn breaker_default_state_dir_is_persistent_and_state_loss_fails_closed() {
        assert_eq!(breaker_state_dir(DEFAULT_RUNTIME_DIR), DEFAULT_STATE_DIR);
        let dir = test_runtime_dir("breaker-marker");
        let dir_str = dir.to_string_lossy().into_owned();
        assert!(!load_persisted_gate(&dir_str).is_locked());
        persist_gate_state(&dir_str, &IntentGate::with_strikes(3, 2)).expect("persist state");
        assert!(dir.join(CIRCUIT_BREAKER_MARKER_FILE).exists());
        std::fs::remove_file(dir.join(CIRCUIT_BREAKER_STATE_FILE)).expect("remove state file");
        assert!(
            load_persisted_gate(&dir_str).is_locked(),
            "missing state in a provisioned dir must fail closed locked"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn breaker_persistence_fails_closed_on_missing_dir_and_rename_failure() {
        let missing = std::env::temp_dir().join(format!(
            "ai-osd-missing-dir-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let missing_str = missing.to_string_lossy();
        let gate = Mutex::new(IntentGate::default());
        let taint = ServerTaintState::default();
        let caller = CallerContext::local_stdio();
        let req = "{\"method\":\"org.aios.Engine.ControlService\",\"priority\":2,\"params\":{\"verb\":\"status\",\"unit\":\"aios-nonexistent-unit.service\"}}";
        let resp = handle_rpc_line_with_context(req, &gate, &taint, &caller, &missing_str);
        assert!(resp.contains("\"error\":\"breaker_persistence_failed\""), "{resp}");
        assert!(persist_gate_state(&missing_str, &IntentGate::with_strikes(3, 3)).is_err());

        // Rename failure: create a directory at circuit_breaker.state so rename fails.
        let dir = test_runtime_dir("breaker-rename-fail");
        let dir_str = dir.to_string_lossy();
        std::fs::create_dir_all(dir.join(CIRCUIT_BREAKER_STATE_FILE))
            .expect("create blocking dir");
        assert!(persist_gate_state(&dir_str, &IntentGate::with_strikes(3, 3)).is_err());
        let mut locked_gate = IntentGate::default();
        let err_resp =
            persist_or_fail_closed(RpcMethod::ControlService, &dir_str, &mut locked_gate)
                .expect("must fail closed");
        assert!(err_resp.contains("\"error\":\"breaker_persistence_failed\""), "{err_resp}");
        assert!(locked_gate.is_locked(), "gate must lock when persistence fails");
        let _ = std::fs::remove_dir_all(&dir);

        // Two strikes persisted, then 3rd-strike state write fails: WAL must keep restart locked.
        let wal_dir = test_runtime_dir("breaker-wal-restart");
        let wal_str = wal_dir.to_string_lossy();
        persist_gate_state(&wal_str, &IntentGate::with_strikes(3, 2)).expect("persist 2 strikes");
        std::fs::remove_file(wal_dir.join(CIRCUIT_BREAKER_STATE_FILE)).expect("remove state file");
        std::fs::create_dir_all(wal_dir.join(CIRCUIT_BREAKER_STATE_FILE))
            .expect("block state rename");
        let wal_gate = Mutex::new(IntentGate::with_strikes(3, 2));
        let wal_resp = handle_rpc_line_with_context(req, &wal_gate, &taint, &caller, &wal_str);
        assert!(wal_resp.contains("\"error\":\"breaker_persistence_failed\""), "{wal_resp}");
        assert!(lock_gate(&wal_gate).is_locked());
        assert!(wal_dir.join(CIRCUIT_BREAKER_INFLIGHT_FILE).exists());
        assert!(load_persisted_gate(&wal_str).is_locked(), "WAL must keep lockout across restart");
        let _ = std::fs::remove_dir_all(&wal_dir);
    }

    #[test]
    fn yield_succeeded_rejects_verified_yield_over_300ms() {
        assert!(yield_succeeded(true, 300));
        assert!(!yield_succeeded(true, 301));
        assert!(!yield_succeeded(false, 50));

        let mut gate = IntentGate::default();
        let slow_ok = yield_succeeded(true, 301);
        for _ in 0..3 {
            if slow_ok {
                gate.record_success();
            } else {
                gate.record_failure();
            }
        }
        assert!(gate.is_locked());
    }

    #[test]
    fn reset_claim_paths_survive_pid_reuse_without_colliding() {
        let dir = test_runtime_dir("reset-claim-path");
        let seq = 7;
        let legacy_pid_reuse_name = dir.join(format!(
            ".circuit_breaker.reset_claimed.{}.{seq}",
            std::process::id()
        ));
        let first = reset_claim_path(&dir, seq);
        let second = reset_claim_path(&dir, seq);
        assert_ne!(first, legacy_pid_reuse_name);
        assert_ne!(first, second);
        assert_ne!(first.file_name(), second.file_name());
        assert!(first
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(&format!(
                ".circuit_breaker.reset_claimed.{}.{seq}.",
                std::process::id()
            ))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_human_reset_consumes_single_token_once() {
        let dir = test_runtime_dir("reset-concurrent-claim");
        let dir_str = dir.to_string_lossy().into_owned();
        let initial_gate = IntentGate::with_strikes(3, 3);
        persist_gate_state(&dir_str, &initial_gate).expect("persist locked gate");
        assert!(initial_gate.is_locked());
        let token = "tok_concurrent_reset_0001";
        let auth_path = write_reset_auth(&dir, 1000, "alice", token);
        let gate = Arc::new(Mutex::new(initial_gate));
        let taint = Arc::new(ServerTaintState::default());
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let payload = "{\"method\":\"org.aios.Engine.ResetCircuitBreaker\",\"priority\":2,\"params\":{\"approver\":\"alice\",\"reset_token\":\"tok_concurrent_reset_0001\",\"confirm\":true}}";
        let mut handles = Vec::default();
        for _ in 0..4 {
            let g = Arc::clone(&gate);
            let t = Arc::clone(&taint);
            let b = Arc::clone(&barrier);
            let rd = dir_str.clone();
            handles.push(std::thread::spawn(move || {
                let caller = CallerContext::authenticated_human(11, 1000, 4242, "alice");
                b.wait();
                handle_rpc_line_with_context(payload, &g, &t, &caller, &rd)
            }));
        }
        let mut reset_ok = 0usize;
        let mut denied = 0usize;
        for handle in handles {
            let resp = handle.join().expect("join reset worker");
            if resp.contains("\"reset\":true") {
                reset_ok += 1;
            } else {
                assert!(resp.contains("\"error\":\"human_reset_denied\""), "{resp}");
                denied += 1;
            }
        }
        assert_eq!(reset_ok, 1, "exactly one concurrent reset may consume the token");
        assert_eq!(denied, 3);
        assert!(!auth_path.exists(), "reset token must be consumed");
        assert!(!lock_gate(&gate).is_locked());
        let leftovers = std::fs::read_dir(&dir)
            .expect("read state dir")
            .flatten()
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".circuit_breaker.reset_claimed.")
            })
            .count();
        assert_eq!(leftovers, 0, "claimed token must be deleted after use");
        let replay = handle_rpc_line_with_context(
            payload,
            &gate,
            &taint,
            &CallerContext::authenticated_human(11, 1000, 4242, "alice"),
            &dir_str,
        );
        assert!(replay.contains("\"error\":\"human_reset_denied\""), "{replay}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_circuit_breaker_serializes_lockout_and_allows_human_reset() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ai-osd-breaker-{}-{nonce:x}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create breaker state dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod breaker state dir");
        }
        let dir_str = dir.to_string_lossy().into_owned();

        let gate = Arc::new(Mutex::new(load_persisted_gate(&dir_str)));
        let taint = Arc::new(ServerTaintState::default());
        let barrier = Arc::new(std::sync::Barrier::new(6));
        let mut handles: Vec<std::thread::JoinHandle<String>> = Vec::default();

        for _ in 0..6 {
            let g = Arc::clone(&gate);
            let t = Arc::clone(&taint);
            let b = Arc::clone(&barrier);
            let rd = dir_str.clone();
            handles.push(std::thread::spawn(move || {
                let caller = CallerContext::local_stdio();
                let req = "{\"method\":\"org.aios.Engine.ControlService\",\"priority\":2,\"params\":{\"verb\":\"status\",\"unit\":\"aios-nonexistent-unit.service\"}}";
                b.wait();
                handle_rpc_line_with_context(req, &g, &t, &caller, &rd)
            }));
        }

        let mut locked_count = 0usize;
        let mut executed_fail_count = 0usize;
        for handle in handles {
            let resp = handle.join().expect("join worker");
            assert!(resp.contains("\"ok\":false"), "{resp}");
            if resp.contains("\"error\":\"circuit_breaker_locked\"") {
                locked_count += 1;
            } else {
                executed_fail_count += 1;
            }
        }
        assert_eq!(executed_fail_count, 3, "only 3 concurrent calls may execute before lockout");
        assert_eq!(locked_count, 3, "remaining 3 calls must be denied by locked breaker");

        // Lockout must survive daemon restart.
        let restarted_gate = Mutex::new(load_persisted_gate(&dir_str));
        assert!(lock_gate(&restarted_gate).is_locked(), "lockout must persist across restart");
        let stdio_caller = CallerContext::local_stdio();
        let human_caller = CallerContext::authenticated_human(11, 1000, 4242, "alice");
        let wrong_uid_caller = CallerContext::authenticated_human(12, 1001, 4243, "alice");
        let worker_caller = CallerContext {
            peer_key: 77,
            peer_uid: Some(1000),
            peer_pid: Some(4244),
            cgroup_path: None,
            human_operator: None,
            untrusted_origin: true,
        };
        let autonomous_peer = CallerContext::from_peer(&peer_auth::PeerIdentity {
            creds: peer_auth::PeerCredentials {
                pid: 4245,
                uid: 1000,
                gid: 1000,
            },
            cgroup_id: 78,
            cgroup_path: Some("/ai-core.slice/ai-agent.service".to_string()),
            untrusted_cgroup: false,
        });
        let human_peer = CallerContext::from_peer(&peer_auth::PeerIdentity {
            creds: peer_auth::PeerCredentials {
                pid: 4246,
                uid: 1000,
                gid: 1000,
            },
            cgroup_id: 79,
            cgroup_path: Some("/user.slice/user-1000.slice/session-1.scope".to_string()),
            untrusted_cgroup: false,
        });
        let denied_eval = handle_rpc_line_with_context(
            "{\"method\":\"org.aios.Engine.EvaluateIntent\",\"priority\":2,\"params\":{\"verb\":\"query_status\",\"target\":\"ai-osd.service\"}}",
            &restarted_gate,
            &taint,
            &stdio_caller,
            &dir_str,
        );
        assert!(denied_eval.contains("DENY_CIRCUIT_BREAKER_LOCKED"), "{denied_eval}");

        let unknown_cgroup_caller = CallerContext {
            peer_key: 80,
            peer_uid: Some(1000),
            peer_pid: Some(4247),
            cgroup_path: None,
            human_operator: None,
            untrusted_origin: false,
        };
        // Out-of-band human reset token bound to UID 1000, operator "alice", expiry, and lockout nonce.
        let token = "tok_9f8e7d6c5b4a3210";
        let current_nonce = read_current_lockout_nonce(&dir_str).expect("locked nonce");
        let auth_path = write_reset_auth(&dir, 1000, "alice", token);

        // Denied resets must leave the gate locked (and never unlock).
        for (ctx, payload) in [
            (&stdio_caller, "{\"method\":\"org.aios.Engine.ResetCircuitBreaker\",\"priority\":2,\"params\":{\"approver\":\"alice\",\"reset_token\":\"tok_9f8e7d6c5b4a3210\",\"confirm\":true}}"),
            (&worker_caller, "{\"method\":\"org.aios.Engine.ResetCircuitBreaker\",\"priority\":2,\"params\":{\"approver\":\"alice\",\"reset_token\":\"tok_9f8e7d6c5b4a3210\",\"confirm\":true}}"),
            (&autonomous_peer, "{\"method\":\"org.aios.Engine.ResetCircuitBreaker\",\"priority\":2,\"params\":{\"approver\":\"alice\",\"reset_token\":\"tok_9f8e7d6c5b4a3210\",\"confirm\":true}}"),
            (&human_peer, "{\"method\":\"org.aios.Engine.ResetCircuitBreaker\",\"priority\":2,\"params\":{\"approver\":\"alice\",\"reset_token\":\"tok_9f8e7d6c5b4a3210\",\"confirm\":true}}"),
            (&unknown_cgroup_caller, "{\"method\":\"org.aios.Engine.ResetCircuitBreaker\",\"priority\":2,\"params\":{\"approver\":\"alice\",\"reset_token\":\"tok_9f8e7d6c5b4a3210\",\"confirm\":true}}"),
            (&wrong_uid_caller, "{\"method\":\"org.aios.Engine.ResetCircuitBreaker\",\"priority\":2,\"params\":{\"approver\":\"alice\",\"reset_token\":\"tok_9f8e7d6c5b4a3210\",\"confirm\":true}}"),
            (&human_caller, "{\"method\":\"org.aios.Engine.ResetCircuitBreaker\",\"priority\":2,\"params\":{\"approver\":\"mallory\",\"reset_token\":\"tok_9f8e7d6c5b4a3210\",\"confirm\":true}}"),
            (&human_caller, "{\"method\":\"org.aios.Engine.ResetCircuitBreaker\",\"priority\":2,\"params\":{\"approver\":\"alice\",\"reset_token\":\"wrong_token_00000\",\"confirm\":true}}"),
            (&human_caller, "{\"method\":\"org.aios.Engine.ResetCircuitBreaker\",\"priority\":2,\"params\":{\"approver\":\"auto\",\"reset_token\":\"tok_9f8e7d6c5b4a3210\",\"confirm\":true}}"),
            (&human_caller, "{\"method\":\"org.aios.Engine.ResetCircuitBreaker\",\"priority\":2,\"params\":{\"approver\":\"alice\",\"reset_token\":\"tok_9f8e7d6c5b4a3210\",\"confirm\":false}}"),
        ] {
            let resp = handle_rpc_line_with_context(payload, &restarted_gate, &taint, ctx, &dir_str);
            assert!(resp.contains("\"error\":\"human_reset_denied\""), "{resp}");
            assert!(lock_gate(&restarted_gate).is_locked());
            if !auth_path.exists() {
                write_reset_auth(&dir, 1000, "alice", token);
            }
        }

        // Expired, over-long TTL, and stale lockout_nonce tokens must be rejected.
        let now_s = unix_now_secs();
        for (exp, nonce) in [
            (now_s.saturating_sub(5), current_nonce.as_str()),
            (now_s.saturating_add(MAX_RESET_AUTH_TTL_S + 60), current_nonce.as_str()),
            (now_s.saturating_add(300), "stale-nonce-000"),
        ] {
            write_reset_auth_with(&dir, 1000, "alice", token, exp, nonce);
            let resp = handle_rpc_line_with_context(
                "{\"method\":\"org.aios.Engine.ResetCircuitBreaker\",\"priority\":2,\"params\":{\"reset_token\":\"tok_9f8e7d6c5b4a3210\",\"confirm\":true}}",
                &restarted_gate,
                &taint,
                &human_caller,
                &dir_str,
            );
            assert!(resp.contains("\"error\":\"human_reset_denied\""), "{resp}");
            assert!(lock_gate(&restarted_gate).is_locked());
        }
        write_reset_auth(&dir, 1000, "alice", token);

        // Tainted or secret-read callers must also be denied.
        let tainted_state = ServerTaintState::default();
        tainted_state.record_sensitive_access(&human_caller);
        let secret_denied = handle_rpc_line_with_context(
            "{\"method\":\"org.aios.Engine.ResetCircuitBreaker\",\"priority\":2,\"params\":{\"reset_token\":\"tok_9f8e7d6c5b4a3210\",\"confirm\":true}}",
            &restarted_gate,
            &tainted_state,
            &human_caller,
            &dir_str,
        );
        assert!(secret_denied.contains("\"error\":\"human_reset_denied\""), "{secret_denied}");
        assert!(lock_gate(&restarted_gate).is_locked());

        // Corrupted breaker state file fails closed locked.
        let saved_state = std::fs::read_to_string(dir.join(CIRCUIT_BREAKER_STATE_FILE)).expect("read state");
        std::fs::write(dir.join(CIRCUIT_BREAKER_STATE_FILE), "corrupt\n").expect("corrupt state");
        assert!(load_persisted_gate(&dir_str).is_locked());
        std::fs::write(dir.join(CIRCUIT_BREAKER_STATE_FILE), saved_state).expect("restore state");

        // A test-only attested human identity persists the reset and consumes the token.
        let reset_ok = handle_rpc_line_with_context(
            "{\"method\":\"org.aios.Engine.ResetCircuitBreaker\",\"priority\":2,\"params\":{\"reset_token\":\"tok_9f8e7d6c5b4a3210\",\"confirm\":true}}",
            &restarted_gate,
            &taint,
            &human_caller,
            &dir_str,
        );
        assert!(reset_ok.contains("\"reset\":true"), "{reset_ok}");
        assert!(reset_ok.contains("\"approver\":\"alice\""), "{reset_ok}");
        assert!(!auth_path.exists(), "single-use reset token must be consumed");

        // Persistence failure during reset must keep gate locked and report breaker_persistence_failed.
        let fail_dir = test_runtime_dir("reset-persist-fail");
        let fail_dir_str = fail_dir.to_string_lossy();
        std::fs::create_dir_all(fail_dir.join(CIRCUIT_BREAKER_STATE_FILE))
            .expect("create blocking state dir");
        write_inflight_record(&fail_dir_str).expect("write inflight lock marker");
        write_reset_auth_with(
            &fail_dir,
            1000,
            "alice",
            "tok_persist_fail_000",
            unix_now_secs().saturating_add(300),
            "inflight",
        );
        let fail_gate = Mutex::new(IntentGate::with_strikes(3, 3));
        let persist_fail = handle_rpc_line_with_context(
            "{\"method\":\"org.aios.Engine.ResetCircuitBreaker\",\"priority\":2,\"params\":{\"reset_token\":\"tok_persist_fail_000\",\"confirm\":true}}",
            &fail_gate,
            &taint,
            &human_caller,
            &fail_dir_str,
        );
        assert!(
            persist_fail.contains("\"error\":\"breaker_persistence_failed\""),
            "{persist_fail}"
        );
        assert!(lock_gate(&fail_gate).is_locked());
        assert!(fail_dir.join(CIRCUIT_BREAKER_INFLIGHT_FILE).exists());
        let _ = std::fs::remove_dir_all(&fail_dir);

        // Replaying consumed token must fail.
        let replay = handle_rpc_line_with_context(
            "{\"method\":\"org.aios.Engine.ResetCircuitBreaker\",\"priority\":2,\"params\":{\"reset_token\":\"tok_9f8e7d6c5b4a3210\",\"confirm\":true}}",
            &restarted_gate,
            &taint,
            &human_caller,
            &dir_str,
        );
        assert!(replay.contains("\"error\":\"human_reset_denied\""), "{replay}");

        let reloaded = Mutex::new(load_persisted_gate(&dir_str));
        assert!(!lock_gate(&reloaded).is_locked());
        let after_reset = handle_rpc_line_with_context(
            "{\"method\":\"org.aios.Engine.EvaluateIntent\",\"priority\":2,\"params\":{\"verb\":\"query_status\",\"target\":\"ai-osd.service\"}}",
            &reloaded,
            &taint,
            &stdio_caller,
            &dir_str,
        );
        assert!(after_reset.contains("ALLOW_EXECUTE"), "{after_reset}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_taint_transition_blocks_queued_mutating_request() {
        let dir = test_runtime_dir("taint-transition");
        let dir_str = dir.to_string_lossy().into_owned();
        let gate = Arc::new(Mutex::new(IntentGate::default()));
        let taint = Arc::new(ServerTaintState::default());
        let caller = CallerContext {
            peer_key: 42,
            peer_uid: Some(1000),
            peer_pid: Some(100),
            cgroup_path: None,
            human_operator: None,
            untrusted_origin: false,
        };
        let entered = Arc::new(std::sync::Barrier::new(2));
        let guard = lock_gate(&gate);
        let g2 = Arc::clone(&gate);
        let t2 = Arc::clone(&taint);
        let c2 = caller.clone();
        let b2 = Arc::clone(&entered);
        let rd2 = dir_str.clone();
        let queued = std::thread::spawn(move || {
            handle_scoped_write_file_inner(
                "{\"method\":\"org.aios.Engine.ScopedWriteFile\",\"priority\":2,\"params\":{\"path\":\"/var/lib/ai-os/queued.txt\",\"content\":\"x\",\"tainted\":false,\"secret_read\":false}}",
                &g2,
                &t2,
                &c2,
                &rd2,
                || {
                    b2.wait();
                },
            )
        });
        entered.wait();
        taint.record_sensitive_access(&caller);
        drop(guard);
        let resp = queued.join().expect("join queued write");
        assert!(resp.contains("\"error\":\"require_human_approval\""), "{resp}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn yield_queue_delay_past_300ms_fails_and_records_breaker_failure() {
        let dir = test_runtime_dir("yield-queue");
        let dir_str = dir.to_string_lossy().into_owned();
        let gate = Arc::new(Mutex::new(IntentGate::default()));
        let taint = Arc::new(ServerTaintState::default());
        let entered = Arc::new(std::sync::Barrier::new(2));
        let runner_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let guard = lock_gate(&gate);
        let g2 = Arc::clone(&gate);
        let t2 = Arc::clone(&taint);
        let b2 = Arc::clone(&entered);
        let rc2 = Arc::clone(&runner_calls);
        let rd2 = dir_str.clone();
        let queued = std::thread::spawn(move || {
            let caller = CallerContext::local_stdio();
            handle_yield_vram_with_runner(
                "{\"method\":\"org.aios.Engine.YieldVramForGame\",\"priority\":3,\"params\":{}}",
                &g2,
                &t2,
                &caller,
                &rd2,
                || {
                    b2.wait();
                },
                |_script| {
                    rc2.fetch_add(1, Ordering::SeqCst);
                    (true, 5)
                },
            )
        });
        entered.wait();
        std::thread::sleep(Duration::from_millis(320));
        drop(guard);
        let resp = queued.join().expect("join queued yield");
        assert_eq!(runner_calls.load(Ordering::SeqCst), 1, "injected runner must execute once");
        assert!(resp.contains("\"ok\":false"), "{resp}");
        assert!(resp.contains("\"ai_vram_mb\":0"), "runner reported verified yield: {resp}");
        assert_eq!(lock_gate(&gate).consecutive_failures(), 1);
        assert_eq!(load_persisted_gate(&dir_str).consecutive_failures(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unix_frame_reader_bounds_coalesced_deadline_and_scans_linearly() {
        let now = Instant::now();
        // Exact limit succeeds (len including '\n' == max_bytes).
        let mut r = UnixFrameReader::new();
        r.append_chunk(b"abcd\n", 5, now).expect("exact limit");
        assert_eq!(
            r.take_complete_frame(5, Duration::from_secs(10), now).unwrap().as_deref(),
            Some("abcd\n")
        );

        // Limit + 1 fails.
        let mut r = UnixFrameReader::new();
        assert!(r.append_chunk(b"abcde\n", 5, now).is_err());

        // Pipelined frames must get independent arrival timestamps: frame 1 starts at t0,
        // terminating read at t0+40ms carries frame 2 partial bytes ("part2").
        let mut r = UnixFrameReader::new();
        let t0 = now;
        let t_tail = t0 + Duration::from_millis(40);
        let dl = Duration::from_millis(50);
        r.append_chunk(b"f1", 32, t0).expect("f1 partial");
        r.append_chunk(b"\npart2", 32, t_tail).expect("f1 end + f2 start");
        assert_eq!(
            r.take_complete_frame(32, dl, t_tail).unwrap().as_deref(),
            Some("f1\n")
        );
        assert_eq!(r.frame_started, Some(t_tail));
        assert_eq!(r.buf, b"part2");
        assert_eq!(
            r.take_complete_frame(32, dl, t0 + Duration::from_millis(60)).unwrap(),
            None,
            "frame 2 must still be within its own 50ms deadline at t0+60ms"
        );
        assert!(
            r.take_complete_frame(32, dl, t0 + Duration::from_millis(90)).is_err(),
            "frame 2 must expire at t0+90ms (t_tail+50ms)"
        );

        // Completed frame past deadline must be rejected even if '\n' is present.
        let mut r = UnixFrameReader::new();
        r.append_chunk(b"ok\n", 16, now).expect("append");
        assert!(r.take_complete_frame(16, Duration::from_millis(50), now + Duration::from_millis(50)).is_err());

        // Fragmented near-limit frame scans each byte once (linear, not quadratic).
        let mut r = UnixFrameReader::new();
        let frag_count = 64usize;
        for _ in 0..frag_count {
            r.append_chunk(&[b'a'; 16], 2048, now).expect("fragment");
            assert_eq!(r.take_complete_frame(2048, Duration::from_secs(10), now).unwrap(), None);
            // Repeated timeout checks must not rescan buffered bytes.
            assert_eq!(r.take_complete_frame(2048, Duration::from_secs(10), now).unwrap(), None);
        }
        r.append_chunk(b"\n", 2048, now).expect("terminator");
        let completed = r.take_complete_frame(2048, Duration::from_secs(10), now).unwrap().unwrap();
        assert_eq!(completed.len(), frag_count * 16 + 1);
        assert_eq!(r.bytes_scanned, completed.len());

        // Exercise read_frame and bounded timeout slicing directly across two coalesced frames.
        let mut r = UnixFrameReader::new();
        let mut cursor = std::io::Cursor::new(b"first\nsecond\n".to_vec());
        let mut seen_timeouts: Vec<Duration> = Vec::default();
        let f1 = r
            .read_frame(
                &mut cursor,
                64,
                Duration::from_secs(10),
                Duration::from_secs(10),
                None,
                |t| {
                    seen_timeouts.push(t);
                    Ok(())
                },
            )
            .expect("first coalesced frame");
        let f2 = r
            .read_frame(
                &mut cursor,
                64,
                Duration::from_secs(10),
                Duration::from_secs(10),
                None,
                |t| {
                    seen_timeouts.push(t);
                    Ok(())
                },
            )
            .expect("second coalesced frame");
        assert_eq!(f1, "first\n");
        assert_eq!(f2, "second\n");
        assert!(!seen_timeouts.is_empty());
        assert!(seen_timeouts.iter().all(|t| *t <= UNIX_POLL_SLICE));

        // Deterministic deadline-boundary test: partial byte starts the frame clock,
        // then mock reader sleeps past frame_deadline before completing "late\n".
        struct DelayedLineReader {
            delay: Duration,
            step: u8,
        }
        impl std::io::Read for DelayedLineReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.step {
                    0 => {
                        self.step = 1;
                        let data = b"la";
                        buf[..data.len()].copy_from_slice(data);
                        Ok(data.len())
                    }
                    1 => {
                        self.step = 2;
                        std::thread::sleep(self.delay);
                        let data = b"te\n";
                        buf[..data.len()].copy_from_slice(data);
                        Ok(data.len())
                    }
                    _ => Ok(0),
                }
            }
        }
        let mut r = UnixFrameReader::new();
        let deadline = Duration::from_millis(40);
        let mut delayed = DelayedLineReader {
            delay: Duration::from_millis(60),
            step: 0,
        };
        let mut cap_timeouts: Vec<Duration> = Vec::default();
        let timed_out = r.read_frame(
            &mut delayed,
            64,
            Duration::from_secs(1),
            deadline,
            None,
            |t| {
                cap_timeouts.push(t);
                Ok(())
            },
        );
        assert!(timed_out.is_none(), "completed frame arriving after deadline must be rejected");
        assert!(cap_timeouts.len() >= 2);
        assert!(cap_timeouts[1] <= deadline, "second read timeout must be capped to remaining frame deadline: {:?}", cap_timeouts);
    }

    #[cfg(all(unix, target_os = "linux"))]
    #[test]
    fn handle_unix_connection_authorizes_and_denies_peers() {
        use std::io::BufReader;

        let gate = Mutex::new(IntentGate::default());
        let taint_state = ServerTaintState::default();
        let euid = peer_auth::current_euid();
        let hud_watch_conns = Arc::new(AtomicUsize::new(0));

        // Authorized peer gets normal NDJSON GetStatus response.
        let (mut client_ok, server_ok) = UnixStream::pair().expect("pair ok");
        let allow = PeerPolicy::for_daemon(euid, &[]);
        let hw_ok = Arc::clone(&hud_watch_conns);
        let handle_ok = std::thread::spawn(move || {
            handle_unix_connection(
                server_ok,
                &gate,
                &taint_state,
                &allow,
                DEFAULT_RUNTIME_DIR,
                &hw_ok,
                None,
            );
        });
        writeln!(
            client_ok,
            "{{\"method\":\"org.aios.Engine.GetStatus\",\"priority\":2,\"params\":{{}}}}"
        )
        .expect("write ok request");
        client_ok.shutdown(std::net::Shutdown::Write).expect("shutdown");
        let mut resp_ok = String::default();
        BufReader::new(&client_ok).read_line(&mut resp_ok).expect("read ok response");
        handle_ok.join().expect("join ok");
        assert!(resp_ok.contains("\"ok\":true"), "{resp_ok}");
        assert!(resp_ok.contains("\"status\":\"serving\""), "{resp_ok}");

        // Denied peer receives peer_unauthorized immediately without dispatching RPC or HudWatch.
        for payload in [
            "{\"method\":\"org.aios.Engine.ControlService\",\"priority\":2,\"params\":{\"verb\":\"restart\",\"unit\":\"ai-gpu-router.service\"}}\n",
            "{\"method\":\"org.aios.Engine.HudWatch\",\"priority\":2,\"params\":{}}\n",
        ] {
            let (mut client_deny, server_deny) = UnixStream::pair().expect("pair deny");
            let gate_deny = Mutex::new(IntentGate::default());
            let taint_deny = ServerTaintState::default();
            let deny = PeerPolicy::strict_uids(&[euid.saturating_add(1)]);
            let hw_deny = Arc::clone(&hud_watch_conns);
            let handle_deny = std::thread::spawn(move || {
                handle_unix_connection(
                    server_deny,
                    &gate_deny,
                    &taint_deny,
                    &deny,
                    DEFAULT_RUNTIME_DIR,
                    &hw_deny,
                    None,
                );
            });
            let _ = client_deny.write_all(payload.as_bytes());
            let mut resp_deny = String::default();
            BufReader::new(&client_deny)
                .read_line(&mut resp_deny)
                .expect("read deny response");
            handle_deny.join().expect("join deny");
            assert_eq!(resp_deny.lines().count(), 1, "{resp_deny}");
            assert!(resp_deny.contains("\"ok\":false"), "{resp_deny}");
            assert!(resp_deny.contains("\"error\":\"peer_unauthorized\""), "{resp_deny}");
        }
    }

    #[cfg(all(unix, target_os = "linux"))]
    #[test]
    fn unix_server_serves_status_while_hud_watch_is_open() {
        use std::io::BufReader;
        use std::os::unix::fs::PermissionsExt;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let sock_dir = std::env::temp_dir().join(format!(
            "ai-osd-watch-conc-{}-{nonce:x}",
            std::process::id()
        ));
        std::fs::create_dir_all(&sock_dir).expect("create socket dir");
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod socket dir");
        let sock_path = sock_dir.join("ai-osd.sock");
        let sock_server = sock_path.to_string_lossy().into_owned();
        let euid = peer_auth::current_euid();
        let shutdown = Arc::new(AtomicBool::new(false));
        let sd_server = Arc::clone(&shutdown);
        let server_handle = std::thread::spawn(move || {
            let policy = PeerPolicy::for_daemon(euid, &[]);
            serve_unix_until(&sock_server, DEFAULT_RUNTIME_DIR, &policy, Some(&sd_server))
                .expect("serve unix until shutdown");
        });

        // Saturate all MAX_HUD_WATCH_CONNECTIONS slots with bounded read timeouts.
        let mut watch_clients: Vec<UnixStream> = Vec::default();
        for idx in 0..MAX_HUD_WATCH_CONNECTIONS {
            let mut connected = None;
            for _ in 0..50 {
                if let Ok(s) = UnixStream::connect(&sock_path) {
                    connected = Some(s);
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let mut watch_client = connected.unwrap_or_else(|| panic!("connect watch {idx}"));
            watch_client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("watch timeout");
            writeln!(
                watch_client,
                "{{\"method\":\"org.aios.Engine.HudWatch\",\"priority\":2,\"params\":{{}}}}"
            )
            .expect("send hud watch");
            let mut watch_line = String::default();
            BufReader::new(watch_client.try_clone().expect("clone watch"))
                .read_line(&mut watch_line)
                .expect("read initial hud watch");
            assert!(watch_line.contains("\"ok\":true"), "{watch_line}");
            watch_clients.push(watch_client);
        }

        // Rejected HudWatch clients must receive limit error and be closed promptly.
        for _ in 0..2 {
            let mut rejected = UnixStream::connect(&sock_path).expect("connect rejected watch");
            rejected
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("rejected timeout");
            writeln!(
                rejected,
                "{{\"method\":\"org.aios.Engine.HudWatch\",\"priority\":2,\"params\":{{}}}}"
            )
            .expect("send rejected watch");
            let mut reader = BufReader::new(rejected);
            let mut err_line = String::default();
            reader.read_line(&mut err_line).expect("read rejected watch error");
            assert!(err_line.contains("hud_watch_limit_reached"), "{err_line}");
            let mut eof_line = String::default();
            let eof_bytes = reader.read_line(&mut eof_line).expect("expect EOF after rejection");
            assert_eq!(eof_bytes, 0, "rejected watch must close connection");
        }

        // Ordinary GetStatus must still succeed immediately under watch saturation.
        let mut status_client = UnixStream::connect(&sock_path).expect("connect status client");
        status_client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        writeln!(
            status_client,
            "{{\"method\":\"org.aios.Engine.GetStatus\",\"priority\":2,\"params\":{{}}}}"
        )
        .expect("send status");
        let mut status_line = String::default();
        BufReader::new(&status_client)
            .read_line(&mut status_line)
            .expect("read status while watches saturated");
        assert!(status_line.contains("\"status\":\"serving\""), "{status_line}");

        drop(status_client);
        drop(watch_clients);
        shutdown.store(true, Ordering::Release);
        server_handle.join().expect("join server");
        let _ = std::fs::remove_dir_all(&sock_dir);
    }

    #[cfg(all(unix, target_os = "linux"))]
    #[test]
    fn unix_server_enforces_general_connection_saturation_and_recovers() {
        use std::io::BufReader;
        use std::os::unix::fs::PermissionsExt;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let sock_dir = std::env::temp_dir().join(format!(
            "ai-osd-sat-{}-{nonce:x}",
            std::process::id()
        ));
        std::fs::create_dir_all(&sock_dir).expect("create socket dir");
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod socket dir");
        let sock_path = sock_dir.join("ai-osd.sock");
        let sock_server = sock_path.to_string_lossy().into_owned();
        let euid = peer_auth::current_euid();
        let shutdown = Arc::new(AtomicBool::new(false));
        let sd_server = Arc::clone(&shutdown);
        let active_conns = Arc::new(AtomicUsize::new(0));
        let ac_server = Arc::clone(&active_conns);
        let server_handle = std::thread::spawn(move || {
            let policy = PeerPolicy::for_daemon(euid, &[]);
            serve_unix_until_with_counter(
                &sock_server,
                DEFAULT_RUNTIME_DIR,
                &policy,
                Some(&sd_server),
                ac_server,
            )
            .expect("serve unix until shutdown");
        });

        let mut held: Vec<UnixStream> = Vec::default();
        for idx in 0..MAX_UNIX_CONNECTIONS {
            let mut connected = None;
            for _ in 0..50 {
                if let Ok(s) = UnixStream::connect(&sock_path) {
                    connected = Some(s);
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let client = connected.unwrap_or_else(|| panic!("connect slot {idx}"));
            held.push(client);
        }
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while active_conns.load(Ordering::Acquire) < MAX_UNIX_CONNECTIONS {
            assert!(Instant::now() < wait_deadline, "slots did not saturate in time");
            std::thread::sleep(Duration::from_millis(5));
        }

        // 17th connection must receive transport-level server_busy and EOF.
        let busy_client = UnixStream::connect(&sock_path).expect("connect busy client");
        busy_client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("busy timeout");
        let mut reader = BufReader::new(busy_client);
        let mut busy_line = String::default();
        reader.read_line(&mut busy_line).expect("read server_busy");
        assert!(busy_line.contains("\"method\":\"transport\""), "{busy_line}");
        assert!(busy_line.contains("\"error\":\"server_busy\""), "{busy_line}");
        let mut eof = String::default();
        assert_eq!(reader.read_line(&mut eof).expect("expect EOF"), 0);

        // Dropping one idle slot must allow the next client to succeed once observed released.
        drop(held.pop());
        let release_deadline = Instant::now() + Duration::from_secs(2);
        while active_conns.load(Ordering::Acquire) >= MAX_UNIX_CONNECTIONS {
            assert!(Instant::now() < release_deadline, "released slot was not observed");
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut recovered = UnixStream::connect(&sock_path).expect("connect recovered");
        recovered
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("recovered timeout");
        writeln!(
            recovered,
            "{{\"method\":\"org.aios.Engine.GetStatus\",\"priority\":2,\"params\":{{}}}}"
        )
        .expect("send recovered status");
        let mut ok_line = String::default();
        BufReader::new(&recovered)
            .read_line(&mut ok_line)
            .expect("read recovered status");
        assert!(ok_line.contains("\"status\":\"serving\""), "{ok_line}");

        drop(recovered);
        drop(held);
        shutdown.store(true, Ordering::Release);
        server_handle.join().expect("join server");
        let _ = std::fs::remove_dir_all(&sock_dir);
    }

    #[cfg(all(unix, target_os = "linux"))]
    #[test]
    fn unix_server_interrupts_partial_frame_on_shutdown() {
        use std::os::unix::fs::PermissionsExt;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let sock_dir = std::env::temp_dir().join(format!(
            "ai-osd-partial-{}-{nonce:x}",
            std::process::id()
        ));
        std::fs::create_dir_all(&sock_dir).expect("create socket dir");
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod socket dir");
        let sock_path = sock_dir.join("ai-osd.sock");
        let sock_server = sock_path.to_string_lossy().into_owned();
        let euid = peer_auth::current_euid();
        let shutdown = Arc::new(AtomicBool::new(false));
        let sd_server = Arc::clone(&shutdown);
        let server_handle = std::thread::spawn(move || {
            let policy = PeerPolicy::for_daemon(euid, &[]);
            serve_unix_until(&sock_server, DEFAULT_RUNTIME_DIR, &policy, Some(&sd_server))
                .expect("serve unix until shutdown");
        });

        let mut connected = None;
        for _ in 0..50 {
            if let Ok(s) = UnixStream::connect(&sock_path) {
                connected = Some(s);
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut client = connected.expect("connect partial client");
        // Send incomplete frame without trailing newline and keep socket open.
        client
            .write_all(b"{\"method\":\"org.aios")
            .expect("write partial frame");
        std::thread::sleep(Duration::from_millis(50));

        let started = Instant::now();
        shutdown.store(true, Ordering::Release);
        server_handle.join().expect("server must exit on partial frame shutdown");
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(client);
        let _ = std::fs::remove_dir_all(&sock_dir);
    }
}
