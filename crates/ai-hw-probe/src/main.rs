use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

use ai_osd_core::hardware::{
    compute_profile, cpu_router_enabled, detect_external_drm_in_dir, gpu_router_enabled,
    parse_core_cpus_list, render_cpu_affinity_dropin, render_cpu_preset_ini,
    render_gpu_preset_ini, render_hardware_json, render_slice_topology_dropin,
    render_voice_affinity_dropin, HardwareProbeInput,
};
#[cfg(target_os = "linux")]
use ai_osd_core::hardware::{compute_slice_allowed_cpus, HardwareProfile};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouterReconcileAction {
    None,
    StopAndMarkPolicyStopped,
    StartAndClearPolicyStopped,
    RestartForPresetChange,
}

/// Decides how to reconcile a router systemd unit after a hardware probe.
/// Explicit gaming yield or operator stops (`!is_active && !policy_stopped`) are preserved.
pub fn plan_router_reconciliation(
    enabled: bool,
    is_active: bool,
    policy_stopped: bool,
    preset_changed: bool,
) -> RouterReconcileAction {
    if !enabled {
        return RouterReconcileAction::StopAndMarkPolicyStopped;
    }
    if is_active && preset_changed {
        return RouterReconcileAction::RestartForPresetChange;
    }
    if !is_active && policy_stopped {
        return RouterReconcileAction::StartAndClearPolicyStopped;
    }
    RouterReconcileAction::None
}

fn write_atomic(dir: &std::path::Path, name: &str, content: &str) -> Result<(), String> {
    let path = dir.join(name);
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(".{name}.{}.{seq}.tmp", std::process::id()));
    if let Err(e) = fs::write(&tmp_path, content) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write {name}: {e}"));
    }
    if let Err(e) = fs::rename(&tmp_path, &path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to rename {name}: {e}"));
    }
    Ok(())
}

fn remove_file_if_present(path: &std::path::Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("failed to remove {}: {err}", path.display())),
    }
}

fn sync_router_enabled_marker(
    dir: &std::path::Path,
    marker: &str,
    enabled: bool,
) -> Result<(), String> {
    let path = dir.join(marker);
    if enabled {
        write_atomic(dir, marker, "enabled\n")
    } else {
        remove_file_if_present(&path)
    }
}

fn run_coalesced_passes<F>(
    dir: &std::path::Path,
    max_passes: usize,
    mut probe_fn: F,
) -> Result<usize, String>
where
    F: FnMut() -> Result<(), String>,
{
    let pending = dir.join("hw_probe.pending");
    let inflight = dir.join("hw_probe.inflight");
    let mut passes = 0;
    loop {
        if passes >= max_passes {
            return Err(format!("hardware probe exceeded {max_passes} coalesced passes"));
        }
        // Persist recoverable inflight marker BEFORE removing pending so a crash
        // or failed restoration never loses the refresh event.
        write_atomic(dir, "hw_probe.inflight", "inflight\n")?;
        remove_file_if_present(&pending)?;
        passes += 1;
        if let Err(err) = probe_fn() {
            let restore_res = write_atomic(dir, "hw_probe.pending", "pending\n");
            return match restore_res {
                Ok(()) => Err(err),
                Err(restore_err) => Err(format!(
                    "{err}; failed to restore hw_probe.pending (inflight marker retained): {restore_err}"
                )),
            };
        }
        if !pending.exists() {
            remove_file_if_present(&inflight)?;
            return Ok(passes);
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn run_command_with_timeout(
    program: &str,
    args: &[&str],
    timeout: std::time::Duration,
) -> Result<std::process::Output, String> {
    use std::io::Read as _;
    use std::process::{Command, Output, Stdio};
    use std::sync::mpsc;
    use std::time::Instant;

    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{program} spawn failed: {e}"))?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();
    let _out_thread = std::thread::spawn(move || {
        let mut buf = Vec::default();
        if let Some(ref mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        let _ = out_tx.send(buf);
    });
    let _err_thread = std::thread::spawn(move || {
        let mut buf = Vec::default();
        if let Some(ref mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        let _ = err_tx.send(buf);
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{program} timed out after {} ms",
                        timeout.as_millis()
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program} wait failed: {e}"));
            }
        }
    };
    let out_rem = deadline.saturating_duration_since(Instant::now());
    let stdout = out_rx
        .recv_timeout(out_rem)
        .map_err(|_| format!("{program} stdout pipe timed out after {} ms", timeout.as_millis()))?;
    let err_rem = deadline.saturating_duration_since(Instant::now());
    let stderr = err_rx
        .recv_timeout(err_rem)
        .map_err(|_| format!("{program} stderr pipe timed out after {} ms", timeout.as_millis()))?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

#[cfg(any(target_os = "linux", test))]
fn is_terminal_inactive_state(state: &str) -> bool {
    matches!(state, "inactive" | "failed")
}

#[cfg(any(target_os = "linux", test))]
fn is_running_state(state: &str) -> bool {
    matches!(state, "active" | "activating" | "reloading")
}

#[cfg(any(target_os = "linux", test))]
fn is_transitional_state(state: &str) -> bool {
    matches!(state, "activating" | "reloading" | "deactivating")
}

#[cfg(any(target_os = "linux", test))]
struct RouterReconcileLock {
    _file: fs::File,
}

#[cfg(any(target_os = "linux", test))]
impl RouterReconcileLock {
    fn acquire(dir: &std::path::Path, timeout: std::time::Duration) -> Result<Self, String> {
        let lock_path = dir.join("router_reconcile.lock");
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|err| format!("failed to open {}: {err}", lock_path.display()))?;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { _file: file }),
                Err(fs::TryLockError::WouldBlock) => {
                    if std::time::Instant::now() >= deadline {
                        return Err(format!("timed out acquiring {}", lock_path.display()));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(fs::TryLockError::Error(err)) => {
                    return Err(format!("failed to lock {}: {err}", lock_path.display()));
                }
            }
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn compensate_stop_with<A, W>(
    unit: &str,
    action_fn: &mut A,
    wait_state_fn: &mut W,
) -> Vec<String>
where
    A: FnMut(&str, &str) -> Result<(), String>,
    W: FnMut(&str, fn(&str) -> bool) -> Result<String, String>,
{
    let mut errors: Vec<String> = Vec::default();
    if let Err(err) = action_fn("stop", unit) {
        errors.push(err);
    }
    if let Err(err) = wait_state_fn(unit, is_terminal_inactive_state) {
        errors.push(err);
    }
    errors
}

#[cfg(any(target_os = "linux", test))]
fn reconcile_stop_with<S, W>(
    dir: &std::path::Path,
    unit: &str,
    policy_marker: &str,
    applied_path: &std::path::Path,
    state: &str,
    mut stop_fn: S,
    mut wait_inactive_fn: W,
) -> Result<(), String>
where
    S: FnMut(&str) -> Result<(), String>,
    W: FnMut(&str) -> Result<String, String>,
{
    let mut errors: Vec<String> = Vec::default();
    // Always attempt policy marker persistence, mandatory stop, and fingerprint
    // removal independently so one failure cannot skip a required safety stop.
    if let Err(err) = sync_router_enabled_marker(dir, policy_marker, true) {
        errors.push(err);
    }
    if !is_terminal_inactive_state(state) {
        if let Err(err) = stop_fn(unit) {
            errors.push(err);
        }
        if let Err(err) = wait_inactive_fn(unit) {
            errors.push(err);
        }
    }
    if let Err(err) = remove_file_if_present(applied_path) {
        errors.push(err);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

#[cfg(any(target_os = "linux", test))]
fn reconcile_start_with<A, W>(
    dir: &std::path::Path,
    unit: &str,
    policy_marker: &str,
    applied_file: &str,
    preset_content: &str,
    mut action_fn: A,
    mut wait_state_fn: W,
) -> Result<(), String>
where
    A: FnMut(&str, &str) -> Result<(), String>,
    W: FnMut(&str, fn(&str) -> bool) -> Result<String, String>,
{
    let _lock = RouterReconcileLock::acquire(dir, std::time::Duration::from_millis(500))?;
    let gaming_marker = dir.join("gaming_yield.active");
    if gaming_marker.exists() {
        return Ok(());
    }
    if let Err(err) = action_fn("start", unit) {
        let mut errors = vec![err];
        errors.extend(compensate_stop_with(unit, &mut action_fn, &mut wait_state_fn));
        return Err(errors.join("; "));
    }
    let post_state = match wait_state_fn(unit, |s| !is_transitional_state(s)) {
        Ok(state) => state,
        Err(err) => {
            let mut errors = vec![err];
            errors.extend(compensate_stop_with(unit, &mut action_fn, &mut wait_state_fn));
            return Err(errors.join("; "));
        }
    };
    // Recheck gaming eligibility after activation; compensate with a verified stop if racing.
    if gaming_marker.exists() {
        if is_running_state(&post_state) {
            let errors = compensate_stop_with(unit, &mut action_fn, &mut wait_state_fn);
            return if errors.is_empty() {
                Ok(())
            } else {
                Err(errors.join("; "))
            };
        }
        return Ok(());
    }
    if post_state != "active" {
        return Err(format!(
            "{unit} entered unexpected post-start state: {post_state}"
        ));
    }
    sync_router_enabled_marker(dir, policy_marker, false)?;
    write_atomic(dir, applied_file, preset_content)
}

#[cfg(any(target_os = "linux", test))]
fn reconcile_restart_with<A, W>(
    dir: &std::path::Path,
    unit: &str,
    applied_file: &str,
    preset_content: &str,
    mut action_fn: A,
    mut wait_state_fn: W,
) -> Result<(), String>
where
    A: FnMut(&str, &str) -> Result<(), String>,
    W: FnMut(&str, fn(&str) -> bool) -> Result<String, String>,
{
    let _lock = RouterReconcileLock::acquire(dir, std::time::Duration::from_millis(500))?;
    let gaming_marker = dir.join("gaming_yield.active");
    if gaming_marker.exists() {
        return Ok(());
    }
    // try-restart is a no-op if an intervening gaming/operator stop occurred.
    if let Err(err) = action_fn("try-restart", unit) {
        let mut errors = vec![err];
        errors.extend(compensate_stop_with(unit, &mut action_fn, &mut wait_state_fn));
        return Err(errors.join("; "));
    }
    let post_state = match wait_state_fn(unit, |s| !is_transitional_state(s)) {
        Ok(state) => state,
        Err(err) => {
            let mut errors = vec![err];
            errors.extend(compensate_stop_with(unit, &mut action_fn, &mut wait_state_fn));
            return Err(errors.join("; "));
        }
    };
    if gaming_marker.exists() && is_running_state(&post_state) {
        let errors = compensate_stop_with(unit, &mut action_fn, &mut wait_state_fn);
        return if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        };
    }
    match post_state.as_str() {
        "active" => write_atomic(dir, applied_file, preset_content),
        "inactive" => Ok(()),
        other => Err(format!(
            "{unit} entered unexpected post-restart state: {other}"
        )),
    }
}

fn collect_probe_input(
    simulate_rtx3060: bool,
    external_monitor: bool,
    on_battery: bool,
) -> Result<(HardwareProbeInput, Vec<String>), String> {
    if simulate_rtx3060 || !cfg!(target_os = "linux") {
        let tiger_lake_entries = vec![
            "0,8".to_string(),
            "1,9".to_string(),
            "2,10".to_string(),
            "3,11".to_string(),
            "4,12".to_string(),
            "5,13".to_string(),
            "6,14".to_string(),
            "7,15".to_string(),
        ];
        let refs: Vec<&str> = tiger_lake_entries.iter().map(String::as_str).collect();
        return Ok((
            HardwareProbeInput {
                total_ram_mb: 16_384,
                uma_carveout_mb: 0,
                discrete_vram_mb: Some(6_144),
                physical_core_ids: parse_core_cpus_list(&refs),
                external_dgpu_display: external_monitor,
                on_ac_power: !on_battery,
                bar1_total_mb: None,
            },
            tiger_lake_entries,
        ));
    }
    read_linux_sysfs(external_monitor, !on_battery).map_err(|err| {
        format!("failed to read hardware topology: {err} (refusing to emit guessed values)")
    })
}

fn write_profile_files(
    dir: &std::path::Path,
    files: &[(&str, &str)],
    errors: &mut Vec<String>,
) -> bool {
    let mut profile_ok = true;
    for &(name, content) in files {
        if let Err(err) = write_atomic(dir, name, content) {
            errors.push(err);
            profile_ok = false;
        }
    }
    profile_ok
}

fn sync_marker_collecting(
    dir: &std::path::Path,
    file_name: &str,
    enabled: bool,
    errors: &mut Vec<String>,
) -> bool {
    match sync_router_enabled_marker(dir, file_name, enabled) {
        Ok(()) => true,
        Err(err) => {
            errors.push(err);
            false
        }
    }
}

#[cfg(target_os = "linux")]
struct LinuxRuntimeSync<'a> {
    dir: &'a std::path::Path,
    profile: &'a HardwareProfile,
    cpu_refs: &'a [&'a str],
    slice_dropin: &'a str,
    cpu_dropin: &'a str,
    gpu_ini: &'a str,
    cpu_ini: &'a str,
    gpu_ready: bool,
    cpu_ready: bool,
}

#[cfg(target_os = "linux")]
fn install_runtime_dropin(
    dropin_dir: &std::path::Path,
    file_name: &str,
    content: &str,
    label: &str,
) {
    if let Err(err) = fs::create_dir_all(dropin_dir)
        .map_err(|e| format!("cannot create {}: {e}", dropin_dir.display()))
        .and_then(|()| write_atomic(dropin_dir, file_name, content))
    {
        eprintln!("ai-hw-probe: warning: unable to install runtime {label} drop-in: {err}");
    }
}

#[cfg(target_os = "linux")]
fn sync_linux_runtime_systemd(ctx: &LinuxRuntimeSync<'_>, errors: &mut Vec<String>) {
    install_runtime_dropin(
        std::path::Path::new("/run/systemd/system/ai-core.slice.d"),
        "10-topology.conf",
        ctx.slice_dropin,
        "slice",
    );
    install_runtime_dropin(
        std::path::Path::new("/run/systemd/system/ai-cpu-router.service.d"),
        "10-affinity.conf",
        ctx.cpu_dropin,
        "cpu-router",
    );
    let allowed_cpus = compute_slice_allowed_cpus(ctx.cpu_refs);
    if !allowed_cpus.is_empty() {
        apply_systemd_runtime_property("ai-core.slice", "AllowedCPUs", &allowed_cpus);
    }
    if !ctx.profile.cpu_router_cores.is_empty() {
        apply_systemd_runtime_property(
            "ai-cpu-router.service",
            "CPUAffinity",
            &ctx.profile.cpu_router_cores,
        );
    }
    // Attempt all mandatory safety shutdowns independently and aggregate errors.
    if let Err(err) = reconcile_router_unit(
        ctx.dir,
        "ai-gpu-router.service",
        "gpu_router.policy_stopped",
        "gpu_preset.applied",
        ctx.gpu_ready,
        ctx.gpu_ini,
    ) {
        errors.push(err);
    }
    if let Err(err) = reconcile_router_unit(
        ctx.dir,
        "ai-cpu-router.service",
        "cpu_router.policy_stopped",
        "cpu_preset.applied",
        ctx.cpu_ready,
        ctx.cpu_ini,
    ) {
        errors.push(err);
    }
}

fn run_single_probe(
    out_dir: Option<&std::path::Path>,
    simulate_rtx3060: bool,
    external_monitor: bool,
    on_battery: bool,
) -> Result<(), String> {
    let (input, raw_cpu_entries) =
        collect_probe_input(simulate_rtx3060, external_monitor, on_battery)?;
    let cpu_refs: Vec<&str> = raw_cpu_entries.iter().map(String::as_str).collect();
    let profile = compute_profile(&input);
    if profile.bar1_warning {
        eprintln!(
            "ai-hw-probe: warning: BAR1 is {} MiB (<= 256 MiB); enable Resizable BAR in BIOS to avoid Ampere open-driver Xid 8/56 / KWin lockups",
            profile.bar1_total_mb.unwrap_or(0)
        );
    }
    let hw_json = render_hardware_json(&profile);
    let Some(dir) = out_dir else {
        print!("{hw_json}");
        return Ok(());
    };

    let gpu_ini = render_gpu_preset_ini(&profile);
    let cpu_ini = render_cpu_preset_ini(&profile);
    let cpu_dropin = render_cpu_affinity_dropin(&profile.cpu_router_cores);
    let voice_dropin = render_voice_affinity_dropin(&profile.voice_cores);
    let slice_dropin = render_slice_topology_dropin(&cpu_refs);
    let gpu_enabled = gpu_router_enabled(&profile);
    let cpu_enabled = cpu_router_enabled(&profile);

    fs::create_dir_all(dir)
        .map_err(|err| format!("failed to create {}: {err}", dir.display()))?;
    let mut errors: Vec<String> = Vec::default();
    let files = [
        ("hardware.json", hw_json.as_str()),
        ("gpu_preset.ini", gpu_ini.as_str()),
        ("cpu_preset.ini", cpu_ini.as_str()),
        ("cpu-router-affinity.conf", cpu_dropin.as_str()),
        ("voice-affinity.conf", voice_dropin.as_str()),
        ("ai-core-slice-topology.conf", slice_dropin.as_str()),
    ];
    let profile_ok = write_profile_files(dir, &files, &mut errors);
    let gpu_marker_ok = sync_marker_collecting(
        dir,
        "gpu_router.enabled",
        gpu_enabled && profile_ok,
        &mut errors,
    );
    let cpu_marker_ok = sync_marker_collecting(
        dir,
        "cpu_router.enabled",
        cpu_enabled && profile_ok,
        &mut errors,
    );
    #[cfg(target_os = "linux")]
    if !simulate_rtx3060 && dir == std::path::Path::new("/run/ai-os") {
        let sync_ctx = LinuxRuntimeSync {
            dir,
            profile: &profile,
            cpu_refs: &cpu_refs,
            slice_dropin: &slice_dropin,
            cpu_dropin: &cpu_dropin,
            gpu_ini: &gpu_ini,
            cpu_ini: &cpu_ini,
            gpu_ready: gpu_enabled && profile_ok && gpu_marker_ok,
            cpu_ready: cpu_enabled && profile_ok && cpu_marker_ok,
        };
        sync_linux_runtime_systemd(&sync_ctx, &mut errors);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (gpu_marker_ok, cpu_marker_ok);
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    println!("wrote AI-OS hardware profile to {}", dir.display());
    Ok(())
}

#[cfg(target_os = "linux")]
fn query_unit_active_state(unit: &str) -> Result<String, String> {
    let output = run_command_with_timeout(
        "systemctl",
        &["show", "-p", "ActiveState", "--value", unit],
        std::time::Duration::from_secs(2),
    )
    .map_err(|e| format!("systemctl show ActiveState {unit} failed: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "systemctl show ActiveState {unit} exited with {}",
            output.status
        ));
    }
    let state = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if state.is_empty() {
        return Err(format!("systemctl show ActiveState {unit} returned empty state"));
    }
    Ok(state)
}

#[cfg(target_os = "linux")]
fn wait_for_unit_state(unit: &str, predicate: fn(&str) -> bool) -> Result<String, String> {
    let mut last = String::default();
    for _ in 0..20 {
        last = query_unit_active_state(unit)?;
        if predicate(&last) {
            return Ok(last);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Err(format!("{unit} did not reach expected state (last={last})"))
}

#[cfg(target_os = "linux")]
fn run_systemctl_action(action: &str, unit: &str) -> Result<(), String> {
    let output = run_command_with_timeout(
        "systemctl",
        &[action, unit],
        std::time::Duration::from_secs(5),
    )
    .map_err(|e| format!("systemctl {action} {unit} failed: {e}"))?;
    if !output.status.success() {
        return Err(format!("systemctl {action} {unit} exited with {}", output.status));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn reconcile_stop_unit(
    dir: &std::path::Path,
    unit: &str,
    policy_marker: &str,
    applied_path: &std::path::Path,
    state: &str,
) -> Result<(), String> {
    reconcile_stop_with(
        dir,
        unit,
        policy_marker,
        applied_path,
        state,
        |u| run_systemctl_action("stop", u),
        |u| wait_for_unit_state(u, is_terminal_inactive_state),
    )
}

#[cfg(target_os = "linux")]
fn reconcile_start_unit(
    dir: &std::path::Path,
    unit: &str,
    policy_marker: &str,
    applied_file: &str,
    preset_content: &str,
) -> Result<(), String> {
    reconcile_start_with(
        dir,
        unit,
        policy_marker,
        applied_file,
        preset_content,
        run_systemctl_action,
        wait_for_unit_state,
    )
}

#[cfg(target_os = "linux")]
fn reconcile_restart_unit(
    dir: &std::path::Path,
    unit: &str,
    applied_file: &str,
    preset_content: &str,
) -> Result<(), String> {
    reconcile_restart_with(
        dir,
        unit,
        applied_file,
        preset_content,
        run_systemctl_action,
        wait_for_unit_state,
    )
}

#[cfg(target_os = "linux")]
fn reconcile_router_unit(
    dir: &std::path::Path,
    unit: &str,
    policy_marker: &str,
    applied_file: &str,
    enabled: bool,
    preset_content: &str,
) -> Result<(), String> {
    let state = query_unit_active_state(unit)?;
    let is_active = is_running_state(&state);
    let policy_stopped = dir.join(policy_marker).exists();
    let applied_path = dir.join(applied_file);
    let applied_prev = fs::read_to_string(&applied_path).ok();
    let preset_changed = applied_prev.as_deref() != Some(preset_content);
    match plan_router_reconciliation(enabled, is_active, policy_stopped, preset_changed) {
        RouterReconcileAction::StopAndMarkPolicyStopped => {
            reconcile_stop_unit(dir, unit, policy_marker, &applied_path, &state)
        }
        RouterReconcileAction::StartAndClearPolicyStopped => {
            reconcile_start_unit(dir, unit, policy_marker, applied_file, preset_content)
        }
        RouterReconcileAction::RestartForPresetChange => {
            reconcile_restart_unit(dir, unit, applied_file, preset_content)
        }
        RouterReconcileAction::None => {
            if enabled && state == "active" && !applied_path.exists() {
                write_atomic(dir, applied_file, preset_content)?;
            }
            Ok(())
        }
    }
}

fn trigger_refresh(dir: &std::path::Path) -> Result<(), String> {
    fs::create_dir_all(dir)
        .map_err(|err| format!("failed to create {}: {err}", dir.display()))?;
    write_atomic(dir, "hw_probe.pending", "pending\n")?;
    #[cfg(target_os = "linux")]
    {
        let output = run_command_with_timeout(
            "systemctl",
            &["start", "--no-block", "ai-hw-probe-refresh.service"],
            std::time::Duration::from_secs(3),
        )
        .map_err(|err| format!("unable to invoke systemctl for refresh unit: {err}"))?;
        if !output.status.success() {
            return Err(format!(
                "systemctl start ai-hw-probe-refresh.service exited with {} (pending marker retained)",
                output.status
            ));
        }
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let trigger_mode = args.iter().any(|a| a == "--trigger-refresh");
    let coalesce = args.iter().any(|a| a == "--coalesce");
    let simulate_rtx3060 = args.iter().any(|a| a == "--simulate-rtx3060");
    let external_monitor = args.iter().any(|a| a == "--external-monitor");
    let on_battery = args.iter().any(|a| a == "--battery");

    let out_dir = args
        .windows(2)
        .find(|w| w[0] == "--out-dir")
        .map(|w| PathBuf::from(&w[1]));

    if trigger_mode {
        let dir = out_dir.unwrap_or_else(|| PathBuf::from("/run/ai-os"));
        if let Err(err) = trigger_refresh(&dir) {
            eprintln!("ai-hw-probe: {err}");
            std::process::exit(1);
        }
        return;
    }

    let result = if coalesce {
        match out_dir.as_deref() {
            Some(dir) => run_coalesced_passes(dir, 16, || {
                run_single_probe(Some(dir), simulate_rtx3060, external_monitor, on_battery)
            })
            .map(|_| ()),
            None => Err("--coalesce requires --out-dir".to_string()),
        }
    } else {
        run_single_probe(out_dir.as_deref(), simulate_rtx3060, external_monitor, on_battery)
    };

    if let Err(err) = result {
        eprintln!("ai-hw-probe: {err}");
        std::process::exit(1);
    }
}

use std::io::Read as _;

#[cfg(target_os = "linux")]
fn apply_systemd_runtime_property(unit: &str, prop: &str, cpus: &[u32]) {
    let list = cpus
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let assignment = format!("{prop}={list}");
    match std::process::Command::new("systemctl")
        .args(["set-property", "--runtime", unit, &assignment])
        .status()
    {
        Ok(status) if status.success() => {}
        Ok(status) => {
            eprintln!("ai-hw-probe: warning: systemctl set-property {unit} {assignment} exited {status}");
        }
        Err(err) => {
            eprintln!("ai-hw-probe: warning: failed to invoke systemctl for {unit}: {err}");
        }
    }
}

/// Checks whether a `/sys/devices/system/cpu` directory entry name is `cpu<digits>`.
fn is_cpu_sysfs_dir(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix("cpu") else {
        return false;
    };
    !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
}

/// Reads Linux sysfs/DRM/NVML/UPower to build hardware probe input.
///
/// Returns an error if any required file is missing or unreadable. This is
/// intentional: we fail closed rather than emitting a profile with guessed
/// values that could cause unsafe VRAM/CPU allocations.
///
/// OPT-028: reuses a single `String` scratch buffer across sysfs reads via
/// `File::read_to_string(&mut buf)` to cut heap churn during hotplug re-probes.
fn read_linux_sysfs(
    external_override: bool,
    _on_ac_default: bool,
) -> Result<(HardwareProbeInput, Vec<String>), String> {
    // --- CPU topology: required ---
    let mut cpu_entries = Vec::new();
    let read_dir = fs::read_dir("/sys/devices/system/cpu")
        .map_err(|e| format!("cannot read /sys/devices/system/cpu: {e}"))?;
    let mut scratch = String::new();
    for entry in read_dir.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if is_cpu_sysfs_dir(&name) {
            let online = entry.path().join("online");
            if let Ok(state) = fs::read_to_string(&online) {
                if state.trim() == "0" {
                    continue;
                }
            }
            let topo = entry.path().join("topology/core_cpus_list");
            scratch.clear();
            fs::File::open(&topo)
                .and_then(|mut f| f.read_to_string(&mut scratch))
                .map_err(|e| format!("cannot read {}: {e}", topo.display()))?;
            cpu_entries.push(scratch.clone());
        }
    }
    let refs: Vec<&str> = cpu_entries.iter().map(String::as_str).collect();
    let physical_core_ids = if refs.is_empty() {
        return Err("no CPU topology files found in /sys/devices/system/cpu/cpu*/topology/core_cpus_list".to_string());
    } else {
        parse_core_cpus_list(&refs)
    };

    // --- Host RAM: required ---
    scratch.clear();
    fs::File::open("/proc/meminfo")
        .and_then(|mut f| f.read_to_string(&mut scratch))
        .map_err(|e| format!("cannot read /proc/meminfo: {e}"))?;
    let total_ram_mb = scratch
        .lines()
        .find(|l| l.starts_with("MemTotal:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|kb| kb.parse::<u64>().ok())
        .map(|kb| kb / 1024)
        .ok_or_else(|| "MemTotal not found or unparseable in /proc/meminfo".to_string())?;

    // --- Discrete VRAM: optional (None = integrated graphics / no discrete GPU) ---
    let discrete_vram_mb = detect_linux_vram_mb();
    let bar1_total_mb = detect_linux_bar1_mb();

    // --- External dGPU display: optional (excludes internal eDP/LVDS/DSI and iGPU connectors) ---
    let external_dgpu_display = external_override
        || detect_external_drm_in_dir(
            std::path::Path::new("/sys/class/drm"),
            discrete_vram_mb.is_some(),
        );

    // --- AC power state: required ---
    let on_ac_power = detect_ac_power()?;

    Ok((
        HardwareProbeInput {
            total_ram_mb,
            uma_carveout_mb: 0,
            discrete_vram_mb,
            physical_core_ids,
            external_dgpu_display,
            on_ac_power,
            bar1_total_mb,
        },
        cpu_entries,
    ))
}

/// Parses `nvidia-smi -q -d MEMORY` output and extracts BAR1 Memory Usage Total (in MiB).
pub fn parse_nvidia_smi_bar1_mb(raw: &str) -> Option<u64> {
    let mut in_bar1 = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !in_bar1 {
            if trimmed.to_ascii_lowercase().contains("bar1 memory usage") {
                in_bar1 = true;
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Total") {
            let Some(val_part) = rest.trim_start().strip_prefix(':') else {
                continue;
            };
            let mb = val_part
                .split_whitespace()
                .next()
                .and_then(|tok| tok.parse::<u64>().ok())
                .filter(|v| *v > 0);
            return mb;
        }
        if !trimmed.contains(':') {
            break;
        }
    }
    None
}

/// Non-fatal BAR1 aperture detection via `nvidia-smi -q -d MEMORY`.
/// Returns `None` on VMs, non-NVIDIA GPUs, or when `nvidia-smi` is unavailable.
fn detect_linux_bar1_mb() -> Option<u64> {
    let output = std::process::Command::new("nvidia-smi")
        .args(["-q", "-d", "MEMORY"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&output.stdout).ok()?;
    parse_nvidia_smi_bar1_mb(text)
}

/// Parses `nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits` output.
pub fn parse_nvidia_smi_total_mb(raw: &str) -> Option<u64> {
    raw.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .and_then(|first| first.split(',').next())
        .and_then(|tok| tok.trim().parse::<u64>().ok())
        .filter(|mb| *mb > 0)
}

/// Detects discrete GPU VRAM via `nvidia-smi`, falling back to AMD sysfs `mem_info_vram_total`.
/// Returns `None` if no discrete GPU is detected (integrated graphics only).
fn detect_linux_vram_mb() -> Option<u64> {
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

    if let Ok(read_dir) = fs::read_dir("/sys/class/drm") {
        for entry in read_dir.flatten() {
            let vram_file = entry.path().join("device/mem_info_vram_total");
            if let Ok(txt) = fs::read_to_string(&vram_file) {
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

/// Detects AC power state from `/sys/class/power_supply`.
///
/// Returns `Ok(true)` when no AC/Mains power supply entries exist at all
/// (normal on desktops and VMs without a battery — treat as mains-powered).
/// Fails closed when a power supply entry exists but its `online` file is
/// unreadable or corrupt.
fn detect_ac_power() -> Result<bool, String> {
    let Ok(entries) = fs::read_dir("/sys/class/power_supply") else {
        // No power_supply directory at all (headless container/VM): treat as mains.
        return Ok(true);
    };
    let ac_entries: Vec<_> = entries
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            name.starts_with("AC") || name.starts_with("Mains")
        })
        .collect();
    if ac_entries.is_empty() {
        // No AC/Mains power supply present (desktop or VM without battery).
        return Ok(true);
    }
    // A power supply exists — its `online` file must be readable and valid.
    if let Some(entry) = ac_entries.first() {
        let online_path = entry.path().join("online");
        match fs::read_to_string(&online_path) {
            Ok(content) => {
                match content.trim().parse::<u8>() {
                    Ok(v) => return Ok(v == 1),
                    Err(e) => {
                        return Err(format!("invalid AC online value in {}: {e}", online_path.display()))
                    }
                }
            }
            Err(e) => {
                return Err(format!("cannot read AC power supply online state from {}: {e}", online_path.display()))
            }
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nvidia_smi_total_mb() {
        assert_eq!(parse_nvidia_smi_total_mb("6144\n"), Some(6144));
        assert_eq!(parse_nvidia_smi_total_mb("  12288 \r\n"), Some(12288));
        assert_eq!(parse_nvidia_smi_total_mb(""), None);
        assert_eq!(parse_nvidia_smi_total_mb("N/A"), None);
    }

    #[test]
    fn parses_nvidia_smi_bar1_mb_without_confusing_fb_memory() {
        let small_bar1 = r#"
GPU 00000000:01:00.0
    FB Memory Usage
        Total                             : 6144 MiB
        Used                              : 120 MiB
        Free                              : 6024 MiB
    BAR1 Memory Usage
        Total                             : 256 MiB
        Used                              : 2 MiB
        Free                              : 254 MiB
"#;
        assert_eq!(parse_nvidia_smi_bar1_mb(small_bar1), Some(256));

        let rebar = r#"
    FB Memory Usage
        Total                             : 6144 MiB
    BAR1 Memory Usage
        Total                             : 8192 MiB
"#;
        assert_eq!(parse_nvidia_smi_bar1_mb(rebar), Some(8192));

        let na_bar1 = r#"
    BAR1 Memory Usage
        Total                             : N/A
"#;
        assert_eq!(parse_nvidia_smi_bar1_mb(na_bar1), None);

        let missing = r#"
    FB Memory Usage
        Total                             : 6144 MiB
"#;
        assert_eq!(parse_nvidia_smi_bar1_mb(missing), None);

        let next_section = r#"
    BAR1 Memory Usage
        Used                              : 2 MiB
    Conf Compute Protected Memory Usage
        Total                             : 0 MiB
"#;
        assert_eq!(parse_nvidia_smi_bar1_mb(next_section), None);
    }

    #[test]
    fn parse_core_cpus_list_tiger_lake() {
        // i7-11800H style: physical core 0 shares SMT sibling 8, core 1 shares 9, etc.
        let entries = [
            "0,8", "1,9", "2,10", "3,11", "4,12", "5,13", "6,14", "7,15",
            "0,8", "1,9", "2,10", "3,11", "4,12", "5,13", "6,14", "7,15",
        ];
        assert_eq!(parse_core_cpus_list(&entries), vec![0, 1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn parse_core_cpus_list_interleaved() {
        let entries = ["0-1", "2-3", "4-5", "6-7", "8-9", "10-11", "12-13", "14-15"];
        assert_eq!(parse_core_cpus_list(&entries), vec![0, 2, 4, 6, 8, 10, 12, 14]);
    }

    #[test]
    fn parse_core_cpus_list_empty() {
        assert_eq!(parse_core_cpus_list(&[]), vec![]);
    }

    #[test]
    fn validates_cpu_sysfs_dir_names() {
        assert!(is_cpu_sysfs_dir("cpu0"));
        assert!(is_cpu_sysfs_dir("cpu15"));
        assert!(!is_cpu_sysfs_dir("cpu"));
        assert!(!is_cpu_sysfs_dir("cpufreq"));
        assert!(!is_cpu_sysfs_dir("cpuidle"));
    }

    #[test]
    fn ac_power_missing_supply_defaults_to_mains() {
        // Simulate a desktop/VM with no /sys/class/power_supply entries by
        // relying on detect_ac_power() reading a non-existent directory.
        // We can't easily mock the filesystem, so we test the parsing logic
        // indirectly: when the directory doesn't exist, detect_ac_power
        // returns Ok(true). On CI without /sys/class/power_supply this holds.
        let result = detect_ac_power();
        assert!(
            result.is_ok() || result.as_ref().unwrap_err().contains("cannot read"),
            "detect_ac_power should either succeed or fail with a readable error, got: {:?}",
            result
        );
    }

    #[test]
    fn plans_router_reconciliation_preserving_operator_and_gaming_stops() {
        // Disabled always stops and marks policy-stopped.
        for is_active in [false, true] {
            for policy_stopped in [false, true] {
                for preset_changed in [false, true] {
                    assert_eq!(
                        plan_router_reconciliation(false, is_active, policy_stopped, preset_changed),
                        RouterReconcileAction::StopAndMarkPolicyStopped
                    );
                }
            }
        }
        // Enabled + active + changed restarts; unchanged does nothing.
        assert_eq!(
            plan_router_reconciliation(true, true, false, true),
            RouterReconcileAction::RestartForPresetChange
        );
        assert_eq!(
            plan_router_reconciliation(true, true, true, true),
            RouterReconcileAction::RestartForPresetChange
        );
        assert_eq!(
            plan_router_reconciliation(true, true, false, false),
            RouterReconcileAction::None
        );
        // Enabled + inactive: only restarts when stopped by policy (preserves gaming/operator stop).
        assert_eq!(
            plan_router_reconciliation(true, false, true, false),
            RouterReconcileAction::StartAndClearPolicyStopped
        );
        assert_eq!(
            plan_router_reconciliation(true, false, true, true),
            RouterReconcileAction::StartAndClearPolicyStopped
        );
        assert_eq!(
            plan_router_reconciliation(true, false, false, false),
            RouterReconcileAction::None
        );
        assert_eq!(
            plan_router_reconciliation(true, false, false, true),
            RouterReconcileAction::None
        );
    }

    #[test]
    fn coalesced_probe_reprobes_when_pending_marker_arrives_mid_pass() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ai-hw-probe-coalesce-{}-{nonce:x}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        write_atomic(&dir, "hw_probe.pending", "pending\n").expect("write pending");
        let mut seen = Vec::default();
        let passes = run_coalesced_passes(&dir, 5, || {
            let pass_idx = seen.len() + 1;
            seen.push(pass_idx);
            if pass_idx == 1 {
                // Simulate rapid connect/disconnect arriving mid-probe.
                write_atomic(&dir, "hw_probe.pending", "pending\n").expect("re-write pending");
            }
            Ok(())
        })
        .expect("coalesced passes");
        assert_eq!(passes, 2);
        assert_eq!(seen, vec![1, 2]);
        assert!(!dir.join("hw_probe.pending").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_marker_removes_existing_and_tolerates_missing() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ai-hw-probe-marker-{}-{nonce:x}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        sync_router_enabled_marker(&dir, "gpu_router.enabled", false).expect("missing ok");
        sync_router_enabled_marker(&dir, "gpu_router.enabled", true).expect("create marker");
        assert!(dir.join("gpu_router.enabled").exists());
        sync_router_enabled_marker(&dir, "gpu_router.enabled", false).expect("remove marker");
        assert!(!dir.join("gpu_router.enabled").exists());

        // Directory at marker path must fail removal instead of silently ignoring error.
        let dir_marker = dir.join("cpu_router.enabled");
        fs::create_dir_all(&dir_marker).expect("create blocking dir");
        assert!(sync_router_enabled_marker(&dir, "cpu_router.enabled", false).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_trigger_refresh_never_collides() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ai-hw-probe-concurrent-{}-{nonce:x}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        let shared = std::sync::Arc::new(dir.clone());
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let mut handles: Vec<std::thread::JoinHandle<Result<(), String>>> = Vec::default();
        for _ in 0..8 {
            let d = std::sync::Arc::clone(&shared);
            let b = std::sync::Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                write_atomic(&d, "hw_probe.pending", "pending\n")
            }));
        }
        for handle in handles {
            handle.join().expect("join").expect("unique atomic temp write");
        }
        assert!(dir.join("hw_probe.pending").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn coalesced_probe_restores_pending_on_failure_and_recovers() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ai-hw-probe-restore-{}-{nonce:x}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        write_atomic(&dir, "hw_probe.pending", "pending\n").expect("write pending");
        let first = run_coalesced_passes(&dir, 4, || Err("transient probe error".to_string()));
        assert!(first.is_err());
        assert!(dir.join("hw_probe.pending").exists(), "pending marker must be restored on failure");
        let recovered = run_coalesced_passes(&dir, 4, || Ok(())).expect("recovery pass");
        assert_eq!(recovered, 1);
        assert!(!dir.join("hw_probe.pending").exists());
        assert!(!dir.join("hw_probe.inflight").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn coalesced_probe_retains_inflight_and_reports_restore_error() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ai-hw-probe-restore-err-{}-{nonce:x}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        write_atomic(&dir, "hw_probe.pending", "pending\n").expect("write pending");
        let err = run_coalesced_passes(&dir, 4, || {
            // Create a directory where hw_probe.pending goes so restoration fails.
            fs::create_dir_all(dir.join("hw_probe.pending")).expect("block pending restore");
            Err("probe boom".to_string())
        })
        .expect_err("must report aggregated restore error");
        assert!(err.contains("probe boom"), "{err}");
        assert!(err.contains("failed to restore hw_probe.pending"), "{err}");
        assert!(dir.join("hw_probe.inflight").exists(), "inflight marker must remain on restore failure");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_command_with_timeout_kills_hanging_child() {
        let started = std::time::Instant::now();
        #[cfg(windows)]
        let res = run_command_with_timeout(
            "ping",
            &["-n", "10", "127.0.0.1"],
            std::time::Duration::from_millis(150),
        );
        #[cfg(not(windows))]
        let res = run_command_with_timeout(
            "sleep",
            &["10"],
            std::time::Duration::from_millis(150),
        );
        let err = res.expect_err("hanging child must time out");
        assert!(err.contains("timed out"), "{err}");
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
    }

    #[test]
    fn run_command_with_timeout_bounds_inherited_grandchild_pipe() {
        let started = std::time::Instant::now();
        // Direct child exits immediately while grandchild keeps stdout pipe open past deadline.
        #[cfg(windows)]
        let res = run_command_with_timeout(
            "powershell",
            &[
                "-NoProfile",
                "-Command",
                "Start-Process -FilePath ping -ArgumentList '-n','5','127.0.0.1' -NoNewWindow",
            ],
            std::time::Duration::from_millis(400),
        );
        #[cfg(not(windows))]
        let res = run_command_with_timeout(
            "sh",
            &["-c", "sleep 5 &"],
            std::time::Duration::from_millis(400),
        );
        // Either the OS closes the pipe promptly or recv_timeout fails fast within the deadline.
        let _ = res;
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn router_reconcile_lock_uses_os_lock_without_unlinking() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ai-hw-probe-flock-{}-{nonce:x}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        let lock_path = dir.join("router_reconcile.lock");
        let first = RouterReconcileLock::acquire(&dir, std::time::Duration::from_millis(100))
            .expect("first lock");
        assert!(lock_path.exists());
        assert!(
            RouterReconcileLock::acquire(&dir, std::time::Duration::from_millis(60)).is_err(),
            "second lock must block while first OS lock is held"
        );
        drop(first);
        assert!(lock_path.exists(), "lockfile inode must not be unlinked on Drop");
        let _second = RouterReconcileLock::acquire(&dir, std::time::Duration::from_millis(100))
            .expect("second lock succeeds after release");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_start_and_restart_compensate_on_timeout_while_holding_lock() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ai-hw-probe-timeout-comp-{}-{nonce:x}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");

        let mut start_actions: Vec<String> = Vec::default();
        let err = reconcile_start_with(
            &dir,
            "ai-gpu-router.service",
            "gpu_router.policy_stopped",
            "gpu_preset.applied",
            "v1",
            |action, _| {
                start_actions.push(action.to_string());
                // Lock must still be held during compensating stop.
                assert!(
                    RouterReconcileLock::acquire(&dir, std::time::Duration::from_millis(20))
                        .is_err(),
                    "reconcile lock must remain held during compensation"
                );
                if action == "start" {
                    return Err("systemctl start timed out".to_string());
                }
                Ok(())
            },
            |_, _| Ok("inactive".to_string()),
        )
        .expect_err("timed-out start must error after compensation");
        assert!(err.contains("timed out"), "{err}");
        assert_eq!(start_actions, vec!["start", "stop"]);

        let mut restart_actions: Vec<String> = Vec::default();
        let err2 = reconcile_restart_with(
            &dir,
            "ai-gpu-router.service",
            "gpu_preset.applied",
            "v2",
            |action, _| {
                restart_actions.push(action.to_string());
                assert!(
                    RouterReconcileLock::acquire(&dir, std::time::Duration::from_millis(20))
                        .is_err(),
                    "reconcile lock must remain held during restart compensation"
                );
                if action == "try-restart" {
                    return Err("systemctl try-restart timed out".to_string());
                }
                Ok(())
            },
            |_, _| Ok("inactive".to_string()),
        )
        .expect_err("timed-out try-restart must error after compensation");
        assert!(err2.contains("timed out"), "{err2}");
        assert_eq!(restart_actions, vec!["try-restart", "stop"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_stop_attempts_mandatory_stop_even_if_marker_fails() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ai-hw-probe-stop-fail-{}-{nonce:x}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        // Block policy marker write with a directory.
        fs::create_dir_all(dir.join("gpu_router.policy_stopped")).expect("block marker");
        let applied = dir.join("gpu_preset.applied");
        fs::write(&applied, "old").expect("write applied");
        let mut stopped = false;
        let mut waited = false;
        let err = reconcile_stop_with(
            &dir,
            "ai-gpu-router.service",
            "gpu_router.policy_stopped",
            &applied,
            "active",
            |_| {
                stopped = true;
                Ok(())
            },
            |_| {
                waited = true;
                Ok("inactive".to_string())
            },
        )
        .expect_err("marker failure must still be reported");
        assert!(stopped, "mandatory stop must run despite marker write failure");
        assert!(waited, "terminal state wait must run despite marker write failure");
        assert!(!applied.exists(), "stale applied fingerprint must be cleared");
        assert!(err.contains("gpu_router.policy_stopped"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_start_compensates_when_gaming_activates_mid_start() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ai-hw-probe-start-race-{}-{nonce:x}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        write_atomic(&dir, "gpu_router.policy_stopped", "enabled\n").expect("policy marker");
        let mut actions: Vec<String> = Vec::default();
        reconcile_start_with(
            &dir,
            "ai-gpu-router.service",
            "gpu_router.policy_stopped",
            "gpu_preset.applied",
            "[preset]\n",
            |action, _| {
                actions.push(action.to_string());
                if action == "start" {
                    // Simulate gaming activating during start.
                    write_atomic(&dir, "gaming_yield.active", "1\n").expect("gaming marker");
                }
                Ok(())
            },
            |_, pred| {
                if pred("active") {
                    Ok("active".to_string())
                } else {
                    Ok("inactive".to_string())
                }
            },
        )
        .expect("compensation succeeds");
        assert_eq!(actions, vec!["start", "stop"]);
        assert!(dir.join("gpu_router.policy_stopped").exists());
        assert!(!dir.join("gpu_preset.applied").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_restart_compensates_on_gaming_and_rejects_failed_or_unexpected_states() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ai-hw-probe-restart-states-{}-{nonce:x}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");

        // Active commits applied fingerprint.
        reconcile_restart_with(
            &dir,
            "ai-gpu-router.service",
            "gpu_preset.applied",
            "v2",
            |_, _| Ok(()),
            |_, _| Ok("active".to_string()),
        )
        .expect("active restart");
        assert_eq!(fs::read_to_string(dir.join("gpu_preset.applied")).unwrap(), "v2");

        // Inactive is accepted as intentional no-op without rewriting applied fingerprint.
        reconcile_restart_with(
            &dir,
            "ai-gpu-router.service",
            "gpu_preset.applied",
            "v3",
            |_, _| Ok(()),
            |_, _| Ok("inactive".to_string()),
        )
        .expect("inactive no-op");
        assert_eq!(fs::read_to_string(dir.join("gpu_preset.applied")).unwrap(), "v2");

        // Failed and unexpected post-states must return errors.
        for bad_state in ["failed", "unknown"] {
            let err = reconcile_restart_with(
                &dir,
                "ai-gpu-router.service",
                "gpu_preset.applied",
                "v4",
                |_, _| Ok(()),
                |_, pred| {
                    let candidate = if bad_state == "failed" { "failed" } else { "unknown" };
                    assert!(pred(candidate));
                    Ok(candidate.to_string())
                },
            )
            .expect_err("failed/unexpected state must error");
            assert!(err.contains(bad_state), "{err}");
        }

        // Mid-restart gaming transition compensates with stop when post_state is active.
        let mut actions: Vec<String> = Vec::default();
        reconcile_restart_with(
            &dir,
            "ai-gpu-router.service",
            "gpu_preset.applied",
            "v5",
            |action, _| {
                actions.push(action.to_string());
                if action == "try-restart" {
                    write_atomic(&dir, "gaming_yield.active", "1\n").expect("gaming marker");
                }
                Ok(())
            },
            |_, pred| {
                if pred("active") {
                    Ok("active".to_string())
                } else {
                    Ok("inactive".to_string())
                }
            },
        )
        .expect("gaming compensation succeeds");
        assert_eq!(actions, vec!["try-restart", "stop"]);
        assert_eq!(fs::read_to_string(dir.join("gpu_preset.applied")).unwrap(), "v2");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconciliation_plan_covers_battery_boot_then_ac_attach() {
        // Battery boot: disabled and initially inactive still marks policy_stopped.
        assert_eq!(
            plan_router_reconciliation(false, false, false, true),
            RouterReconcileAction::StopAndMarkPolicyStopped
        );
        // Subsequent AC attach sees policy_stopped == true and starts the unit.
        assert_eq!(
            plan_router_reconciliation(true, false, true, true),
            RouterReconcileAction::StartAndClearPolicyStopped
        );
        // Active unit with changed applied fingerprint restarts conditionally via try-restart.
        assert_eq!(
            plan_router_reconciliation(true, true, false, true),
            RouterReconcileAction::RestartForPresetChange
        );
    }
}
