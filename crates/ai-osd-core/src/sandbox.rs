//! Linux ephemeral worker confinement (CPU affinity, Landlock ABI V5, seccomp-BPF).
//!
//! Non-Linux or non-`linux-baremetal` builds fail closed explicitly so no worker
//! path can silently execute unconfined.

use crate::intent::is_sensitive_path;
use std::path::Path;

/// Error prefix returned when the platform/feature build cannot enforce confinement.
pub const UNSUPPORTED_PLATFORM_ERROR: &str =
    "sandbox_unsupported_platform: worker confinement requires Linux with linux-baremetal feature";

#[derive(Debug, Clone)]
pub struct WorkerSandboxSpec<'a> {
    pub repo_ro_path: &'a Path,
    pub overlay_upper_rw: &'a Path,
    pub smt_cpus: &'a [usize], // Dynamically probed secondary SMT siblings
}

/// Validates sandbox directory boundaries and CPU list on all platforms.
pub fn validate_sandbox_spec(spec: &WorkerSandboxSpec<'_>) -> Result<(), String> {
    if spec.smt_cpus.is_empty() {
        return Err("invalid_sandbox_spec: smt_cpus must not be empty".to_string());
    }
    validate_sandbox_dir(spec.repo_ro_path, "repo_ro_path")?;
    validate_sandbox_dir(spec.overlay_upper_rw, "overlay_upper_rw")?;
    Ok(())
}

fn validate_sandbox_dir(path: &Path, label: &str) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw.contains("..") {
        return Err(format!("invalid_sandbox_spec: unsafe {label}"));
    }
    if is_sensitive_path(&raw) {
        return Err(format!("invalid_sandbox_spec: sensitive {label}"));
    }
    if !path.is_dir() {
        return Err(format!("invalid_sandbox_spec: {label} is not a directory"));
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "linux-baremetal"))]
pub fn confine_ephemeral_worker(spec: &WorkerSandboxSpec<'_>) -> Result<(), String> {
    validate_sandbox_spec(spec)?;
    pin_worker_cpus(spec.smt_cpus)?;
    apply_landlock_v5(spec)?;
    apply_seccomp_floor()?;
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "linux-baremetal"))]
fn pin_worker_cpus(requested: &[usize]) -> Result<(), String> {
    use nix::sched::{sched_getaffinity, sched_setaffinity, CpuSet};
    use nix::unistd::Pid;

    let allowed =
        sched_getaffinity(Pid::from_raw(0)).map_err(|e| format!("getaffinity err: {e}"))?;
    let mut cpu_set = CpuSet::new();
    let mut count = 0usize;
    for &cpu in requested {
        if allowed.is_set(cpu).unwrap_or(false) {
            cpu_set.set(cpu).map_err(|e| format!("cpuset err: {e}"))?;
            count += 1;
        }
    }
    if count == 0 {
        return Err("no requested smt_cpus are online".to_string());
    }
    sched_setaffinity(Pid::from_raw(0), &cpu_set).map_err(|e| format!("affinity err: {e}"))?;
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "linux-baremetal"))]
fn apply_landlock_v5(spec: &WorkerSandboxSpec<'_>) -> Result<(), String> {
    use landlock::{
        Access, AccessFs, AccessNet, PathBeneath, PathFd, Ruleset, RulesetAttr,
        RulesetCreatedAttr, RulesetStatus, ABI,
    };

    let abi = ABI::V5;
    let ro_access = AccessFs::from_read(abi);
    let rw_access = AccessFs::from_all(abi);
    let net_access = AccessNet::from_all(abi);

    let mut ruleset = Ruleset::default()
        .handle_access(rw_access)
        .map_err(|e| format!("landlock handle_access: {e}"))?
        .handle_access(net_access)
        .map_err(|e| format!("landlock handle_access net: {e}"))?
        .create()
        .map_err(|e| format!("landlock create: {e}"))?;

    for ro_dir in [Path::new("/usr"), spec.repo_ro_path] {
        let fd = PathFd::new(ro_dir).map_err(|e| format!("open ro {ro_dir:?}: {e}"))?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, ro_access))
            .map_err(|e| format!("add ro rule: {e}"))?;
    }
    let rw_fd = PathFd::new(spec.overlay_upper_rw)
        .map_err(|e| format!("open rw {:?}: {e}", spec.overlay_upper_rw))?;
    ruleset = ruleset
        .add_rule(PathBeneath::new(rw_fd, rw_access))
        .map_err(|e| format!("add rw rule: {e}"))?;
    let status = ruleset
        .restrict_self()
        .map_err(|e| format!("restrict_self: {e}"))?;
    if matches!(status.ruleset, RulesetStatus::NotEnforced) {
        return Err("landlock_not_enforced".to_string());
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "linux-baremetal"))]
fn apply_seccomp_floor() -> Result<(), String> {
    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, SeccompRule};
    use std::collections::BTreeMap;

    // ADR-003 Layer 1 static syscall floor + outbound connect() block -> EPERM.
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for syscall_nr in [
        libc::SYS_connect,
        libc::SYS_ptrace,
        libc::SYS_bpf,
        libc::SYS_mount,
        libc::SYS_kexec_load,
        libc::SYS_io_uring_setup,
        libc::SYS_userfaultfd,
    ] {
        rules.insert(syscall_nr as i64, Vec::default());
    }
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        std::env::consts::ARCH
            .try_into()
            .map_err(|e| format!("arch: {e}"))?,
    )
    .map_err(|e| format!("seccomp build: {e}"))?;
    let bpf: BpfProgram = filter
        .try_into()
        .map_err(|e| format!("seccomp compile: {e}"))?;
    seccompiler::apply_filter(&bpf).map_err(|e| format!("seccomp apply: {e}"))?;
    Ok(())
}

#[cfg(not(all(target_os = "linux", feature = "linux-baremetal")))]
pub fn confine_ephemeral_worker(spec: &WorkerSandboxSpec<'_>) -> Result<(), String> {
    validate_sandbox_spec(spec)?;
    Err(UNSUPPORTED_PLATFORM_ERROR.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_spec_validates_inputs_and_fails_closed_when_unsupported() {
        let missing = WorkerSandboxSpec {
            repo_ro_path: Path::new("/nonexistent-ai-os-ro"),
            overlay_upper_rw: Path::new("."),
            smt_cpus: &[0],
        };
        assert!(validate_sandbox_spec(&missing).is_err());

        let empty_cpus = WorkerSandboxSpec {
            repo_ro_path: Path::new("."),
            overlay_upper_rw: Path::new("."),
            smt_cpus: &[],
        };
        assert!(validate_sandbox_spec(&empty_cpus)
            .unwrap_err()
            .contains("smt_cpus"));

        let traversal = WorkerSandboxSpec {
            repo_ro_path: Path::new("../crates"),
            overlay_upper_rw: Path::new("."),
            smt_cpus: &[0],
        };
        assert!(validate_sandbox_spec(&traversal)
            .unwrap_err()
            .contains("unsafe"));

        let sensitive = WorkerSandboxSpec {
            repo_ro_path: Path::new("/home/user/.ssh"),
            overlay_upper_rw: Path::new("."),
            smt_cpus: &[0],
        };
        assert!(validate_sandbox_spec(&sensitive)
            .unwrap_err()
            .contains("sensitive"));

        let valid = WorkerSandboxSpec {
            repo_ro_path: Path::new("."),
            overlay_upper_rw: Path::new("."),
            smt_cpus: &[0],
        };
        assert!(validate_sandbox_spec(&valid).is_ok());

        #[cfg(not(all(target_os = "linux", feature = "linux-baremetal")))]
        assert_eq!(
            confine_ephemeral_worker(&valid).unwrap_err(),
            UNSUPPORTED_PLATFORM_ERROR
        );
    }
}
