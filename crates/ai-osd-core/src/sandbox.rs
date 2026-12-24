//! Linux ephemeral worker confinement (CPU affinity, Landlock ABI V5, seccomp-BPF).

use std::path::Path;

#[derive(Debug, Clone)]
pub struct WorkerSandboxSpec<'a> {
    pub repo_ro_path: &'a Path,
    pub overlay_upper_rw: &'a Path,
    pub smt_cpus: &'a [usize], // e.g. &[8, 9, 10, 11, 12, 13, 14, 15]
}

#[cfg(all(target_os = "linux", feature = "linux-baremetal"))]
pub fn confine_ephemeral_worker(spec: &WorkerSandboxSpec<'_>) -> Result<(), String> {
    use landlock::{
        Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, ABI,
    };
    use nix::sched::{sched_setaffinity, CpuSet};
    use nix::unistd::Pid;
    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, SeccompRule};
    use std::collections::BTreeMap;

    // 1. Pin ephemeral sandbox worker strictly to SMT siblings (cores 8-15)
    let mut cpu_set = CpuSet::new();
    for &cpu in spec.smt_cpus {
        cpu_set.set(cpu).map_err(|e| format!("cpuset err: {e}"))?;
    }
    sched_setaffinity(Pid::from_raw(0), &cpu_set).map_err(|e| format!("affinity err: {e}"))?;

    // 2. Landlock ABI V5 filesystem and network confinement (< 2 ms)
    let abi = ABI::V5;
    let ro_access = AccessFs::from_read(abi);
    let rw_access = AccessFs::from_all(abi);
    let net_access = landlock::AccessNet::from_all(abi);

    let mut ruleset = Ruleset::default()
        .handle_access(rw_access)
        .map_err(|e| format!("landlock handle_access: {e}"))?
        .handle_access(net_access)
        .map_err(|e| format!("landlock handle_access net: {e}"))?
        .create()
        .map_err(|e| format!("landlock create: {e}"))?;

    for ro_dir in [Path::new("/usr"), spec.repo_ro_path] {
        let fd = PathFd::new(ro_dir).map_err(|e| format!("open ro {:?}: {e}", ro_dir))?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, ro_access))
            .map_err(|e| format!("add ro rule: {e}"))?;
    }
    let rw_fd = PathFd::new(spec.overlay_upper_rw)
        .map_err(|e| format!("open rw {:?}: {e}", spec.overlay_upper_rw))?;
    ruleset = ruleset
        .add_rule(PathBeneath::new(rw_fd, rw_access))
        .map_err(|e| format!("add rw rule: {e}"))?;
    ruleset
        .restrict_self()
        .map_err(|e| format!("restrict_self: {e}"))?;

    // 3. Seccomp-BPF blocking connect() -> EPERM
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    rules.insert(libc::SYS_connect, vec![]);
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
pub fn confine_ephemeral_worker(_spec: &WorkerSandboxSpec<'_>) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_spec_noop_succeeds_without_linux_baremetal() {
        let spec = WorkerSandboxSpec {
            repo_ro_path: Path::new("."),
            overlay_upper_rw: Path::new("."),
            smt_cpus: &[8, 9, 10, 11, 12, 13, 14, 15],
        };
        assert_eq!(spec.smt_cpus.len(), 8);
        #[cfg(not(all(target_os = "linux", feature = "linux-baremetal")))]
        assert!(confine_ephemeral_worker(&spec).is_ok());
    }
}
