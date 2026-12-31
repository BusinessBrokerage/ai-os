//! Integration tests exercising the compiled `ai-osd --exec-confined-worker` binary.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const AI_OSD_BIN: &str = env!("CARGO_BIN_EXE_ai-osd");

struct TempWorkspace {
    root: PathBuf,
    repo_ro: PathBuf,
    overlay_rw: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "ai-os-worker-test-{}-{nonce:x}-{label}",
            std::process::id()
        ));
        let repo_ro = root.join("repo-ro");
        let overlay_rw = root.join("overlay-rw");
        std::fs::create_dir_all(&repo_ro).expect("create repo_ro");
        std::fs::create_dir_all(&overlay_rw).expect("create overlay_rw");
        Self {
            root,
            repo_ro,
            overlay_rw,
        }
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn run_worker(repo_ro: &Path, overlay_rw: &Path, subcmd: &[&str]) -> std::process::Output {
    let mut cmd = Command::new(AI_OSD_BIN);
    cmd.args([
        "--exec-confined-worker",
        "--repo-ro",
        &repo_ro.to_string_lossy(),
        "--overlay-rw",
        &overlay_rw.to_string_lossy(),
        "--smt-cpus",
        "0",
        "--",
    ]);
    cmd.args(subcmd);
    cmd.output().expect("spawn ai-osd worker")
}

#[cfg(not(all(target_os = "linux", feature = "linux-baremetal")))]
#[test]
fn worker_fails_closed_without_running_target_when_unconfined() {
    let ws = TempWorkspace::new("unsupported");
    let target = ws.overlay_rw.join("should-not-exist.txt");
    let output = run_worker(&ws.repo_ro, &ws.overlay_rw, &["probe-write", &target.to_string_lossy()]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!output.status.success(), "expected failure: {stdout}");
    assert!(stdout.contains("\"confined\":false"), "{stdout}");
    assert!(stdout.contains("sandbox_unsupported_platform"), "{stdout}");
    assert!(!target.exists(), "target command must never execute without confinement");
}

#[cfg(all(target_os = "linux", feature = "linux-baremetal"))]
#[test]
fn linux_confined_worker_enforces_landlock_and_seccomp() {
    use std::net::TcpListener;

    let ws = TempWorkspace::new("linux");
    let ro_file = ws.repo_ro.join("input.txt");
    std::fs::write(&ro_file, "hello").expect("write ro_file");
    let canary = ws.root.join("outside-canary.txt");
    std::fs::write(&canary, "secret-canary").expect("write canary");

    // 1. Reading inside repo_ro succeeds.
    let read_ok = run_worker(
        &ws.repo_ro,
        &ws.overlay_rw,
        &["probe-read", &ro_file.to_string_lossy()],
    );
    let read_out = String::from_utf8_lossy(&read_ok.stdout);
    assert!(read_ok.status.success(), "read inside repo_ro failed: {read_out}");
    assert!(read_out.contains("\"confined\":true"), "{read_out}");

    // 2. Writing inside overlay_rw succeeds.
    let rw_file = ws.overlay_rw.join("output.txt");
    let write_ok = run_worker(
        &ws.repo_ro,
        &ws.overlay_rw,
        &["probe-write", &rw_file.to_string_lossy()],
    );
    let write_out = String::from_utf8_lossy(&write_ok.stdout);
    assert!(write_ok.status.success(), "write inside overlay_rw failed: {write_out}");
    assert!(rw_file.exists());

    // 3. Writing inside repo_ro is blocked by Landlock.
    let ro_denied_file = ws.repo_ro.join("denied.txt");
    let ro_write = run_worker(
        &ws.repo_ro,
        &ws.overlay_rw,
        &["probe-write", &ro_denied_file.to_string_lossy()],
    );
    let ro_write_out = String::from_utf8_lossy(&ro_write.stdout);
    assert!(!ro_write.status.success(), "write to repo_ro must fail: {ro_write_out}");
    assert!(ro_write_out.contains("\"confined\":true"), "{ro_write_out}");
    assert!(!ro_denied_file.exists());

    // 4. Reading outside repo_ro and overlay_rw is blocked by Landlock.
    let outside_read = run_worker(
        &ws.repo_ro,
        &ws.overlay_rw,
        &["probe-read", &canary.to_string_lossy()],
    );
    let outside_out = String::from_utf8_lossy(&outside_read.stdout);
    assert!(!outside_read.status.success(), "outside read must fail: {outside_out}");
    assert!(outside_out.contains("\"confined\":true"), "{outside_out}");

    // 5. Outbound connect() to loopback is blocked by seccomp-BPF (EPERM = 1).
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local_addr").to_string();
    let connect_res = run_worker(&ws.repo_ro, &ws.overlay_rw, &["probe-connect", &addr]);
    let connect_out = String::from_utf8_lossy(&connect_res.stdout);
    assert!(!connect_res.status.success(), "connect must fail: {connect_out}");
    assert!(connect_out.contains("\"confined\":true"), "{connect_out}");
    assert!(connect_out.contains("\"connected\":false"), "{connect_out}");
    assert!(
        connect_out.contains("\"raw_os_error\":1") || connect_out.contains("Permission denied"),
        "expected EPERM/Permission denied from seccomp-BPF, got: {connect_out}"
    );
}
