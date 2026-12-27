//! Production ephemeral worker launcher using an async-signal-safe re-exec
//! trampoline (`ai-osd --exec-confined-worker ...`).
//!
//! No arbitrary shell strings are accepted: only typed allowlisted commands run
//! strictly after `ai_osd_core::sandbox::confine_ephemeral_worker` returns `Ok`.

use crate::compiler_reflex;
use crate::json_escape;
use ai_osd_core::sandbox::{confine_ephemeral_worker, validate_sandbox_spec, WorkerSandboxSpec};
use std::io::Read;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const WORKER_OUTPUT_CAP_BYTES: usize = 64 * 1024;
const WORKER_TIMEOUT: Duration = Duration::from_secs(30);

/// Strict allowlist of operations executable inside a confined ephemeral worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerCommand {
    CargoCheck,
    ProbeRead(PathBuf),
    ProbeWrite(PathBuf),
    ProbeConnect(String),
}

impl WorkerCommand {
    fn to_argv(&self) -> Vec<String> {
        match self {
            Self::CargoCheck => vec!["cargo-check".to_string()],
            Self::ProbeRead(path) => {
                vec!["probe-read".to_string(), path.to_string_lossy().to_string()]
            }
            Self::ProbeWrite(path) => {
                vec!["probe-write".to_string(), path.to_string_lossy().to_string()]
            }
            Self::ProbeConnect(addr) => vec!["probe-connect".to_string(), addr.clone()],
        }
    }

    fn parse_argv(args: &[String]) -> Result<Self, String> {
        let Some(kind) = args.first().map(String::as_str) else {
            return Err("missing worker command".to_string());
        };
        match kind {
            "cargo-check" => Ok(Self::CargoCheck),
            "probe-read" => {
                let target = args
                    .get(1)
                    .ok_or_else(|| "missing probe-read path".to_string())?;
                Ok(Self::ProbeRead(PathBuf::from(target)))
            }
            "probe-write" => {
                let target = args
                    .get(1)
                    .ok_or_else(|| "missing probe-write path".to_string())?;
                Ok(Self::ProbeWrite(PathBuf::from(target)))
            }
            "probe-connect" => {
                let addr = args
                    .get(1)
                    .ok_or_else(|| "missing probe-connect address".to_string())?;
                Ok(Self::ProbeConnect(addr.clone()))
            }
            other => Err(format!("disallowed worker command: {other}")),
        }
    }
}

/// Captured result from a confined ephemeral worker invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub confined: bool,
}

/// Dynamically probes secondary SMT sibling CPUs from sysfs (no hardcoded cores).
pub fn probe_worker_smt_cpus() -> Vec<usize> {
    #[cfg(target_os = "linux")]
    {
        use ai_osd_core::hardware::parse_smt_sibling_cpus;

        let mut entries = Vec::default();
        if let Ok(read_dir) = std::fs::read_dir("/sys/devices/system/cpu") {
            for entry in read_dir.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("cpu") && name[3..].bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(text) =
                        std::fs::read_to_string(entry.path().join("topology/core_cpus_list"))
                    {
                        entries.push(text);
                    }
                }
            }
        }
        let refs: Vec<&str> = entries.iter().map(String::as_str).collect();
        let cpus = parse_smt_sibling_cpus(&refs);
        if !cpus.is_empty() {
            return cpus;
        }
    }
    let count = std::thread::available_parallelism()
        .map(|n| n.get().min(4))
        .unwrap_or(1);
    (0..count).collect()
}

fn format_csv_cpus(cpus: &[usize]) -> String {
    let parts: Vec<String> = cpus.iter().map(usize::to_string).collect();
    parts.join(",")
}

fn parse_csv_cpus(raw: &str) -> Result<Vec<usize>, String> {
    let mut cpus = Vec::default();
    for item in raw.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let id = trimmed
            .parse::<usize>()
            .map_err(|_| format!("invalid CPU id: {trimmed:?}"))?;
        cpus.push(id);
    }
    if cpus.is_empty() {
        return Err("empty --smt-cpus list".to_string());
    }
    Ok(cpus)
}

fn read_capped_to_string<R: Read>(mut reader: R) -> String {
    let mut buf = [0u8; 4096];
    let mut out = Vec::default();
    loop {
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = WORKER_OUTPUT_CAP_BYTES.saturating_sub(out.len());
                if remaining == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n.min(remaining)]);
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Runs `command` inside an ephemeral child spawned from `ai_osd_bin` via
/// `--exec-confined-worker`. Returns `Err` if confinement setup cannot proceed.
#[allow(dead_code)]
pub fn run_confined_worker_with_bin(
    ai_osd_bin: &Path,
    repo_ro: &Path,
    overlay_rw: &Path,
    command: &WorkerCommand,
) -> Result<WorkerOutput, String> {
    let smt_cpus = probe_worker_smt_cpus();
    let spec = WorkerSandboxSpec {
        repo_ro_path: repo_ro,
        overlay_upper_rw: overlay_rw,
        smt_cpus: &smt_cpus,
    };
    validate_sandbox_spec(&spec)?;

    let mut args = vec![
        "--exec-confined-worker".to_string(),
        "--repo-ro".to_string(),
        repo_ro.to_string_lossy().to_string(),
        "--overlay-rw".to_string(),
        overlay_rw.to_string_lossy().to_string(),
        "--smt-cpus".to_string(),
        format_csv_cpus(&smt_cpus),
        "--".to_string(),
    ];
    args.extend(command.to_argv());

    let mut child = Command::new(ai_osd_bin)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn confined worker: {e}"))?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "worker stdout pipe missing".to_string())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "worker stderr pipe missing".to_string())?;
    let out_handle = std::thread::spawn(move || read_capped_to_string(stdout_pipe));
    let err_handle = std::thread::spawn(move || read_capped_to_string(stderr_pipe));

    let deadline = Instant::now() + WORKER_TIMEOUT;
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|e| format!("failed waiting for worker: {e}"))?
        {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("confined worker timed out".to_string());
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    let confined = stdout.contains("\"confined\":true");
    Ok(WorkerOutput {
        exit_code: status.code().unwrap_or(-1),
        stdout,
        stderr,
        confined,
    })
}

/// Runs `command` inside a confined child re-execed from the current `ai-osd` binary.
#[allow(dead_code)]
pub fn run_confined_worker(
    repo_ro: &Path,
    overlay_rw: &Path,
    command: &WorkerCommand,
) -> Result<WorkerOutput, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    run_confined_worker_with_bin(&exe, repo_ro, overlay_rw, command)
}

/// Executes compiler-reflex diagnostics strictly inside a confined ephemeral worker.
#[allow(dead_code)]
pub fn run_confined_compiler_reflex(
    repo_ro: &Path,
    overlay_rw: &Path,
) -> Result<Vec<compiler_reflex::CompilerDiagnostic>, String> {
    let output = run_confined_worker(repo_ro, overlay_rw, &WorkerCommand::CargoCheck)?;
    if !output.confined {
        return Err(format!("worker failed confinement: {}", output.stdout.trim()));
    }
    Ok(compiler_reflex::parse_cargo_json_errors(&output.stdout))
}

struct ParsedWorkerArgs {
    repo_ro: PathBuf,
    overlay_rw: PathBuf,
    smt_cpus: Vec<usize>,
    command: WorkerCommand,
}

fn parse_worker_cli_args(args: &[String]) -> Result<ParsedWorkerArgs, String> {
    let mut repo_ro: Option<PathBuf> = None;
    let mut overlay_rw: Option<PathBuf> = None;
    let mut smt_cpus: Option<Vec<usize>> = None;
    let mut idx = 0usize;
    let mut cmd_slice: &[String] = &[];

    while idx < args.len() {
        match args[idx].as_str() {
            "--exec-confined-worker" => idx += 1,
            "--repo-ro" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --repo-ro".to_string())?;
                repo_ro = Some(PathBuf::from(val));
                idx += 2;
            }
            "--overlay-rw" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --overlay-rw".to_string())?;
                overlay_rw = Some(PathBuf::from(val));
                idx += 2;
            }
            "--smt-cpus" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --smt-cpus".to_string())?;
                smt_cpus = Some(parse_csv_cpus(val)?);
                idx += 2;
            }
            "--" => {
                cmd_slice = &args[idx + 1..];
                break;
            }
            other => return Err(format!("unknown worker flag: {other}")),
        }
    }

    let repo_ro = repo_ro.ok_or_else(|| "missing --repo-ro".to_string())?;
    let overlay_rw = overlay_rw.ok_or_else(|| "missing --overlay-rw".to_string())?;
    let smt_cpus = smt_cpus.unwrap_or_else(probe_worker_smt_cpus);
    let command = WorkerCommand::parse_argv(cmd_slice)?;
    Ok(ParsedWorkerArgs {
        repo_ro,
        overlay_rw,
        smt_cpus,
        command,
    })
}

fn execute_allowlisted_command(command: &WorkerCommand, repo_ro: &Path, overlay_rw: &Path) -> i32 {
    match command {
        WorkerCommand::ProbeRead(path) => match std::fs::read_to_string(path) {
            Ok(content) => {
                println!(
                    "{{\"ok\":true,\"confined\":true,\"action\":\"probe-read\",\"bytes\":{}}}",
                    content.len()
                );
                0
            }
            Err(err) => {
                let raw = err.raw_os_error().map_or_else(|| "null".to_string(), |c| c.to_string());
                println!(
                    "{{\"ok\":false,\"confined\":true,\"action\":\"probe-read\",\"error\":\"{}\",\"raw_os_error\":{raw}}}",
                    json_escape(&err.to_string())
                );
                1
            }
        },
        WorkerCommand::ProbeWrite(path) => match std::fs::write(path, b"ai-os-sandbox-probe\n") {
            Ok(()) => {
                println!("{{\"ok\":true,\"confined\":true,\"action\":\"probe-write\"}}");
                0
            }
            Err(err) => {
                let raw = err.raw_os_error().map_or_else(|| "null".to_string(), |c| c.to_string());
                println!(
                    "{{\"ok\":false,\"confined\":true,\"action\":\"probe-write\",\"error\":\"{}\",\"raw_os_error\":{raw}}}",
                    json_escape(&err.to_string())
                );
                1
            }
        },
        WorkerCommand::ProbeConnect(addr_raw) => {
            let addr: SocketAddr = match addr_raw.parse() {
                Ok(parsed) => parsed,
                Err(err) => {
                    println!(
                        "{{\"ok\":false,\"confined\":true,\"action\":\"probe-connect\",\"connected\":false,\"error\":\"{}\"}}",
                        json_escape(&err.to_string())
                    );
                    return 2;
                }
            };
            match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
                Ok(_) => {
                    println!("{{\"ok\":true,\"confined\":true,\"action\":\"probe-connect\",\"connected\":true}}");
                    0
                }
                Err(err) => {
                    let raw = err
                        .raw_os_error()
                        .map_or_else(|| "null".to_string(), |c| c.to_string());
                    println!(
                        "{{\"ok\":false,\"confined\":true,\"action\":\"probe-connect\",\"connected\":false,\"error\":\"{}\",\"raw_os_error\":{raw}}}",
                        json_escape(&err.to_string())
                    );
                    1
                }
            }
        }
        WorkerCommand::CargoCheck => {
            let target_dir = overlay_rw.join("target");
            let status = Command::new("cargo")
                .args(["check", "--message-format=json"])
                .current_dir(repo_ro)
                .env("CARGO_TARGET_DIR", target_dir)
                .stdin(Stdio::null())
                .status();
            match status {
                Ok(s) => s.code().unwrap_or(1),
                Err(err) => {
                    eprintln!("confined cargo check failed: {err}");
                    1
                }
            }
        }
    }
}

/// CLI entrypoint for `ai-osd --exec-confined-worker ...`.
/// Always calls `confine_ephemeral_worker` before executing any target command.
pub fn exec_confined_worker_cli(args: &[String]) -> i32 {
    let parsed = match parse_worker_cli_args(args) {
        Ok(p) => p,
        Err(err) => {
            println!(
                "{{\"ok\":false,\"confined\":false,\"error\":\"{}\"}}",
                json_escape(&err)
            );
            return 2;
        }
    };
    let spec = WorkerSandboxSpec {
        repo_ro_path: &parsed.repo_ro,
        overlay_upper_rw: &parsed.overlay_rw,
        smt_cpus: &parsed.smt_cpus,
    };
    if let Err(err) = confine_ephemeral_worker(&spec) {
        println!(
            "{{\"ok\":false,\"confined\":false,\"error\":\"{}\"}}",
            json_escape(&err)
        );
        return 2;
    }
    execute_allowlisted_command(&parsed.command, &parsed.repo_ro, &parsed.overlay_rw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_command_allowlist_rejects_arbitrary_shell() {
        assert!(WorkerCommand::parse_argv(&[]).is_err());
        assert!(WorkerCommand::parse_argv(&["sh".to_string(), "-c".to_string()]).is_err());
        assert_eq!(
            WorkerCommand::parse_argv(&["cargo-check".to_string()]).unwrap(),
            WorkerCommand::CargoCheck
        );
        assert_eq!(
            WorkerCommand::parse_argv(&[
                "probe-read".to_string(),
                "/var/lib/ai-os/probe-input".to_string()
            ])
            .unwrap(),
            WorkerCommand::ProbeRead(PathBuf::from("/var/lib/ai-os/probe-input"))
        );
        assert!(parse_csv_cpus("0,8").is_ok());
        assert!(parse_csv_cpus("").is_err());
        assert!(parse_csv_cpus("bad").is_err());
        assert!(!probe_worker_smt_cpus().is_empty());
    }
}
