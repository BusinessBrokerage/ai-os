"""Live SSE background build runner for repo sync, Rust compile/recompile, CI, and OS export."""

from __future__ import annotations

import json
import os
import pathlib
import queue
import re
import shutil
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Iterator

from .escalation import build_escalation_pack
from .layers import ProfileManager, render_containerfile, render_lockfile
from .queue import TaskTicket


def _detect_ram_mb() -> int:
    if os.name != "nt":
        try:
            for line in pathlib.Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) // 1024
        except OSError:
            pass
        return 16384
    try:
        import ctypes

        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        stat = MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))
        return int(stat.ullTotalPhys // (1024 * 1024))
    except Exception:
        return 16384


_HOST_CAPS_TTL_S = 300.0
_HOST_CAPS_CACHE: tuple[float, dict[str, Any]] | None = None


def detect_host_capabilities(force: bool = False) -> dict[str, Any]:
    global _HOST_CAPS_CACHE
    now = time.monotonic()
    if not force and _HOST_CAPS_CACHE and (now - _HOST_CAPS_CACHE[0]) < _HOST_CAPS_TTL_S:
        return dict(_HOST_CAPS_CACHE[1])
    tools = {
        name: shutil.which(name) is not None
        for name in ("cargo", "git", "python", "python3", "wsl", "podman", "docker", "cmake", "ninja")
    }
    gpu_name = "unknown"
    vram_mb = 6144
    nvsmi = shutil.which("nvidia-smi")
    if nvsmi:
        try:
            proc = subprocess.run(
                [nvsmi, "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                first = proc.stdout.strip().splitlines()[0]
                parts = [p.strip() for p in first.split(",")]
                if len(parts) >= 2:
                    gpu_name = parts[0]
                    vram_mb = int(float(parts[1]))
        except Exception:
            pass
    caps = {
        "os": os.name,
        "cpu_threads": os.cpu_count() or 1,
        "ram_mb": _detect_ram_mb(),
        "gpu_name": gpu_name,
        "vram_mb": vram_mb,
        "tools": tools,
    }
    _HOST_CAPS_CACHE = (now, caps)
    return dict(caps)


@dataclass
class BuildJob:
    id: str
    recipe: str
    profile: str
    status: str = "running"  # running | passed | failed | cancelled | needs_linux_toolchain
    started_at: float = field(default_factory=time.time)
    finished_at: float = 0.0
    exit_code: int | None = None
    lines: list[str] = field(default_factory=list)
    _subs: list[queue.Queue[str | None]] = field(default_factory=list, repr=False)
    _proc: subprocess.Popen[str] | None = field(default=None, repr=False)
    _cancel: bool = False

    def to_summary(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "recipe": self.recipe,
            "profile": self.profile,
            "status": self.status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "exit_code": self.exit_code,
            "line_count": len(self.lines),
            "tail": self.lines[-40:],
        }


class JobManager:
    """Single-active-build serialized runner with SSE live output streaming."""

    RECIPES = ("repo-sync", "compile-rust", "recompile-rust", "local-ci", "export-bundle", "bootc-build")

    def __init__(self, repo_root: pathlib.Path) -> None:
        self.repo_root = repo_root.resolve()
        self._lock = threading.Lock()
        self._jobs: dict[str, BuildJob] = {}
        self._order: list[str] = []
        self._active_id: str | None = None

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            return [self._jobs[jid].to_summary() for jid in reversed(self._order[-20:])]

    def get_job(self, job_id: str) -> BuildJob:
        with self._lock:
            if job_id not in self._jobs:
                raise KeyError(f"job not found: {job_id}")
            return self._jobs[job_id]

    def _emit(self, job: BuildJob, line: str) -> None:
        clean = line.rstrip("\r\n")
        with self._lock:
            job.lines.append(clean)
            if len(job.lines) > 2000:
                job.lines = job.lines[-2000:]
            subs = list(job._subs)
        for q in subs:
            q.put(clean)

    def _finish(self, job: BuildJob, status: str, exit_code: int) -> None:
        with self._lock:
            job.status = status
            job.exit_code = exit_code
            job.finished_at = time.time()
            if self._active_id == job.id:
                self._active_id = None
            subs = list(job._subs)
        for q in subs:
            q.put(None)

    def subscribe(self, job_id: str) -> Iterator[str]:
        job = self.get_job(job_id)
        q: queue.Queue[str | None] = queue.Queue()
        with self._lock:
            snapshot = list(job.lines)
            done = job.status != "running"
            if not done:
                job._subs.append(q)
        for line in snapshot:
            yield line
        if done:
            return
        while True:
            item = q.get()
            if item is None:
                break
            yield item

    def cancel(self, job_id: str) -> dict[str, Any]:
        job = self.get_job(job_id)
        with self._lock:
            job._cancel = True
            proc = job._proc
        if proc and proc.poll() is None:
            proc.terminate()
        return {"ok": True, "job_id": job_id}

    def start_job(
        self,
        recipe: str,
        profile: str = "default",
        custom_cmd: list[str] | None = None,
        job_id: str | None = None,
    ) -> BuildJob:
        if custom_cmd is None and recipe not in self.RECIPES:
            raise ValueError(f"unknown recipe: {recipe!r}")
        with self._lock:
            if self._active_id is not None:
                raise RuntimeError(f"another build job is already running: {self._active_id}")
            if job_id is None:
                job_id = uuid.uuid4().hex[:10]
            elif (not isinstance(job_id, str) or not re.fullmatch(r"[\w.-]{1,64}", job_id)
                  or job_id in self._jobs):
                raise ValueError(f"invalid or duplicate job id: {job_id!r}")
            job = BuildJob(id=job_id, recipe=recipe, profile=profile)
            self._jobs[job_id] = job
            self._order.append(job_id)
            self._active_id = job_id

        thread = threading.Thread(
            target=self._run_worker,
            args=(job, custom_cmd),
            daemon=True,
        )
        thread.start()
        return job

    def _run_subprocess(self, job: BuildJob, cmd: list[str], cwd: pathlib.Path | None = None) -> int:
        self._emit(job, f"$ {' '.join(cmd)}")
        proc = subprocess.Popen(
            cmd,
            cwd=cwd or self.repo_root,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        with self._lock:
            job._proc = proc
        assert proc.stdout is not None
        try:
            for line in proc.stdout:
                self._emit(job, line)
                if job._cancel:
                    proc.terminate()
                    break
            rc = proc.wait()
        finally:
            proc.stdout.close()
        with self._lock:
            job._proc = None
        return rc

    def _run_worker(self, job: BuildJob, custom_cmd: list[str] | None) -> None:
        try:
            if custom_cmd is not None:
                rc = self._run_subprocess(job, custom_cmd)
                self._finish(job, "cancelled" if job._cancel else ("passed" if rc == 0 else "failed"), rc)
                return

            pm = ProfileManager(self.repo_root)
            if job.recipe == "compile-rust":
                rc = self._run_subprocess(job, ["cargo", "build", "--release", "--workspace"])
                self._finish(job, "cancelled" if job._cancel else ("passed" if rc == 0 else "failed"), rc)
                return

            if job.recipe == "recompile-rust":
                rc1 = self._run_subprocess(job, ["cargo", "clean"])
                if rc1 != 0 or job._cancel:
                    self._finish(job, "cancelled" if job._cancel else "failed", rc1)
                    return
                rc2 = self._run_subprocess(job, ["cargo", "build", "--release", "--workspace"])
                self._finish(job, "cancelled" if job._cancel else ("passed" if rc2 == 0 else "failed"), rc2)
                return

            if job.recipe == "local-ci":
                if os.name == "nt":
                    cmd = [
                        "powershell.exe",
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        str(self.repo_root / "scripts" / "local-ci.ps1"),
                    ]
                else:
                    cmd = ["sh", str(self.repo_root / "scripts" / "local-ci.sh")]
                rc = self._run_subprocess(job, cmd)
                self._finish(job, "cancelled" if job._cancel else ("passed" if rc == 0 else "failed"), rc)
                return

            if job.recipe == "repo-sync":
                layers = pm.load_layers(job.profile)
                repos_dir = self.repo_root / "projects" / job.profile / "repos"
                repos_dir.mkdir(parents=True, exist_ok=True)
                for layer in layers:
                    if job._cancel:
                        self._finish(job, "cancelled", 130)
                        return
                    if not layer.enabled or not layer.repo_url:
                        continue
                    dest = repos_dir / layer.id
                    if dest.exists():
                        self._emit(job, f"[SYNC] Fetching {layer.id} ({layer.ref})")
                        rc = self._run_subprocess(job, ["git", "-C", str(dest), "fetch", "--depth", "1", "origin", layer.ref])
                    else:
                        self._emit(job, f"[SYNC] Cloning {layer.id} from {layer.repo_url}")
                        rc = self._run_subprocess(
                            job,
                            ["git", "clone", "--depth", "1", "--branch", layer.ref, layer.repo_url, str(dest)],
                        )
                    if rc != 0:
                        self._emit(job, f"[WARN] Sync failed for {layer.id} (exit {rc})")
                        self._finish(job, "failed", rc)
                        return
                self._emit(job, "[OK] All enabled layered repositories synced.")
                self._finish(job, "passed", 0)
                return

            if job.recipe == "export-bundle":
                layers = pm.load_layers(job.profile)
                dist = self.repo_root / "projects" / job.profile / "dist"
                (dist / "os").mkdir(parents=True, exist_ok=True)
                (dist / "config").mkdir(parents=True, exist_ok=True)
                cf = render_containerfile(job.profile, layers)
                (dist / "os" / "Containerfile").write_bytes(cf.encode("utf-8"))
                lock = render_lockfile(job.profile, layers)
                (dist / "config" / "layers.lock.json").write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
                for rel in ("benchmarks/models.manifest.json", ".github/workflows/ci-bootc.yml"):
                    src = self.repo_root / rel
                    if src.exists():
                        dst = dist / rel
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(src, dst)
                for folder in ("os/systemd", "os/udev", "os/scripts"):
                    src_d = self.repo_root / folder
                    if src_d.exists():
                        shutil.copytree(src_d, dist / folder, dirs_exist_ok=True)
                self._emit(job, "[OK] Included systemd units, udev rules, and bootstrap-bazzite-dualboot.sh.")
                (dist / "BUILD_INSTRUCTIONS.md").write_text(
                    f"# Production Bundle — {job.profile}\n\n"
                    "## Build Immutable bootc OCI Image (Linux / WSL2)\n"
                    "```bash\npodman build -f os/Containerfile -t localhost/ai-os-"
                    f"{job.profile}:latest .\n```\n\n"
                    "## Generate Bootable ISO\n"
                    "Use `bootc-image-builder` or push to GitHub to run `.github/workflows/ci-bootc.yml`.\n",
                    encoding="utf-8",
                )
                self._emit(job, f"[OK] Exported production bundle to {dist}")
                self._finish(job, "passed", 0)
                return

            if job.recipe == "bootc-build":
                if not shutil.which("podman"):
                    self._emit(job, "[PREREQUISITE] `podman` not found on this host.")
                    self._emit(job, "Windows hosts need WSL2 + podman OR push to GitHub to run .github/workflows/ci-bootc.yml.")
                    self._emit(job, "Tip: run `Export Production Bundle` first to generate os/Containerfile.")
                    self._finish(job, "needs_linux_toolchain", 2)
                    return
                rc = self._run_subprocess(
                    job,
                    ["podman", "build", "-f", "os/Containerfile", "-t", f"localhost/ai-os-{job.profile}:dev", "."],
                )
                self._finish(job, "cancelled" if job._cancel else ("passed" if rc == 0 else "failed"), rc)
                return
        except Exception as exc:
            self._emit(job, f"[ERROR] {exc}")
            self._finish(job, "failed", 1)

    def diagnose_failure(self, job_id: str, backend: Any) -> dict[str, Any]:
        job = self.get_job(job_id)
        err_tail = "\n".join(job.lines[-40:])
        healthy, detail = backend.health_check()
        if not healthy:
            fake_ticket = TaskTicket(
                id=f"BUILD-{job.id}",
                title=f"Build failure: {job.recipe}",
                tier="tier2_builder",
                target_files=["os/Containerfile"],
                goal=f"Fix failed build recipe {job.recipe}",
                verify_cmd=job.recipe,
                attempts=1,
            )
            esc_path = build_escalation_pack(
                self.repo_root,
                fake_ticket,
                "",
                err_tail,
                self.repo_root / "tools" / "ai_forge" / "escalations",
                reason="local_backend_offline_build_failure",
            )
            return {"ok": False, "status": "backend_offline", "error": detail, "escalation_pack": str(esc_path)}

        prompt = (
            f"Diagnose this failed AI-OS build job (`{job.recipe}`, exit {job.exit_code}). "
            "Provide root cause and the exact smallest fix in under 200 words.\n\n"
            f"```text\n{err_tail}\n```"
        )
        res = backend.generate(prompt)
        if not res.ok:
            return {"ok": False, "status": "failed", "error": res.error}
        return {"ok": True, "status": "diagnosed", "model": res.model, "diagnosis": res.content}
