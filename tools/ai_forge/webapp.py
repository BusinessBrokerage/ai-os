"""AI-OS Studio loopback-only REST + SSE server (pure Python stdlib, 0 external CDNs)."""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from .backends import DryRunBackend, LocalGatewayBackend
from .build_runner import JobManager, detect_host_capabilities
from .discovery import RepoDiscovery
from .engine import ForgeEngine
from .layers import LayerSpec, ProfileManager, render_containerfile, validate_layers
from .model_manager import ModelManager
from .policy import estimate_tokens, prompt_limit_for_tier, validate_endpoint, validate_ticket_for_local
from .queue import TaskTicket
from .research_radar import ResearchRadar
from .self_upgrade import SelfUpgrader

_ALLOWED_ORIGIN_HOSTS = ("127.0.0.1", "localhost", "::1")
_UI_DIR = pathlib.Path(__file__).resolve().parent / "ui"
_STATIC_ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
}


def _origin_allowed(origin: str | None) -> bool:
    if not origin:
        return True
    parsed = urlparse(origin)
    return (parsed.hostname or "").lower() in _ALLOWED_ORIGIN_HOSTS


def _autodetect_local_llm() -> tuple[str, str]:
    """Probes clean llama-server (:8080) then leased local gateway (:12349) with short timeout."""
    candidates = (
        ("http://127.0.0.1:8080/health", "http://127.0.0.1:8080/v1/chat/completions", "daily-flow"),
        ("http://127.0.0.1:12349/health", "http://127.0.0.1:12349/v1/chat/completions", "qwen3.5-4b-mtp@q4_k_m"),
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for health_url, chat_url, model_id in candidates:
        try:
            with opener.open(health_url, timeout=0.25) as resp:
                if 200 <= resp.status < 300:
                    return chat_url, model_id
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return chat_url, model_id
        except (urllib.error.URLError, TimeoutError, OSError):
            continue
    return "http://127.0.0.1:8080/v1/chat/completions", "daily-flow"


def _detect_github_repo(root: pathlib.Path) -> str | None:
    """Extracts `owner/repo` from the git `origin` remote URL, if it points to GitHub."""
    try:
        res = subprocess.run(
            ["git", "remote", "get-url", "origin"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    url = res.stdout.strip()
    m = re.search(r"github\.com[:/]([^/\s]+/[^/\s]+?)(?:\.git)?/?$", url)
    return m.group(1) if m else None


_CI_TTL_SECONDS = 45.0
_CI_ETAG_CACHE: dict[str, tuple[str, dict[str, Any]]] = {}
_CI_STATUS_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_GH_RATE_LIMITED_UNTIL = 0.0


def _gh_cli_get_json(api_path: str, timeout: float = 10.0) -> dict[str, Any] | None:
    """Fallback to local authenticated `gh api` (never reads or logs tokens) on HTTP 403."""
    plugin_gh = pathlib.Path.home() / ".gemini" / "config" / "plugins" / "github" / "skills" / "github" / "scripts" / "gh.cmd"
    gh_bin = str(plugin_gh) if plugin_gh.exists() else (shutil.which("gh") or "")
    if not gh_bin:
        return None
    try:
        res = subprocess.run(
            [gh_bin, "api", api_path],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0 or not res.stdout.strip():
        return None
    try:
        data = json.loads(res.stdout)
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        return None


def _gh_get_json(url: str, timeout: float = 5.0) -> dict[str, Any]:
    global _GH_RATE_LIMITED_UNTIL
    if time.monotonic() < _GH_RATE_LIMITED_UNTIL and url.startswith("https://api.github.com/"):
        fallback = _gh_cli_get_json(url.removeprefix("https://api.github.com/"))
        if fallback is not None:
            _CI_ETAG_CACHE[url] = ("", fallback)
            return fallback
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "ai-os-studio",
    }
    cached = _CI_ETAG_CACHE.get(url)
    if cached and cached[0]:
        headers["If-None-Match"] = cached[0]
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            etag = resp.headers.get("ETag") or ""
            _CI_ETAG_CACHE[url] = (etag, data)
            return data
    except urllib.error.HTTPError as exc:
        if exc.code == 304 and cached:
            return cached[1]
        if exc.code == 403 and url.startswith("https://api.github.com/"):
            _GH_RATE_LIMITED_UNTIL = time.monotonic() + 600.0
            fallback = _gh_cli_get_json(url.removeprefix("https://api.github.com/"))
            if fallback is not None:
                _CI_ETAG_CACHE[url] = ("", fallback)
                return fallback
        raise


def _iso_duration_s(started_at: str | None, completed_at: str | None) -> int | None:
    if not started_at:
        return None
    try:
        t0 = datetime.fromisoformat(str(started_at).replace("Z", "+00:00"))
        t1 = (
            datetime.fromisoformat(str(completed_at).replace("Z", "+00:00"))
            if completed_at
            else datetime.now(t0.tzinfo)
        )
        return max(0, int((t1 - t0).total_seconds()))
    except ValueError:
        return None


def _fetch_ci_logs(root: pathlib.Path, job_id: str, tail: int = 60) -> dict[str, Any]:
    if not job_id or not job_id.isdigit():
        return {"ok": False, "error": "invalid job_id", "lines": []}
    repo = _detect_github_repo(root)
    if not repo:
        return {"ok": False, "error": "no GitHub origin remote configured", "lines": []}
    plugin_gh = pathlib.Path.home() / ".gemini" / "config" / "plugins" / "github" / "skills" / "github" / "scripts" / "gh.cmd"
    gh_bin = str(plugin_gh) if plugin_gh.exists() else (shutil.which("gh") or "")
    if not gh_bin:
        return {"ok": False, "error": "gh CLI not available for job logs", "lines": []}
    try:
        res = subprocess.run(
            [gh_bin, "api", f"repos/{repo}/actions/jobs/{job_id}/logs"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "error": str(exc), "lines": []}
    if res.returncode != 0 or not res.stdout.strip():
        return {
            "ok": False,
            "pending": True,
            "error": "Job is still running — GitHub releases job logs once the job finishes.",
            "lines": [],
        }
    lines = res.stdout.splitlines()[-max(1, min(tail, 200)):]
    return {"ok": True, "job_id": job_id, "lines": lines}


def _find_gh_bin() -> str:
    plugin_gh = (
        pathlib.Path.home()
        / ".gemini"
        / "config"
        / "plugins"
        / "github"
        / "skills"
        / "github"
        / "scripts"
        / "gh.cmd"
    )
    return str(plugin_gh) if plugin_gh.exists() else (shutil.which("gh") or "")


def _trigger_ci_build(root: pathlib.Path) -> dict[str, Any]:
    repo = _detect_github_repo(root)
    if not repo:
        return {"ok": False, "error": "no GitHub origin remote configured"}
    gh_bin = _find_gh_bin()
    if not gh_bin:
        return {"ok": False, "error": "gh CLI not available to trigger workflow"}
    try:
        res = subprocess.run(
            [gh_bin, "workflow", "run", "ci-bootc.yml", "--repo", repo],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "error": str(exc)}
    if res.returncode != 0:
        return {"ok": False, "error": (res.stderr or res.stdout or "workflow run failed").strip()}
    _CI_STATUS_CACHE.pop(repo, None)
    _CI_ETAG_CACHE.clear()
    return {"ok": True, "repo": repo, "message": "Triggered ci-bootc.yml cloud build"}


def _read_md_title(path: pathlib.Path, text: str) -> str:
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("# "):
            return s[2:].strip()
    return path.stem.replace("-", " ").replace("_", " ").title()


def _collect_knowledge(root: pathlib.Path, profiles: ProfileManager, profile: str) -> dict[str, Any]:
    try:
        layers = profiles.load_layers(profile)
    except (KeyError, ValueError):
        layers = []
    installed_layers = [l.to_dict() for l in layers if l.enabled]
    available_layers = [l.to_dict() for l in layers if not l.enabled]

    research_packets: list[dict[str, str]] = []
    research_dir = root / "docs" / "research"
    if research_dir.exists():
        for md in sorted(research_dir.glob("*.md"), key=lambda p: p.name, reverse=True):
            try:
                text = md.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            preview_lines = [
                ln.strip()
                for ln in text.splitlines()
                if ln.strip() and not ln.strip().startswith("#") and not ln.strip().startswith("```")
            ]
            research_packets.append(
                {
                    "name": md.name,
                    "title": _read_md_title(md, text),
                    "preview": " ".join(preview_lines[:2])[:180],
                    "content": text[:8000],
                }
            )

    docs: list[dict[str, str]] = []
    doc_paths: list[pathlib.Path] = []
    arch = root / "docs" / "ARCHITECTURE.md"
    if arch.exists():
        doc_paths.append(arch)
    roadmap = root / "docs" / "ROADMAP.md"
    if roadmap.exists():
        doc_paths.append(roadmap)
    adr_dir = root / "docs" / "adr"
    if adr_dir.exists():
        doc_paths.extend(sorted(adr_dir.glob("*.md")))
    for md in doc_paths:
        try:
            text = md.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = md.relative_to(root).as_posix()
        docs.append(
            {
                "name": rel,
                "title": _read_md_title(md, text),
                "preview": rel,
                "content": text[:8000],
            }
        )

    return {
        "ok": True,
        "profile": profile,
        "installed_layers": installed_layers,
        "available_layers": available_layers,
        "research_packets": research_packets,
        "docs": docs,
    }


def _fetch_ci_status(root: pathlib.Path) -> dict[str, Any]:
    """Fetches latest GitHub Actions runs + live job/step progress with ETag + TTL caching."""
    repo = _detect_github_repo(root)
    if not repo:
        return {"ok": False, "repo": None, "error": "no GitHub origin remote configured", "runs": []}
    now = time.monotonic()
    cached_status = _CI_STATUS_CACHE.get(repo)
    if cached_status and (now - cached_status[0]) < _CI_TTL_SECONDS:
        return cached_status[1]
    try:
        runs_data = _gh_get_json(f"https://api.github.com/repos/{repo}/actions/runs?per_page=3")
        raw_runs = runs_data.get("workflow_runs") or []
        runs = [
            {
                "id": r.get("id"),
                "name": r.get("name"),
                "display_title": r.get("display_title"),
                "head_branch": r.get("head_branch"),
                "head_sha": str(r.get("head_sha") or "")[:7],
                "status": r.get("status"),
                "conclusion": r.get("conclusion"),
                "created_at": r.get("created_at"),
                "updated_at": r.get("updated_at"),
                "html_url": r.get("html_url"),
            }
            for r in raw_runs
        ]
        jobs: list[dict[str, Any]] = []
        if runs and runs[0].get("id"):
            jobs_data = _gh_get_json(
                f"https://api.github.com/repos/{repo}/actions/runs/{runs[0]['id']}/jobs?per_page=20"
            )
            for j in jobs_data.get("jobs") or []:
                steps = [
                    {
                        "name": s.get("name"),
                        "status": s.get("status"),
                        "conclusion": s.get("conclusion"),
                        "started_at": s.get("started_at"),
                        "completed_at": s.get("completed_at"),
                        "duration_s": _iso_duration_s(s.get("started_at"), s.get("completed_at")),
                    }
                    for s in (j.get("steps") or [])
                ]
                active_step = next((s["name"] for s in steps if s.get("status") == "in_progress"), None)
                jobs.append(
                    {
                        "id": j.get("id"),
                        "name": j.get("name"),
                        "status": j.get("status"),
                        "conclusion": j.get("conclusion"),
                        "started_at": j.get("started_at"),
                        "completed_at": j.get("completed_at"),
                        "duration_s": _iso_duration_s(j.get("started_at"), j.get("completed_at")),
                        "active_step": active_step,
                        "steps": steps,
                    }
                )
        payload: dict[str, Any] = {"ok": True, "repo": repo, "runs": runs, "jobs": jobs}
        _CI_STATUS_CACHE[repo] = (now, payload)
        return payload
    except urllib.error.HTTPError as exc:
        if exc.code == 403 and cached_status:
            stale = dict(cached_status[1])
            stale["stale"] = True
            stale["warning"] = "GitHub API rate limit reached; showing last cached status"
            return stale
        return {"ok": False, "repo": repo, "error": str(exc), "runs": [], "jobs": []}
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "repo": repo, "error": str(exc), "runs": [], "jobs": []}


def _load_saved_settings(settings_path: pathlib.Path) -> dict[str, str]:
    if not settings_path.exists():
        return {}
    try:
        raw = json.loads(settings_path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_settings(settings_path: pathlib.Path, endpoint: str, model: str) -> None:
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = settings_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps({"endpoint": endpoint, "model": model}, indent=2) + "\n", encoding="utf-8")
    tmp.replace(settings_path)


def create_server(
    repo_root: pathlib.Path,
    host: str = "127.0.0.1",
    port: int = 8795,
    endpoint: str = "",
    model: str = "",
) -> ThreadingHTTPServer:
    root = repo_root.resolve()
    settings_path = root / "tools" / "ai_forge" / "state" / "settings.json"
    saved = _load_saved_settings(settings_path)
    env_ep = os.environ.get("AI_OS_LLM_ENDPOINT") or os.environ.get("AI_FORGE_ENDPOINT")
    env_model = os.environ.get("AI_OS_LLM_MODEL") or os.environ.get("AI_FORGE_MODEL")

    if endpoint or env_ep or saved.get("endpoint"):
        init_ep = endpoint or env_ep or str(saved["endpoint"])
        init_model = model or env_model or str(saved.get("model") or "daily-flow")
    else:
        init_ep, init_model = _autodetect_local_llm()
        if model or env_model:
            init_model = model or str(env_model)

    state = {"endpoint": init_ep, "model": init_model}
    profiles = ProfileManager(root)
    jobs = JobManager(root)
    models = ModelManager(root)

    class StudioHandler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:  # noqa: A002
            pass

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any]:
            n = int(self.headers.get("Content-Length", 0))
            if n <= 0 or n > 200_000:
                return {}
            return json.loads(self.rfile.read(n).decode("utf-8"))

        def _guard_origin(self) -> bool:
            if not _origin_allowed(self.headers.get("Origin")):
                self._send_json(403, {"ok": False, "error": "cross-origin request blocked"})
                return False
            return True

        def _gateway(self) -> tuple[bool, str]:
            try:
                gw = LocalGatewayBackend(endpoint=state["endpoint"], model=state["model"])
                return gw.health_check()
            except ValueError as exc:
                return False, str(exc)

        def do_GET(self) -> None:  # noqa: N802
            if not self._guard_origin():
                return
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            profile = str((qs.get("profile") or ["default"])[0])

            if path in _STATIC_ASSETS:
                fname, ctype = _STATIC_ASSETS[path]
                asset = _UI_DIR / fname
                if not asset.exists():
                    self._send_json(404, {"ok": False, "error": f"missing UI asset: {fname}"})
                    return
                raw = asset.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)
                return

            if path == "/api/studio-id":
                self._send_json(
                    200,
                    {
                        "service": "ai-os-studio",
                        "version": "2.4.0",
                        "port": self.server.server_address[1],
                    },
                )
                return

            if path == "/api/state":
                engine = ForgeEngine(root)
                healthy, detail = self._gateway()
                self._send_json(
                    200,
                    {
                        "health": {"healthy": healthy, "detail": detail},
                        "endpoint": state["endpoint"],
                        "model": state["model"],
                        "ledger": engine.ledger.summary(),
                        "tickets": [t.to_dict() for t in engine.queue.list_tickets()],
                    },
                )
                return

            if path == "/api/overview":
                engine = ForgeEngine(root)
                radar = ResearchRadar(root)
                healthy, detail = self._gateway()
                self._send_json(
                    200,
                    {
                        "profiles": profiles.list_profiles(),
                        "host": detect_host_capabilities(),
                        "health": {"healthy": healthy, "detail": detail},
                        "endpoint": state["endpoint"],
                        "model": state["model"],
                        "ledger": engine.ledger.summary(),
                        "radar": radar.get_meta(),
                    },
                )
                return

            if path == "/api/layers":
                try:
                    layers = profiles.load_layers(profile)
                    self._send_json(
                        200,
                        {
                            "profile": profile,
                            "layers": [l.to_dict() for l in layers],
                            "warnings": validate_layers(layers),
                        },
                    )
                except (KeyError, ValueError) as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                return

            if path == "/api/layers/containerfile":
                try:
                    layers = profiles.load_layers(profile)
                    self._send_json(
                        200,
                        {"ok": True, "profile": profile, "containerfile": render_containerfile(profile, layers)},
                    )
                except (KeyError, ValueError) as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                return

            if path == "/api/research":
                radar = ResearchRadar(root)
                try:
                    layers = profiles.load_layers(profile)
                except (KeyError, ValueError):
                    layers = []
                self._send_json(
                    200,
                    {
                        "meta": radar.get_meta(),
                        "state": radar.list_state(),
                        "layers": [l.to_dict() for l in layers],
                        "packets": radar.list_packets(),
                    },
                )
                return

            if path == "/api/research/scheduler":
                radar = ResearchRadar(root)
                self._send_json(
                    200,
                    {
                        "windows": radar.render_scheduler_script("windows"),
                        "linux": radar.render_scheduler_script("linux"),
                    },
                )
                return

            if path == "/api/models":
                ext = str((qs.get("external") or ["0"])[0]) == "1"
                host_info = detect_host_capabilities()
                self._send_json(
                    200,
                    {
                        "models": models.list_catalog(
                            vram_mb=host_info["vram_mb"],
                            ram_mb=host_info["ram_mb"],
                            external_monitor=ext,
                        )
                    },
                )
                return

            if path == "/api/self-upgrade/status":
                self._send_json(200, SelfUpgrader(root).check_studio_status())
                return

            if path == "/api/knowledge":
                self._send_json(200, _collect_knowledge(root, profiles, profile))
                return

            if path == "/api/ci-status":
                self._send_json(200, _fetch_ci_status(root))
                return

            if path == "/api/ci-logs":
                job_id = str((qs.get("job_id") or [""])[0]).strip()
                self._send_json(200, _fetch_ci_logs(root, job_id))
                return

            if path == "/api/jobs":
                self._send_json(200, {"jobs": jobs.list_jobs()})
                return

            if path.startswith("/api/jobs/") and path.endswith("/stream"):
                job_id = path.split("/")[3]
                try:
                    stream = jobs.subscribe(job_id)
                except KeyError as exc:
                    self._send_json(404, {"ok": False, "error": str(exc)})
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                try:
                    for line in stream:
                        payload = f"data: {line}\n\n".encode("utf-8")
                        self.wfile.write(payload)
                        self.wfile.flush()
                    summary = json.dumps(jobs.get_job(job_id).to_summary())
                    self.wfile.write(f"event: done\ndata: {summary}\n\n".encode("utf-8"))
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                return

            self._send_json(404, {"ok": False, "error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._guard_origin():
                return
            try:
                body = self._read_json()
            except json.JSONDecodeError:
                self._send_json(400, {"ok": False, "error": "invalid json"})
                return

            path = urlparse(self.path).path
            engine = ForgeEngine(root)
            try:
                if path == "/api/ci-trigger":
                    self._send_json(200, _trigger_ci_build(root))
                    return

                if path == "/api/ci-diagnose":
                    job_id = str(body.get("job_id", "")).strip()
                    logs = _fetch_ci_logs(root, job_id, tail=60)
                    if not logs.get("ok"):
                        self._send_json(200, {"ok": False, "error": logs.get("error", "logs unavailable")})
                        return
                    gw = LocalGatewayBackend(endpoint=state["endpoint"], model=state["model"])
                    healthy, detail = gw.health_check()
                    if not healthy:
                        self._send_json(
                            200,
                            {
                                "ok": False,
                                "error": f"Local AI is offline ({detail}). Start your local model server to diagnose for 0 cloud tokens.",
                            },
                        )
                        return
                    snippet = "\n".join(logs.get("lines") or [])
                    prompt = (
                        "Analyze this GitHub Actions bootc build log tail and reply in 3 concise bullets:\n"
                        "1) Root cause\n2) Exact file/line or package involved\n3) Minimal fix\n\n"
                        f"```text\n{snippet}\n```"
                    )
                    result = gw.generate(prompt)
                    if not result.ok:
                        self._send_json(200, {"ok": False, "error": result.error or "Local AI diagnosis failed"})
                        return
                    self._send_json(
                        200,
                        {"ok": True, "model": result.model, "diagnosis": result.content.strip()},
                    )
                    return

                if path == "/api/discover":
                    query = str(body.get("query", "")).strip()
                    source = str(body.get("source", "github")).strip().lower()
                    use_ai = bool(body.get("use_ai", False))
                    disc = RepoDiscovery()
                    items = (
                        disc.search_crates(query)
                        if source == "crates"
                        else disc.search_github(query)
                    )
                    rec = None
                    if use_ai and items:
                        gw = LocalGatewayBackend(endpoint=state["endpoint"], model=state["model"])
                        rec = disc.recommend_with_local_ai(query, items, gw)
                    self._send_json(200, {"ok": True, "source": source, "items": items, "recommendation": rec})
                    return

                if path == "/api/layers/upgrade-pin":
                    res = SelfUpgrader(root).upgrade_layer_pin(
                        profile=str(body.get("profile", "default")),
                        layer_id=str(body.get("layer_id", "")),
                        new_ref=str(body.get("new_ref", "")),
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/research/smart-refresh":
                    profile = str(body.get("profile", "default"))
                    layers = profiles.load_layers(profile)
                    radar = ResearchRadar(root)
                    scanned = radar.scan_layers(layers)
                    distilled: list[dict[str, Any]] = []
                    gw = LocalGatewayBackend(endpoint=state["endpoint"], model=state["model"])
                    healthy, _ = gw.health_check()
                    if healthy:
                        by_id = {l.id: l for l in layers}
                        st_map = {s["layer_id"]: s for s in radar.list_state()}
                        updates = [r for r in scanned if r.get("status") == "UPDATE_AVAILABLE"][:2]
                        for u in updates:
                            lid = u["layer_id"]
                            if lid in by_id:
                                d = radar.distill_update(
                                    by_id[lid],
                                    latest_ref=u.get("latest_ref", ""),
                                    release_notes=st_map.get(lid, {}).get("latest_notes", ""),
                                    backend=gw,
                                )
                                distilled.append({"layer_id": lid, **d})
                    self._send_json(
                        200,
                        {"ok": True, "scanned": len(scanned), "distilled": distilled, "results": scanned},
                    )
                    return

                if path == "/api/self-upgrade/apply":
                    self._send_json(200, SelfUpgrader(root).apply_studio_upgrade(run_ci=True))
                    return

                if path == "/api/settings":
                    new_ep = str(body.get("endpoint", "")).strip()
                    new_model = str(body.get("model", "")).strip()
                    if new_ep:
                        if "://" not in new_ep:
                            new_ep = "http://" + new_ep
                        validate_endpoint(new_ep)
                        state["endpoint"] = new_ep
                    if new_model:
                        state["model"] = new_model
                    _save_settings(settings_path, state["endpoint"], state["model"])
                    self._send_json(
                        200,
                        {"ok": True, "endpoint": state["endpoint"], "model": state["model"]},
                    )
                    return

                if path == "/api/settings/autodetect":
                    det_ep, det_model = _autodetect_local_llm()
                    state["endpoint"] = det_ep
                    state["model"] = det_model
                    _save_settings(settings_path, det_ep, det_model)
                    healthy, detail = self._gateway()
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "healthy": healthy,
                            "detail": detail,
                            "endpoint": det_ep,
                            "model": det_model,
                        },
                    )
                    return

                if path == "/api/profiles":
                    name = str(body.get("name", ""))
                    base = str(body.get("base_profile", "default"))
                    created = profiles.create_profile(name, base_profile=base)
                    self._send_json(200, {"ok": True, "profile": created.name})
                    return

                if path == "/api/layers/toggle":
                    profile = str(body.get("profile", "default"))
                    lid = str(body.get("layer_id", ""))
                    if "ref" in body:
                        layers = profiles.update_ref(profile, lid, str(body["ref"]))
                    else:
                        layers = profiles.toggle_layer(profile, lid, bool(body.get("enabled", True)))
                    self._send_json(
                        200,
                        {"ok": True, "layers": [l.to_dict() for l in layers], "warnings": validate_layers(layers)},
                    )
                    return

                if path == "/api/layers/add":
                    profile = str(body.get("profile", "default"))
                    spec = LayerSpec.from_dict(body)
                    layers = profiles.add_layer(profile, spec)
                    self._send_json(
                        200,
                        {"ok": True, "layers": [l.to_dict() for l in layers], "warnings": validate_layers(layers)},
                    )
                    return

                if path == "/api/research/scan":
                    profile = str(body.get("profile", "default"))
                    radar = ResearchRadar(root)
                    scanned = radar.scan_layers(profiles.load_layers(profile))
                    self._send_json(200, {"ok": True, "results": scanned})
                    return

                if path == "/api/research/distill":
                    profile = str(body.get("profile", "default"))
                    lid = str(body.get("layer_id", ""))
                    layers = profiles.load_layers(profile)
                    match = next((l for l in layers if l.id == lid), None)
                    if not match:
                        self._send_json(404, {"ok": False, "error": f"layer not found: {lid}"})
                        return
                    radar = ResearchRadar(root)
                    st = next((s for s in radar.list_state() if s["layer_id"] == lid), {})
                    gw = LocalGatewayBackend(endpoint=state["endpoint"], model=state["model"])
                    res = radar.distill_update(
                        match,
                        latest_ref=st.get("latest_ref") or match.ref,
                        release_notes=st.get("latest_notes", ""),
                        backend=gw,
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/models/verify":
                    res = models.verify_local_file(
                        str(body.get("filename", "")), str(body.get("sha256", ""))
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/models/download":
                    res = models.download_model(
                        url=str(body.get("url", "")),
                        filename=str(body.get("filename", "")),
                        expected_sha256=str(body.get("sha256", "")),
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/jobs/start":
                    recipe = str(body.get("recipe", ""))
                    profile = str(body.get("profile", "default"))
                    job = jobs.start_job(recipe=recipe, profile=profile)
                    self._send_json(200, {"ok": True, "job": job.to_summary()})
                    return

                if path.startswith("/api/jobs/") and path.endswith("/cancel"):
                    job_id = path.split("/")[3]
                    self._send_json(200, jobs.cancel(job_id))
                    return

                if path.startswith("/api/jobs/") and path.endswith("/diagnose"):
                    job_id = path.split("/")[3]
                    gw = LocalGatewayBackend(endpoint=state["endpoint"], model=state["model"])
                    self._send_json(200, jobs.diagnose_failure(job_id, gw))
                    return

                if path == "/api/check-policy":
                    ticket = engine.queue.get(str(body.get("ticket_id", "")))
                    violations = validate_ticket_for_local(ticket.to_dict())
                    est_tok = 0
                    budget_err = ""
                    if not violations:
                        try:
                            est_tok = estimate_tokens(engine.build_prompt(ticket))
                        except ValueError as exc:
                            budget_err = str(exc)
                    self._send_json(
                        200,
                        {
                            "ticket_id": ticket.id,
                            "status": "LOCAL_SAFE" if (not violations and not budget_err) else "ESCALATE_CLOUD",
                            "estimated_prompt_tokens": est_tok,
                            "tier_token_limit": prompt_limit_for_tier(ticket.tier),
                            "violations": violations + ([budget_err] if budget_err else []),
                        },
                    )
                    return

                if path == "/api/run":
                    ticket_id = str(body.get("ticket_id", ""))
                    mode = str(body.get("backend", "local"))
                    backend: Any = (
                        DryRunBackend(simulate_mode="pass")
                        if mode == "dry-run"
                        else LocalGatewayBackend(endpoint=state["endpoint"], model=state["model"])
                    )
                    self._send_json(200, engine.run_ticket(ticket_id, backend))
                    return

                if path == "/api/reset":
                    t = engine.queue.reset(str(body.get("ticket_id", "")))
                    self._send_json(200, {"ok": True, "ticket_id": t.id, "status": t.status})
                    return

                if path == "/api/add":
                    ticket = TaskTicket(
                        id=str(body["id"]).strip(),
                        title=str(body["title"]).strip(),
                        tier=str(body.get("tier", "tier2_builder")).strip(),
                        target_files=[str(body["file"]).strip()],
                        goal=str(body["goal"]).strip(),
                        verify_cmd=str(body["verify"]).strip(),
                    )
                    engine.queue.add(ticket)
                    self._send_json(200, {"ok": True, "ticket_id": ticket.id})
                    return

                if path == "/api/local-ci":
                    if os.name == "nt":
                        cmd = [
                            "powershell.exe",
                            "-NoProfile",
                            "-ExecutionPolicy",
                            "Bypass",
                            "-File",
                            str(root / "scripts" / "local-ci.ps1"),
                        ]
                    else:
                        cmd = ["sh", str(root / "scripts" / "local-ci.sh")]
                    proc = subprocess.run(
                        cmd,
                        cwd=root,
                        capture_output=True,
                        text=True,
                        timeout=180,
                        check=False,
                    )
                    self._send_json(
                        200,
                        {
                            "ok": proc.returncode == 0,
                            "exit_code": proc.returncode,
                            "output": (proc.stdout + "\n" + proc.stderr).strip(),
                        },
                    )
                    return

                self._send_json(404, {"ok": False, "error": "not found"})
            except (KeyError, ValueError, RuntimeError) as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})

    return ThreadingHTTPServer((host, port), StudioHandler)


def serve_forever(
    repo_root: pathlib.Path,
    port: int = 8795,
    open_browser: bool = False,
    endpoint: str = "",
    model: str = "",
) -> int:
    server = create_server(repo_root, "127.0.0.1", port, endpoint=endpoint, model=model)
    url = f"http://127.0.0.1:{server.server_address[1]}"
    print(f"AI-OS Studio running at {url}")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
