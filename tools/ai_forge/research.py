#!/usr/bin/env python
"""AI-OS Research command - offline-first project research with Tier 3 escalation fallback.

Steps a-d: Pure Python 3.12 stdlib only, zero network calls.
Step e: Tier 3 escalation with <= 1,500-token pack (pack structure only, no cloud send).
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import time
from typing import Any

from .escalation import build_escalation_pack
from .policy import ESCALATION_MAX_CHARS, estimate_tokens
from .queue import TaskQueue, TaskTicket


DEFAULT_REGISTRY_PATH = pathlib.Path(r"C:\var\lib\ai-os\projects\registry.json")
STATE_ROOT = pathlib.Path(r"C:\var\lib\ai-os\projects")


def _extract_project_id(github_url: str) -> str:
    """Extract a safe project ID from a GitHub URL."""
    url = github_url.strip().rstrip("/")
    if url.endswith(".git"):
        url = url[:-4]
    # Only treat github.com URLs as valid project sources
    if "github.com" not in url:
        return "unknown"
    parts = url.rstrip("/").split("/")
    if len(parts) >= 2:
        org, name = parts[-2], parts[-1]
        return f"{org}-{name}".replace(".", "-").replace("_", "-")
    return "unknown"


def _load_registry(registry_path: pathlib.Path) -> dict[str, Any]:
    """Load the project registry JSON, returning empty structure if missing."""
    if not registry_path.exists():
        return {"projects": {}}
    try:
        return json.loads(registry_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {"projects": {}}


def _save_registry(registry_path: pathlib.Path, data: dict[str, Any]) -> None:
    """Atomically write the project registry JSON."""
    registry_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = registry_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
    tmp.replace(registry_path)


def _is_cache_fresh(cached_state: dict[str, Any], max_age_days: int = 7) -> bool:
    """Check if cached research state is within max_age_days."""
    updated_at = cached_state.get("updated_at") or cached_state.get("last_researched", 0)
    if not updated_at:
        return False
    # last_researched is ISO format string; updated_at is epoch float
    if isinstance(updated_at, str):
        try:
            updated_at = time.mktime(time.strptime(updated_at, "%Y-%m-%dT%H:%M:%SZ"))
        except ValueError:
            return False
    age_seconds = time.time() - float(updated_at)
    return age_seconds <= max_age_days * 86400


def _run_offline_analysis(repo_root: pathlib.Path) -> dict[str, Any]:
    """Run offline analysis: cargo check, python unittest, shellcheck, VRAM profile.

    Pure Python stdlib. Returns results dict with per-tool status.
    """
    results: dict[str, Any] = {}

    # cargo check (Rust)
    try:
        proc = subprocess.run(
            ["cargo", "check"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        results["cargo_check"] = {
            "ok": proc.returncode == 0,
            "stderr_tail": proc.stderr[-500:] if proc.stderr else "",
        }
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        results["cargo_check"] = {"ok": False, "error": "cargo not available or timed out"}

    # python unittest
    try:
        proc = subprocess.run(
            ["python", "-m", "unittest", "discover", "-s", "tools/ai_forge/tests"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        results["python_unittest"] = {
            "ok": proc.returncode == 0,
            "stderr_tail": proc.stderr[-500:] if proc.stderr else "",
        }
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        results["python_unittest"] = {"ok": False, "error": "python unittest not available or timed out"}

    # shellcheck
    try:
        proc = subprocess.run(
            ["shellcheck", "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        results["shellcheck_available"] = proc.returncode == 0
    except (FileNotFoundError, OSError):
        results["shellcheck_available"] = False

    # VRAM profile via ai-hw-probe simulate
    try:
        proc = subprocess.run(
            ["cargo", "run", "-q", "-p", "ai-hw-probe", "--", "--simulate-rtx3060"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        results["vram_profile"] = {
            "ok": proc.returncode == 0,
            "output_tail": proc.stdout[-300:] if proc.stdout else "",
        }
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        results["vram_profile"] = {"ok": False, "error": "ai-hw-probe not available or timed out"}

    return results


def _build_tier3_pack(
    repo_root: pathlib.Path,
    project_id: str,
    github_url: str,
    analysis: dict[str, Any],
    out_dir: pathlib.Path,
) -> pathlib.Path:
    """Build a <= 1,500-token Tier 3 escalation pack (pack structure only, no cloud send)."""
    out_dir.mkdir(parents=True, exist_ok=True)

    # Gather relevant llms.txt invariants (first 12 lines only)
    llms_path = repo_root / "llms.txt"
    invariants = ""
    if llms_path.exists():
        lines = llms_path.read_text(encoding="utf-8").splitlines()[:12]
        invariants = "\n".join(lines)

    # Summarize analysis results compactly
    analysis_summary = []
    for tool, result in analysis.items():
        if isinstance(result, dict) and "ok" in result:
            status = "ok" if result["ok"] else "failed"
            analysis_summary.append(f"- {tool}: {status}")
        else:
            analysis_summary.append(f"- {tool}: {result}")
    analysis_text = "\n".join(analysis_summary) if analysis_summary else "(no analysis)"

    sections = [
        f"# Tier 3 Research Pack — {project_id}",
        f"- **URL:** {github_url}",
        f"- **Project:** {project_id}",
        f"- **Reason:** Offline analysis incomplete; Tier 3 distillation required",
        "",
        "## Offline Analysis Results",
        analysis_text,
        "",
        "## Relevant Repo Invariants (`llms.txt`)",
        "```text",
        invariants or "(llms.txt not found)",
        "```",
        "",
        "## Request",
        "Distill research findings for this project. Return concise JSON with keys: summary, recommendations, confidence.",
    ]

    content = "\n".join(sections) + "\n"
    if len(content) > ESCALATION_MAX_CHARS:
        marker = "\n... [truncated to stay <= 1,500-token escalation cap] ...\n"
        keep = max(0, ESCALATION_MAX_CHARS - len(marker))
        content = content[:keep] + marker

    token_count = estimate_tokens(content)
    assert token_count <= 1_500, f"Tier 3 pack exceeds token cap: {token_count}"

    pack_path = out_dir / f"research-{project_id}.md"
    pack_path.write_text(content, encoding="utf-8", newline="\n")
    return pack_path


def run_research(
    github_url: str,
    repo_root: pathlib.Path,
    registry_path: pathlib.Path | None = None,
    state_root: pathlib.Path | None = None,
    force_refresh: bool = False,
) -> dict[str, Any]:
    """Run the research command for a GitHub project URL.

    Returns dict with keys: project_id, source, cached, analysis, pack_path, state_path.
    """
    registry_path = registry_path or DEFAULT_REGISTRY_PATH
    state_root = state_root or STATE_ROOT
    project_id = _extract_project_id(github_url)

    registry = _load_registry(registry_path)
    projects = registry.setdefault("projects", {})

    # Step (c): If cached <=7 days old -> load and return
    if not force_refresh and project_id in projects:
        cached = projects[project_id]
        if _is_cache_fresh(cached):
            state_path = state_root / project_id / "state.json"
            if state_path.exists():
                try:
                    state = json.loads(state_path.read_text(encoding="utf-8"))
                    return {
                        "project_id": project_id,
                        "source": cached.get("source", "local"),
                        "cached": True,
                        "analysis": state.get("analysis", {}),
                        "state_path": str(state_path),
                    }
                except (json.JSONDecodeError, OSError):
                    pass

    # Step (d): Run offline analysis (pure stdlib, zero network)
    analysis = _run_offline_analysis(repo_root)

    # Determine if analysis is "incomplete" (any tool failed or unavailable)
    incomplete = False
    for tool, result in analysis.items():
        if isinstance(result, dict):
            if not result.get("ok", False) and "error" not in result:
                incomplete = True
            elif result.get("error"):
                incomplete = True
        elif result is False:
            incomplete = True

    source = "local" if not incomplete else "stale"

    # Step (e): If incomplete -> build Tier 3 pack
    pack_path = None
    if incomplete:
        pack_dir = repo_root / "tools" / "ai_forge" / "escalations"
        pack_path = _build_tier3_pack(repo_root, project_id, github_url, analysis, pack_dir)

    # Store result in state.json
    state_dir = state_root / project_id
    state_dir.mkdir(parents=True, exist_ok=True)
    state_path = state_dir / "state.json"
    state = {
        "project_id": project_id,
        "github_url": github_url,
        "updated_at": time.time(),
        "source": source,
        "cached": False,
        "analysis": analysis,
        "pack_path": str(pack_path) if pack_path else None,
        "incomplete": incomplete,
    }
    state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8", newline="\n")

    # Update registry.json
    projects[project_id] = {
        "github_url": github_url,
        "last_researched": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "health_score": 100 if not incomplete else 50,
        "applicable_tickets": [],
        "vram_profile": "rtx3060_6gb",
        "source": source,
        "status": "fresh_online" if not incomplete else "stale",
    }
    _save_registry(registry_path, registry)

    return {
        "project_id": project_id,
        "source": source,
        "cached": False,
        "analysis": analysis,
        "pack_path": str(pack_path) if pack_path else None,
        "state_path": str(state_path),
        "incomplete": incomplete,
    }


def cli_research(args: Any) -> int:
    """CLI entry point for the research command."""
    repo_root = pathlib.Path(__file__).resolve().parents[2]
    result = run_research(
        github_url=args.github_url,
        repo_root=repo_root,
        force_refresh=getattr(args, "force", False),
    )

    print(json.dumps({
        "project_id": result["project_id"],
        "source": result["source"],
        "cached": result["cached"],
        "incomplete": result.get("incomplete", False),
        "pack_path": result.get("pack_path"),
        "state_path": result.get("state_path"),
    }, indent=2))

    return 0
