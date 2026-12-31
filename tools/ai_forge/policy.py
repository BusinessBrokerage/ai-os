"""Safety, VRAM, path-protection, and token-budget policy laws for ai-forge."""

from __future__ import annotations

import pathlib
from typing import Any
from urllib.parse import urlparse

MAX_LOCAL_ATTEMPTS = 2
MAX_BATCH_SIZE = 8
MAX_LOCAL_TARGET_FILES = 2

TIER1_MAX_PROMPT_TOKENS = 3_000
TIER2_MAX_PROMPT_TOKENS = 6_000
ESCALATION_MAX_TOKENS = 1_500
ESCALATION_MAX_CHARS = ESCALATION_MAX_TOKENS * 4

DEFAULT_BASELINE_CLOUD_TOKENS = 6_500

# Local retry governor: one primary attempt, then bounded verification/oracle recovery.
LOCAL_TICKET_TOKEN_BUDGET = 12_000
LOCAL_TICKET_WALL_BUDGET_MS = 90_000
LOCAL_MAX_OUTPUT_TOKENS = 4_096
PREVIOUS_ERROR_MAX_CHARS = 600

PROTECTED_PREFIXES = (
    "crates/ai-osd-core/src/intent.rs",
    "docs/adr/",
    ".github/workflows/",
)

ALLOWED_TIERS = ("tier0_audit", "tier1_scout", "tier2_builder", "tier3_cloud", "tier3_security")
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")

CPU_DEFAULT_ENDPOINT = "http://127.0.0.1:8081/v1/chat/completions"
GPU_DEFAULT_ENDPOINT = "http://127.0.0.1:12349/v1/chat/completions"
# Canonical local runtime model IDs. Must stay equal to
# tools/ai_forge/profiles/*-single.json and scripts/local_worker.py ROLE_MODELS.
CPU_MODEL_ID = "lfm3-1.7b@q4_k_m"
GPU_MODEL_ID = "qwen3.5-4b-mtp@q4_k_m"
ALLOWED_ROUTES = ("auto", "tier0_local", "gpu_gateway", "cpu_router", "dry_run", "tier3_cloud")

# ── Task Complexity Scoring & Model Assignment ──────────────────────────────
# Complexity bands used to route tasks to the cheapest model that can do the job
# correctly.  Small model on CPU = 0 MB VRAM, fast; big model on GPU = ~4.4 GB VRAM.
COMPLEXITY_SIMPLE = "simple"      # < 200 tokens, < 1 file change, no verify needed
COMPLEXITY_MODERATE = "moderate"  # 200-800 tokens, 1-2 files, simple verify
COMPLEXITY_COMPLEX = "complex"    # > 800 tokens, multi-file, tight verify
COMPLEXITY_CRITICAL = "critical"  # tier0 audit, protected paths, security-sensitive

# Model capability matrix (VRAM in MB, relative capability 0-10, cost proxy).
# Only IDs pinned by tools/ai_forge/profiles/*-single.json are selectable.
# Linux router presets are separate; these defaults do not prove residency.
MODEL_CAPABILITIES = {
    "cpu_lightweight": {
        "model_id": CPU_MODEL_ID,
        "endpoint": CPU_DEFAULT_ENDPOINT,
        "vram_mb": 0,
        "ram_mb": 1480,
        "capability": 6,
        "cost_proxy": 1.0,   # relative local token cost
        "best_for": ["simple", "moderate"],
        "tier_support": ("tier1_scout", "tier2_builder"),
    },
    "gpu_primary": {
        "model_id": GPU_MODEL_ID,
        "endpoint": GPU_DEFAULT_ENDPOINT,
        "vram_mb": 4400,
        "ram_mb": 2800,
        "capability": 9,
        "cost_proxy": 3.5,
        "best_for": ["moderate", "complex", "critical"],
        "tier_support": ("tier1_scout", "tier2_builder"),
    },
}

# Task type hints for model selection
TASK_TYPE_CODING = "coding"
TASK_TYPE_AUDIT = "audit"
TASK_TYPE_ANALYSIS = "analysis"
TASK_TYPE_CONFIG = "config"
TASK_TYPE_BUILD = "build"

# Default tier → preferred model mapping (overridden by complexity scorer)
TIER_MODEL_PREF = {
    "tier0_audit": "tier0_local",       # deterministic, 0 AI tokens
    "tier1_scout": "cpu_lightweight",   # CPU-first, 0 MB VRAM
    "tier2_builder": "gpu_primary",     # GPU-first single resident
    "tier3_cloud": "tier3_cloud",       # escalation only
}


def score_task_complexity(ticket: dict) -> tuple[str, int]:
    """Score a task's complexity band (simple/moderate/complex/critical) and token estimate.

    Returns (complexity_band, estimated_tokens).
    """
    tier = str(ticket.get("tier", "tier2_builder"))
    targets = ticket.get("target_files") or []
    goal = str(ticket.get("goal", ""))
    verify_cmd = str(ticket.get("verify_cmd", ""))

    # Tier0 audit is always critical (deterministic, must pass verify)
    if tier == "tier0_audit":
        return COMPLEXITY_CRITICAL, 0

    # Estimate tokens from goal + targets
    text = goal + " " + " ".join(targets) + " " + verify_cmd
    est_tokens = estimate_tokens(text)

    # Count lines in target files (rough change surface)
    total_lines = 0
    for t in targets[:MAX_LOCAL_TARGET_FILES]:
        p = pathlib.Path(t)
        if p.exists():
            try:
                total_lines += sum(1 for _ in p.open("r", encoding="utf-8", errors="replace"))
            except OSError:
                pass

    # Determine band
    if tier == "tier3_cloud":
        band = COMPLEXITY_CRITICAL
    elif total_lines > 200 or est_tokens > 800 or "security" in goal.lower() or "auth" in goal.lower():
        band = COMPLEXITY_COMPLEX
    elif total_lines > 50 or est_tokens > 200 or len(targets) > 1:
        band = COMPLEXITY_MODERATE
    else:
        band = COMPLEXITY_SIMPLE

    return band, est_tokens


def _record_for_route(route: str) -> dict[str, Any]:
    """Return the canonical capability record for a local route."""
    model_key = {"gpu_gateway": "gpu_primary", "cpu_router": "cpu_lightweight"}[route]
    return MODEL_CAPABILITIES[model_key]


def _route_result(
    rec: dict[str, Any],
    *,
    reason: str,
    confidence: float,
    available: bool | None = None,
) -> dict[str, Any]:
    """Build a route result from one coherent capability record."""
    result = {
        "route": "gpu_gateway" if rec["vram_mb"] > 0 else "cpu_router",
        "model_id": rec["model_id"],
        "endpoint": rec["endpoint"],
        "vram_mb": rec["vram_mb"],
        "ram_mb": rec["ram_mb"],
        "capability": rec["capability"],
        "cost_proxy": rec["cost_proxy"],
        "reason": reason,
        "confidence": confidence,
    }
    if available is not None:
        result["available"] = available
    return result


def select_optimal_model(
    task_type: str,
    complexity: str,
    tier: str,
    gpu_healthy: bool,
    cpu_healthy: bool,
    route_stats: dict | None = None,
    vram_cap_mb: int | None = None,
) -> dict:
    """Select the optimal model/backend for a task given complexity, tier, and health.

    Returns dict with keys: route, model_id, endpoint, vram_mb, reason, confidence, cost_proxy.
    Falls back gracefully if the preferred model's gateway is unhealthy.
    """
    # Tier0 audit: deterministic, no model needed
    if tier == "tier0_audit":
        return {
            "route": "tier0_local",
            "available": True,  # deterministic checker route only, not dispatch authority
            "model_id": "deterministic",
            "endpoint": "",
            "vram_mb": 0,
            "ram_mb": 0,
            "capability": 0,
            "cost_proxy": 0.0,
            "reason": "tier0_audit: deterministic verify_cmd (0 AI tokens)",
            "confidence": 1.0,
        }

    # Build candidate list ordered by cost_proxy (cheapest first that can handle complexity)
    candidates: list[dict] = []
    for cap in MODEL_CAPABILITIES.values():
        if tier not in cap["tier_support"]:
            continue
        if complexity not in cap["best_for"]:
            continue
        candidates.append(cap.copy())

    # Sort by cost_proxy ascending (cheapest capable model first)
    candidates.sort(key=lambda c: c["cost_proxy"])

    # Check route_stats for degradation
    if route_stats:
        for c in candidates:
            route = "gpu_gateway" if c["vram_mb"] > 0 else "cpu_router"
            if route in route_stats:
                st = route_stats[route]
                recent_runs = int(st.get("recent_runs", 0) or 0)
                if recent_runs >= 3:
                    recent_pass = float(st.get("recent_pass_rate", 1.0) or 1.0)
                    if recent_pass < 0.4:
                        # Penalize degraded routes
                        c["cost_proxy"] *= 2.0

    # Re-sort after penalty
    candidates.sort(key=lambda c: c["cost_proxy"])

    # Try candidates in order, falling back on health
    for c in candidates:
        route = "gpu_gateway" if c["vram_mb"] > 0 else "cpu_router"
        healthy = gpu_healthy if route == "gpu_gateway" else cpu_healthy
        if healthy:
            # Check VRAM cap if provided
            if vram_cap_mb is not None and c["vram_mb"] > vram_cap_mb:
                continue
            return _route_result(
                c,
                reason=f"{route} → {c['model_id']} (complexity={complexity}, capability={c['capability']}/10)",
                confidence=_route_confidence(route, route_stats, 0.85),
            )

    # Fallback: any healthy route that fits the supplied VRAM cap.
    gpu_rec = _record_for_route("gpu_gateway")
    cpu_rec = _record_for_route("cpu_router")
    gpu_fits_cap = vram_cap_mb is None or gpu_rec["vram_mb"] <= vram_cap_mb
    if gpu_healthy and gpu_fits_cap:
        return _route_result(
            gpu_rec,
            reason="fallback gpu_gateway (preferred model unavailable)",
            confidence=_route_confidence("gpu_gateway", route_stats, 0.6),
        )
    if cpu_healthy:
        return _route_result(
            cpu_rec,
            reason="fallback cpu_router (GPU unavailable or over VRAM cap)",
            confidence=_route_confidence("cpu_router", route_stats, 0.55),
        )

    # No healthy local route — return tier-appropriate offline route for graceful degradation
    if tier == "tier1_scout":
        return _route_result(
            cpu_rec,
            reason="tier1_scout prefers cpu_router but both GPU and CPU offline",
            confidence=0.2,
            available=False,
        )
    return _route_result(
        gpu_rec,
        reason=(
            "GPU model exceeds the supplied VRAM cap and CPU is offline"
            if gpu_healthy and not gpu_fits_cap
            else "tier2_builder prefers gpu_gateway but both GPU and CPU offline"
        ),
        confidence=0.2,
        available=False,
    )


def classify_task_type(ticket: dict) -> str:
    """Classify a task into a type hint for model selection."""
    title = str(ticket.get("title", "")).lower()
    goal = str(ticket.get("goal", "")).lower()
    targets = ticket.get("target_files") or []
    target_str = " ".join(targets).lower()
    text = f"{title} {goal} {target_str}"

    if any(k in text for k in ("audit", "lf", "line ending", "verify", "crlf", "lint")):
        return TASK_TYPE_AUDIT
    if any(k in text for k in ("build", "compile", "cargo", "containerfile", "package")):
        return TASK_TYPE_BUILD
    if any(k in text for k in ("config", "settings", "systemd", "udev", "service", "timer")):
        return TASK_TYPE_CONFIG
    if any(k in text for k in ("code", "rust", "python", "function", "class", "implement", "fix")):
        return TASK_TYPE_CODING
    return TASK_TYPE_ANALYSIS


def estimate_tokens(text: str) -> int:
    """Fast deterministic token estimate (~4 chars/token)."""
    if not text:
        return 0
    return max(1, len(text) // 4)


def normalize_rel_path(rel_path: str) -> str:
    return rel_path.strip().replace("\\", "/").lstrip("./")


def is_protected_path(rel_path: str) -> bool:
    norm = normalize_rel_path(rel_path)
    for prefix in PROTECTED_PREFIXES:
        if prefix.endswith("/"):
            if norm.startswith(prefix):
                return True
        elif norm == prefix:
            return True
    return False


def prompt_limit_for_tier(tier: str) -> int:
    if tier == "tier1_scout":
        return TIER1_MAX_PROMPT_TOKENS
    return TIER2_MAX_PROMPT_TOKENS


def validate_endpoint(url: str, allow_remote: bool = False) -> None:
    """Enforces no direct `:1234` GPU access and loopback-only defaults."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"unsupported endpoint scheme: {parsed.scheme!r}")
    if parsed.port == 1234:
        raise ValueError(
            "direct :1234 endpoint is forbidden; use leased gateway :12349 (or Linux :8080/:8081) "
            "to respect Local\\GameDevAI_GPU serialization"
        )
    host = (parsed.hostname or "").lower()
    if not allow_remote and host not in LOOPBACK_HOSTS:
        raise ValueError(
            f"non-loopback endpoint host {host!r} rejected; local-first policy forbids leaking code remotely"
        )


def validate_ticket_for_local(ticket: dict) -> list[str]:
    """Returns policy violation reasons; empty list means LOCAL_SAFE."""
    reasons: list[str] = []
    tier = ticket.get("tier", "")
    if tier not in ALLOWED_TIERS:
        reasons.append(f"unknown tier: {tier!r}")
    elif tier == "tier3_cloud":
        reasons.append("ticket is explicitly marked tier3_cloud (requires cloud escalation)")
    elif tier == "tier3_security":
        reasons.append("ticket is explicitly marked tier3_security (requires independent human review)")

    targets = ticket.get("target_files") or []
    if not isinstance(targets, list) or not targets:
        reasons.append("ticket has no target_files")
    else:
        if len(targets) > MAX_LOCAL_TARGET_FILES:
            reasons.append(
                f"too many target files ({len(targets)} > {MAX_LOCAL_TARGET_FILES}) for local tier"
            )
        for path in targets:
            norm = normalize_rel_path(str(path))
            if norm.startswith("/") or ".." in norm.split("/"):
                reasons.append(f"unsafe target path: {path!r}")
            elif tier != "tier0_audit" and is_protected_path(norm):
                reasons.append(f"protected path requires Tier 3 cloud review: {norm}")

    verify_cmd = str(ticket.get("verify_cmd", "")).strip()
    if not verify_cmd:
        reasons.append("missing deterministic Tier 0 verify_cmd")

    return reasons


def _route_confidence(route: str, stats: dict[str, Any] | None, base: float) -> float:
    if not stats or route not in stats:
        return base
    entry = stats[route]
    runs = int(entry.get("runs", 0) or 0)
    if runs <= 0:
        return base
    recent_runs = int(entry.get("recent_runs", 0) or 0)
    if recent_runs >= 3 and "recent_pass_rate" in entry:
        pass_rate = float(entry.get("recent_pass_rate", 0.0) or 0.0)
    else:
        pass_rate = float(entry.get("pass_rate", 0.0) or 0.0)
    return round(max(0.25, min(0.98, 0.5 * base + 0.5 * pass_rate)), 4)


def _is_degraded(route: str, stats: dict[str, Any] | None) -> bool:
    if not stats or route not in stats:
        return False
    entry = stats[route]
    runs = int(entry.get("runs", 0) or 0)
    pass_rate = float(entry.get("pass_rate", 1.0) or 0.0)
    avg_reward = float(entry.get("avg_reward", 0.0) or 0.0)
    recent_runs = int(entry.get("recent_runs", 0) or 0)
    # Prefer recent history once enough signals exist so stale wins do not mask regressions.
    if recent_runs >= 3:
        runs = recent_runs
        pass_rate = float(entry.get("recent_pass_rate", pass_rate) or 0.0)
        avg_reward = float(entry.get("recent_avg_reward", avg_reward) or 0.0)
    return runs >= 3 and (pass_rate < 0.25 or avg_reward < -0.3)


def recommend_route_for_ticket(
    ticket: dict,
    gpu_healthy: bool,
    cpu_healthy: bool,
    route_stats: dict[str, Any] | None = None,
    vram_cap_mb: int | None = None,
) -> dict[str, Any]:
    """Deterministically selects optimal local GPU/CPU route or Tier 3 cloud escalation.

    Uses task complexity scoring and model capability matrix to pick the cheapest
    model that can correctly handle the task, with fallback chains for health.
    """
    violations = validate_ticket_for_local(ticket)
    if violations:
        return {
            "route": "tier3_cloud",
            "available": True,
            "reason": "; ".join(violations),
            "confidence": 0.95,
        }

    tier = str(ticket.get("tier", "tier2_builder"))

    # Score complexity and classify task type
    complexity, est_tokens = score_task_complexity(ticket)
    task_type = classify_task_type(ticket)

    # Tier0 audit: deterministic, 0 AI tokens
    if tier == "tier0_audit":
        return {
            "route": "tier0_local",
            "available": True,  # deterministic checker route only, not dispatch authority
            "model_id": "deterministic",
            "endpoint": "",
            "vram_mb": 0,
            "ram_mb": 0,
            "capability": 0,
            "cost_proxy": 0.0,
            "estimated_tokens": 0,
            "task_type": task_type,
            "complexity": complexity,
            "reason": "tier0_audit: deterministic verify_cmd (0 AI tokens, read-only)",
            "confidence": 1.0,
        }

    # Select optimal model using capability matrix
    model_rec = select_optimal_model(
        task_type=task_type,
        complexity=complexity,
        tier=tier,
        gpu_healthy=gpu_healthy,
        cpu_healthy=cpu_healthy,
        route_stats=route_stats,
        vram_cap_mb=vram_cap_mb,
    )

    # Tier preference overrides: tier2_builder prefers GPU unless degraded/unavailable;
    # tier1_scout prefers CPU unless degraded/unavailable. The override must replace the
    # full model record so route label, model_id, endpoint and VRAM stay coherent.
    selected_route = model_rec["route"]
    if (
        tier == "tier2_builder"
        and gpu_healthy
        and model_rec.get("available", True)
        and selected_route != "gpu_gateway"
    ):
        gpu_rec = _record_for_route("gpu_gateway")
        fits_cap = vram_cap_mb is None or gpu_rec["vram_mb"] <= vram_cap_mb
        # tier2_builder prefers GPU when healthy, but falls back if GPU route is degraded
        if fits_cap and not _is_degraded("gpu_gateway", route_stats):
            model_rec = _route_result(
                gpu_rec,
                reason=f"tier2_builder prefers gpu_gateway (complexity={complexity})",
                confidence=_route_confidence("gpu_gateway", route_stats, 0.9),
            )
    elif (
        tier == "tier1_scout"
        and cpu_healthy
        and model_rec.get("available", True)
        and selected_route != "cpu_router"
    ):
        # tier1_scout prefers CPU (0 MB VRAM) unless degraded
        if not _is_degraded("cpu_router", route_stats) or not gpu_healthy:
            model_rec = _route_result(
                _record_for_route("cpu_router"),
                reason=f"tier1_scout prefers cpu_router (complexity={complexity})",
                confidence=_route_confidence("cpu_router", route_stats, 0.88),
            )

    return {
        "available": True,
        **model_rec,
        "estimated_tokens": est_tokens,
        "task_type": task_type,
        "complexity": complexity,
    }
