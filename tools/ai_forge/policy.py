"""Safety, VRAM, path-protection, and token-budget policy laws for ai-forge."""

from __future__ import annotations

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

ALLOWED_TIERS = ("tier0_audit", "tier1_scout", "tier2_builder", "tier3_cloud")
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")

CPU_DEFAULT_ENDPOINT = "http://127.0.0.1:8081/v1/chat/completions"
GPU_DEFAULT_ENDPOINT = "http://127.0.0.1:12349/v1/chat/completions"
ALLOWED_ROUTES = ("auto", "tier0_local", "gpu_gateway", "cpu_router", "dry_run", "tier3_cloud")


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
) -> dict[str, Any]:
    """Deterministically selects optimal local GPU/CPU route or Tier 3 cloud escalation."""
    violations = validate_ticket_for_local(ticket)
    if violations:
        return {
            "route": "tier3_cloud",
            "available": True,
            "reason": "; ".join(violations),
            "confidence": 0.95,
        }

    tier = str(ticket.get("tier", "tier2_builder"))
    if tier == "tier0_audit":
        return {
            "route": "tier0_local",
            "available": True,
            "reason": "tier0_audit runs deterministic verify_cmd locally (0 AI tokens, read-only)",
            "confidence": 1.0,
        }
    preferred_offline = "cpu_router" if tier == "tier1_scout" else "gpu_gateway"

    if not gpu_healthy and not cpu_healthy:
        return {
            "route": preferred_offline,
            "available": False,
            "reason": (
                f"{tier} prefers {preferred_offline}, but both GPU (:12349/:8080) "
                "and CPU (:8081) local endpoints are offline"
            ),
            "confidence": 0.2,
        }

    if tier == "tier1_scout":
        if cpu_healthy:
            if _is_degraded("cpu_router", route_stats) and gpu_healthy and not _is_degraded("gpu_gateway", route_stats):
                return {
                    "route": "gpu_gateway",
                    "available": True,
                    "reason": "cpu_router pass rate degraded; shifting tier1_scout to gpu_gateway",
                    "confidence": _route_confidence("gpu_gateway", route_stats, 0.78),
                }
            return {
                "route": "cpu_router",
                "available": True,
                "reason": "tier1_scout routed to CPU router (:8081, 0 MB GPU VRAM)",
                "confidence": _route_confidence("cpu_router", route_stats, 0.88),
            }
        return {
            "route": "gpu_gateway",
            "available": True,
            "reason": "cpu_router offline; falling back to leased gpu_gateway",
            "confidence": _route_confidence("gpu_gateway", route_stats, 0.72),
        }

    # tier2_builder
    if gpu_healthy:
        if _is_degraded("gpu_gateway", route_stats) and cpu_healthy and not _is_degraded("cpu_router", route_stats):
            return {
                "route": "cpu_router",
                "available": True,
                "reason": "gpu_gateway pass rate degraded; adaptive fallback to cpu_router",
                "confidence": _route_confidence("cpu_router", route_stats, 0.7),
            }
        return {
            "route": "gpu_gateway",
            "available": True,
            "reason": "tier2_builder routed to single-resident GPU gateway (:12349/:8080)",
            "confidence": _route_confidence("gpu_gateway", route_stats, 0.9),
        }

    return {
        "route": "cpu_router",
        "available": True,
        "reason": "gpu_gateway offline; falling back to CPU router (:8081, 0 MB GPU VRAM)",
        "confidence": _route_confidence("cpu_router", route_stats, 0.68),
    }
