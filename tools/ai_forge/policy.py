"""Safety, VRAM, path-protection, and token-budget policy laws for ai-forge."""

from __future__ import annotations

from urllib.parse import urlparse

MAX_LOCAL_ATTEMPTS = 2
MAX_BATCH_SIZE = 8
MAX_LOCAL_TARGET_FILES = 2

TIER1_MAX_PROMPT_TOKENS = 3_000
TIER2_MAX_PROMPT_TOKENS = 6_000
ESCALATION_MAX_TOKENS = 1_500
ESCALATION_MAX_CHARS = ESCALATION_MAX_TOKENS * 4

DEFAULT_BASELINE_CLOUD_TOKENS = 6_500

PROTECTED_PREFIXES = (
    "crates/ai-osd-core/src/intent.rs",
    "docs/adr/",
    ".github/workflows/",
)

ALLOWED_TIERS = ("tier1_scout", "tier2_builder", "tier3_cloud")
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")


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
            elif is_protected_path(norm):
                reasons.append(f"protected path requires Tier 3 cloud review: {norm}")

    verify_cmd = str(ticket.get("verify_cmd", "")).strip()
    if not verify_cmd:
        reasons.append("missing deterministic Tier 0 verify_cmd")

    return reasons
