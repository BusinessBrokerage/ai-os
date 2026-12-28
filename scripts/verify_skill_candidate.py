#!/usr/bin/env python3
"""Deterministic dual-gate verifier for AI-OS candidate skills (ADR-007)."""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

FORBIDDEN_APPROVERS = frozenset({"auto", "bot", "model", "assistant", "judge", "ai", "agent", "llm"})
VALID_SOURCE_ORIGINS = frozenset({"nvidia_verified", "local_custom"})
SAFE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_SCAN_BYTES = 2 * 1024 * 1024
SKIP_SCAN_SUFFIXES = frozenset({".sig", ".pem"})
EXECUTABLE_OR_IMPORTABLE_SUFFIXES = frozenset(
    {
        ".py",
        ".sh",
        ".bash",
        ".ps1",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".exe",
        ".bat",
        ".cmd",
        ".so",
        ".dll",
        ".dylib",
    }
)
REQUIRED_CARD_SECTIONS = ("description", "owner", "license", "requirements")
REGISTRY_ENTRY_KEYS = frozenset(
    {
        "slug",
        "version",
        "license",
        "source_origin",
        "oms_verified",
        "sha256_tree",
        "requires_network",
        "requires_human_approval",
        "approved_by",
        "promoted_at",
    }
)
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("nvidia_api_key", re.compile(r"\bnvapi-[A-Za-z0-9_-]{16,}")),
    ("github_pat", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("openai_style_key", re.compile(r"\bsk-[A-Za-z0-9]{16,}")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}")),
    ("google_aq_key", re.compile(r"\bAQ\.[A-Za-z0-9_-]{20,}")),
    ("private_key_header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)


def parse_skill_frontmatter(skill_md_path: Path) -> dict[str, str]:
    """Parse and validate required scalar YAML frontmatter fields from SKILL.md."""
    if not skill_md_path.is_file():
        raise ValueError(f"Missing SKILL.md: {skill_md_path}")
    lines = skill_md_path.read_text(encoding="utf-8").splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError("SKILL.md must begin with YAML frontmatter delimiter '---'")
    end_idx = _find_frontmatter_end(lines)
    metadata = _parse_scalar_yaml(lines[1:end_idx])
    name = metadata.get("name", "").strip()
    if not SAFE_SLUG_RE.match(name):
        raise ValueError(f"Invalid or missing skill frontmatter name: {name!r}")
    if not metadata.get("description", "").strip():
        raise ValueError("SKILL.md frontmatter requires a non-empty description")
    return metadata


def _find_frontmatter_end(lines: list[str]) -> int:
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            return idx
    raise ValueError("SKILL.md frontmatter is missing closing delimiter '---'")


def _parse_scalar_yaml(lines: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        key, value = stripped.split(":", 1)
        cleaned = value.strip().strip('"').strip("'")
        parsed[key.strip()] = cleaned
    return parsed


def validate_skill_card(card_path: Path) -> None:
    """Validate skill-card.md exists and contains required governance sections."""
    if not card_path.is_file():
        raise ValueError(f"Missing required governance card: {card_path}")
    text = card_path.read_text(encoding="utf-8").lower()
    missing = [sec for sec in REQUIRED_CARD_SECTIONS if sec not in text]
    if missing:
        raise ValueError(f"skill-card.md missing required governance section(s): {', '.join(missing)}")


def _validate_safe_member_path(root_resolved: Path, member: Path) -> str:
    """Resolve member path and fail closed if it escapes root_resolved."""
    resolved = member.resolve()
    try:
        rel = resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError(f"Skill member escapes candidate directory: {member} -> {resolved}") from exc
    return rel.as_posix()


def _iter_safe_skill_files(skill_dir: Path) -> list[tuple[str, Path]]:
    """Return sorted (relative_posix, path) entries while rejecting escaping symlinks."""
    if not skill_dir.is_dir() or skill_dir.is_symlink() or getattr(skill_dir, "is_junction", lambda: False)():
        raise ValueError(f"Skill candidate must be a real directory: {skill_dir}")
    root_resolved = skill_dir.resolve()
    entries: list[tuple[str, Path]] = []
    for member in sorted(skill_dir.rglob("*")):
        info = member.lstat()
        if member.is_symlink() or getattr(member, "is_junction", lambda: False)():
            raise ValueError("Skill links are forbidden")
        rel_posix = _validate_safe_member_path(root_resolved, member)
        if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            entries.append((rel_posix, member))
        elif not stat.S_ISDIR(info.st_mode):
            raise ValueError("Skill members must be regular, single-link files or directories")
    entries.sort(key=lambda item: item[0])
    return entries


def compute_tree_sha256(skill_dir: Path) -> str:
    """Compute a deterministic SHA-256 digest over all safe files in skill_dir."""
    digest = hashlib.sha256()
    for rel_posix, file_path in _iter_safe_skill_files(skill_dir):
        data = file_path.read_bytes()
        rel_bytes = rel_posix.encode("utf-8")
        digest.update(len(rel_bytes).to_bytes(4, "big"))
        digest.update(rel_bytes)
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.hexdigest()


def verify_snapshot_digest(snapshot: Path, expected_digest: str) -> None:
    """Revalidate a content-addressed staging artifact, not runtime attestation."""
    if not SHA256_HEX_RE.fullmatch(expected_digest) or snapshot.name != expected_digest:
        raise ValueError("Invalid snapshot identity")
    if compute_tree_sha256(snapshot) != expected_digest:
        raise ValueError("Snapshot digest mismatch")


def stage_skill_snapshot(skill_dir: Path, store: Path, expected_digest: str) -> Path:
    """Copy reviewed bytes into a caller-owned private staging store.

    This is not a production immutable mount or authorization gate. Never execute
    staged files; Linux fd-bound access and sandbox attestation remain required.
    Caller must own the source and store, with other writers excluded.
    """
    if not SHA256_HEX_RE.fullmatch(expected_digest):
        raise ValueError("Invalid expected digest")
    if not store.is_dir() or store.is_symlink() or getattr(store, "is_junction", lambda: False)():
        raise ValueError("Snapshot store must be a real directory")
    if os.name != "nt" and (store.stat().st_uid != os.geteuid() or store.stat().st_mode & 0o077):
        raise ValueError("Snapshot store must be private and owner controlled")
    if store.resolve().is_relative_to(skill_dir.resolve()):
        raise ValueError("Snapshot store cannot be inside the candidate")
    if compute_tree_sha256(skill_dir) != expected_digest:
        raise ValueError("Source does not match reviewed digest")
    target = store / expected_digest
    if target.exists() or target.is_symlink():
        verify_snapshot_digest(target, expected_digest)
        return target
    with tempfile.TemporaryDirectory(prefix=".skill-stage-", dir=store) as tmp:
        copy = Path(tmp) / expected_digest
        copy.mkdir(mode=0o700)
        for rel, source in _iter_safe_skill_files(skill_dir):
            dest = copy / rel
            dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            # Copy bytes instead of retaining links or source executable bits.
            with source.open("rb") as inp, dest.open("xb") as out:
                shutil.copyfileobj(inp, out)
            if os.name != "nt":
                dest.chmod(0o400)
        verify_snapshot_digest(copy, expected_digest)
        if compute_tree_sha256(skill_dir) != expected_digest:
            raise ValueError("Source changed while staging")
        # Never replace an existing digest snapshot. No registry promotion here.
        if target.exists() or target.is_symlink():
            raise ValueError("Snapshot target appeared during staging")
        copy.rename(target)
    verify_snapshot_digest(target, expected_digest)
    return target


def scan_forbidden_secrets(skill_dir: Path) -> list[str]:
    """Scan UTF-8 text files inside skill_dir for hardcoded API keys or private keys."""
    hits: list[str] = []
    for rel_posix, file_path in _iter_safe_skill_files(skill_dir):
        if file_path.suffix.lower() in SKIP_SCAN_SUFFIXES:
            continue
        if file_path.stat().st_size > MAX_SCAN_BYTES:
            continue
        try:
            content = file_path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(content):
                hits.append(f"{rel_posix}:{label}")
    return hits


def verify_oms_signature(
    skill_dir: Path,
    cert_chain: Path | None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> None:
    """Verify detached skill.oms.sig against pinned certificate chain using model_signing."""
    if cert_chain is None or not cert_chain.is_file():
        raise ValueError("nvidia_verified skill requires an existing pinned certificate chain")
    sig_path = skill_dir / "skill.oms.sig"
    if not sig_path.is_file():
        raise ValueError(f"Missing detached OMS signature: {sig_path}")
    binary = "model_signing" if runner is not None else shutil.which("model_signing")
    if not binary:
        raise ValueError("model_signing CLI is required to verify nvidia_verified OMS signatures")
    cmd = [
        binary,
        "verify",
        "certificate",
        str(skill_dir),
        "--signature",
        str(sig_path),
        "--certificate_chain",
        str(cert_chain),
        "--ignore_unsigned_files",
    ]
    exec_fn = runner if runner is not None else subprocess.run
    try:
        proc = exec_fn(cmd, capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"OMS signature verification failed to run: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
        raise ValueError(f"OMS signature verification rejected {skill_dir.name}: {detail}")
    verify_no_unsigned_executables(skill_dir, sig_path)


def _normalize_bundle_path(raw_name: str) -> str | None:
    candidate = raw_name.strip().replace("\\", "/")
    while candidate.startswith("./"):
        candidate = candidate[2:]
    if not candidate or candidate.startswith("/"):
        return None
    parts = [part for part in candidate.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        return None
    return "/".join(parts)


def _collect_named_paths(items: Any) -> set[str]:
    if not isinstance(items, list):
        return set()
    names: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        raw = item.get("name")
        if not isinstance(raw, str):
            continue
        normalized = _normalize_bundle_path(raw)
        if normalized is not None:
            names.add(normalized)
    return names


def _extract_oms_signed_paths(sig_path: Path) -> set[str]:
    """Extract normalized signed relative paths from a JSON Sigstore/DSSE OMS bundle."""
    try:
        bundle = json.loads(sig_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return set()
    if not isinstance(bundle, dict):
        return set()
    envelope = bundle.get("dsseEnvelope")
    if not isinstance(envelope, dict):
        return set()
    payload_b64 = envelope.get("payload")
    if not isinstance(payload_b64, str):
        return set()
    try:
        statement = json.loads(base64.b64decode(payload_b64).decode("utf-8"))
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError):
        return set()
    if not isinstance(statement, dict):
        return set()
    signed = _collect_named_paths(statement.get("subject"))
    predicate = statement.get("predicate")
    if isinstance(predicate, dict):
        signed.update(_collect_named_paths(predicate.get("resources")))
    return signed


def _is_executable_or_importable(file_path: Path) -> bool:
    if file_path.suffix.lower() in EXECUTABLE_OR_IMPORTABLE_SUFFIXES:
        return True
    if os.name == "nt":
        return False
    return bool(file_path.stat().st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))


def verify_no_unsigned_executables(skill_dir: Path, sig_path: Path) -> None:
    """Reject executable or importable files omitted from the OMS signed bundle."""
    signed_paths = _extract_oms_signed_paths(sig_path)
    unsigned = [
        rel_posix
        for rel_posix, file_path in _iter_safe_skill_files(skill_dir)
        if _is_executable_or_importable(file_path) and rel_posix not in signed_paths
    ]
    if unsigned:
        raise ValueError(
            f"Unsigned executable or importable file(s) rejected for {skill_dir.name}: "
            f"{', '.join(unsigned)}"
        )


def validate_human_approver(approved_by: str, actor: str = "") -> str:
    """Require a non-empty, independent human approver (reject bots/models/self-approval)."""
    if not isinstance(approved_by, str):
        raise TypeError("approved_by must be a string")
    approver = approved_by.strip()
    lowered = approver.lower()
    if not approver:
        raise ValueError("Explicit human approver is required for PromoteSkill")
    if lowered in FORBIDDEN_APPROVERS or lowered.endswith(("[bot]", "-bot", "_bot")):
        raise ValueError(f"Non-human approver rejected: {approver!r}")
    if actor and lowered == actor.strip().lower():
        raise ValueError(f"Self-approval rejected: actor and approver match ({approver!r})")
    return approver


def _validate_registry_types(entry: dict[str, Any]) -> None:
    if not isinstance(entry, dict):
        raise TypeError("Skill registry entry must be a JSON object")
    keys = set(entry.keys())
    if keys != REGISTRY_ENTRY_KEYS:
        missing = sorted(REGISTRY_ENTRY_KEYS - keys)
        extra = sorted(keys - REGISTRY_ENTRY_KEYS)
        raise ValueError(f"Registry entry key mismatch (missing={missing}, extra={extra})")
    for text_field in ("slug", "version", "license", "source_origin", "sha256_tree", "approved_by", "promoted_at"):
        if not isinstance(entry[text_field], str) or not entry[text_field].strip():
            raise ValueError(f"Registry field {text_field!r} must be a non-empty string")
    for bool_field in ("oms_verified", "requires_network", "requires_human_approval"):
        if not isinstance(entry[bool_field], bool):
            raise TypeError(f"Registry field {bool_field!r} must be a boolean")


def validate_registry_entry(entry: dict[str, Any], *, airgap_active: bool = False) -> None:
    """Validate a registry entry against ADR-007 and skill-manifest.schema.json invariants."""
    _validate_registry_types(entry)
    if not SAFE_SLUG_RE.match(entry["slug"]):
        raise ValueError(f"Invalid skill slug: {entry['slug']!r}")
    if entry["source_origin"] not in VALID_SOURCE_ORIGINS:
        raise ValueError(f"Invalid source_origin: {entry['source_origin']!r}")
    if entry["source_origin"] == "nvidia_verified" and not entry["oms_verified"]:
        raise ValueError("nvidia_verified skills require oms_verified=true")
    if not SHA256_HEX_RE.match(entry["sha256_tree"]):
        raise ValueError(f"Invalid sha256_tree digest: {entry['sha256_tree']!r}")
    if entry["requires_human_approval"] is not True:
        raise ValueError("requires_human_approval must be true")
    if airgap_active and entry["requires_network"]:
        raise ValueError("Network-requiring skill cannot be promoted while ai-os-airgap is active")
    validate_human_approver(entry["approved_by"])


def verify_skill_candidate(
    skill_dir: Path,
    *,
    source_origin: str,
    approved_by: str,
    actor: str = "",
    airgap_active: bool = False,
    requires_network: bool = False,
    cert_chain: Path | None = None,
    oms_runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    version: str | None = None,
    license_name: str | None = None,
) -> dict[str, Any]:
    """Run all ADR-007 dual-gate checks and return a pinned registry manifest entry."""
    if source_origin not in VALID_SOURCE_ORIGINS:
        raise ValueError(f"Unsupported source_origin: {source_origin!r}")
    if airgap_active and requires_network:
        raise ValueError("Network-requiring skill is blocked while ai-os-airgap is active")

    slug = skill_dir.name
    if not SAFE_SLUG_RE.match(slug):
        raise ValueError(f"Invalid candidate directory slug: {slug!r}")

    # Walk safely before reading any member files to reject escaping symlinks up front.
    initial_digest = compute_tree_sha256(skill_dir)
    frontmatter = parse_skill_frontmatter(skill_dir / "SKILL.md")
    if frontmatter["name"] != slug:
        raise ValueError(
            f"SKILL.md frontmatter name {frontmatter['name']!r} does not match directory {slug!r}"
        )
    validate_skill_card(skill_dir / "skill-card.md")

    secret_hits = scan_forbidden_secrets(skill_dir)
    if secret_hits:
        raise ValueError(f"Forbidden secret pattern(s) detected: {', '.join(secret_hits)}")

    oms_verified = False
    if source_origin == "nvidia_verified":
        verify_oms_signature(skill_dir, cert_chain, runner=oms_runner)
        oms_verified = True

    approver = validate_human_approver(approved_by, actor=actor)
    if compute_tree_sha256(skill_dir) != initial_digest:
        raise ValueError("Candidate changed during verification")
    entry: dict[str, Any] = {
        "slug": slug,
        "version": (version or frontmatter.get("version") or "0.1.0").strip(),
        "license": (license_name or frontmatter.get("license") or "UNSPECIFIED").strip(),
        "source_origin": source_origin,
        "oms_verified": oms_verified,
        "sha256_tree": initial_digest,
        "requires_network": bool(requires_network),
        "requires_human_approval": True,
        "approved_by": approver,
        "promoted_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
    }
    validate_registry_entry(entry, airgap_active=airgap_active)
    return entry


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Verify an AI-OS candidate skill directory (ADR-007).")
    parser.add_argument("skill_dir", type=Path, help="Path to candidate skill directory")
    parser.add_argument("--source-origin", required=True, choices=sorted(VALID_SOURCE_ORIGINS))
    parser.add_argument("--approved-by", required=True, help="Independent named human approver")
    parser.add_argument("--actor", default="", help="Requesting actor login (blocked from self-approval)")
    parser.add_argument("--cert-chain", type=Path, default=None, help="Pinned root certificate chain PEM")
    parser.add_argument("--requires-network", action="store_true")
    parser.add_argument("--airgap-active", action="store_true")
    parser.add_argument("--version", default=None)
    parser.add_argument("--license", dest="license_name", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point printing a verified JSON registry entry on success."""
    args = _build_arg_parser().parse_args(argv)
    try:
        entry = verify_skill_candidate(
            args.skill_dir,
            source_origin=args.source_origin,
            approved_by=args.approved_by,
            actor=args.actor,
            airgap_active=args.airgap_active,
            requires_network=args.requires_network,
            cert_chain=args.cert_chain,
            version=args.version,
            license_name=args.license_name,
        )
    except (TypeError, ValueError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(entry, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
