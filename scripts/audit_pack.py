#!/usr/bin/env python3
"""Zero-token deterministic ICM audit pack & disjoint swarm shard compiler.

Generates compact, prompt-cache-friendly audit packs for frontier models
(ChatGPT, Claude, Gemini) and multi-agent swarms without overlapping files:
  - 00_MASTER_SKELETON.md  (shared static prefix + symbols/units/COPY/CI graph)
  - 01..05_shard_*.md      (5 strictly pairwise disjoint domain shards)
  - delta_pack.md          (--diff <base_ref> PR/branch delta review)
  - swarm_dispatch.json    (--swarm-manifest orchestrator dispatch table)
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import pathlib
import re
import subprocess
import sys
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_SHARD_WARN_TOKENS = 32_000
DEFAULT_MASTER_WARN_TOKENS = 10_000

KEEP_OUT_PATTERNS = (
    "knowledge/packs/*/original.md",
    "studio/package-lock.json",
    "studio/bun.lock",
    "Cargo.lock",
    "tasks/queue.json",
    "assets/*",
    "target/*",
    "*/node_modules/*",
    "node_modules/*",
    "_audit_packs/*",
    ".git/*",
    "*/__pycache__/*",
    "__pycache__/*",
    "*.pyc",
    "*.gguf",
    "*.bin",
    "*.qsb",
    "*.ico",
    "*.key",
    "*.pem",
    ".env",
    ".env.*",
    "*.secret",
)

# Ordered rules: first matching shard claims the file (guarantees strict disjointness).
SHARD_SPECS: list[tuple[str, str, str, tuple[str, ...]]] = [
    (
        "01",
        "01_shard_os_boot_delivery",
        "OS image, first-boot, Greenboot, systemd/udev/nftables, llama.cpp artifact, disk builder",
        (
            "os/*",
            "tools/ai_forge/layers.py",
            "projects/default/layers.manifest.json",
            ".github/workflows/build-iso.yml",
            ".github/workflows/build-llama-artifact.yml",
        ),
    ),
    (
        "02",
        "02_shard_rust_daemon_security",
        "ai-osd daemon + security/RPC/intent/sandbox/hardware core modules",
        (
            "crates/ai-osd/src/*.rs",
            "crates/ai-osd-core/src/hardware.rs",
            "crates/ai-osd-core/src/intent.rs",
            "crates/ai-osd-core/src/protocol.rs",
            "crates/ai-osd-core/src/sandbox.rs",
            "crates/ai-osd-core/src/security.rs",
            "crates/ai-osd-core/src/taint.rs",
            "crates/ai-osd-core/src/memory.rs",
            "crates/ai-osd-core/src/subagent.rs",
        ),
    ),
    (
        "03",
        "03_shard_hw_cli_sdk_hud",
        "Hardware probe, CLI, pilot, libaios, Python/C SDKs, benchmark matrix, HUD shell",
        (
            "crates/ai-hw-probe/src/*.rs",
            "crates/ai-ctl/src/*.rs",
            "crates/ai-osd-pilot/src/*.rs",
            "crates/libaios/src/*.rs",
            "sdk/python/libaios.py",
            "sdk/c/*.h",
            "benchmarks/bench_matrix.py",
            "benchmarks/models.manifest.json",
            "hud/ai-os-ghostpill.py",
            "hud/ai-os-ghostpill-action.sh",
            "hud/ai-os-status.sh",
            "hud/ai-os-taint-badge.sh",
            "hud/hyprland-ai-os.conf",
        ),
    ),
    (
        "04",
        "04_shard_ci_supplychain_plan",
        "CI workflows, smoke/validation scripts, builder Dockerfile, roadmap, architecture & ADRs",
        (
            ".github/workflows/ci-bootc.yml",
            ".github/workflows/code-quality.yml",
            "scripts/validate.py",
            "scripts/smoke-linux.sh",
            "scripts/local-ci.ps1",
            "scripts/local-ci.sh",
            "scripts/pre-build.sh",
            "Dockerfile.builder",
            "Justfile",
            "docs/ROADMAP.md",
            "docs/ARCHITECTURE.md",
            "docs/adr/001-kernel-and-os-base.md",
            "docs/adr/002-hardware-and-model-matrix.md",
            "docs/adr/003-taint-security-and-sandbox.md",
            "docs/adr/005-enterprise-os-reference-architecture.md",
        ),
    ),
    (
        "05",
        "05_shard_studio_forge_control",
        "Product B Studio backend security/bridge, MCP bridge & core Forge policy/backends",
        (
            "studio/server.js",
            "studio/bridge-contract.js",
            "studio/github-oauth.js",
            "tools/studio_mcp.py",
            "tools/ai_forge/policy.py",
            "tools/ai_forge/backends.py",
            "tools/ai_forge/ledger.py",
            "tools/ai_forge/supervision.py",
        ),
    ),
]


def estimate_tokens(text: str) -> int:
    """Estimate token count conservatively (~4 chars/token)."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def is_keep_out(rel_posix: str) -> bool:
    """Return True if a repo-relative POSIX path must never enter an audit pack."""
    norm = rel_posix.strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    name = norm.rsplit("/", 1)[-1]
    for pat in KEEP_OUT_PATTERNS:
        if fnmatch.fnmatchcase(norm, pat) or fnmatch.fnmatchcase(name, pat):
            return True
    return False


def _match_any_pattern(rel_posix: str, patterns: tuple[str, ...]) -> bool:
    for pat in patterns:
        if pat.endswith("/*"):
            if rel_posix.startswith(pat[:-1]):
                return True
            continue
        if fnmatch.fnmatchcase(rel_posix, pat) and rel_posix.count("/") == pat.count("/"):
            return True
    return False


def list_tracked_files(repo_root: pathlib.Path) -> list[str]:
    """Return sorted git-tracked POSIX file paths relative to repo_root."""
    out = subprocess.check_output(
        ["git", "ls-files"],
        cwd=repo_root,
        text=True,
        encoding="utf-8",
    )
    return sorted(line.strip().replace("\\", "/") for line in out.splitlines() if line.strip())


def assign_files_to_shards(tracked_files: list[str]) -> dict[str, list[str]]:
    """Assign tracked non-keep-out files into strictly disjoint domain shards."""
    assigned: dict[str, list[str]] = {spec[0]: [] for spec in SHARD_SPECS}
    for rel in tracked_files:
        if is_keep_out(rel):
            continue
        for shard_id, _slug, _desc, patterns in SHARD_SPECS:
            if _match_any_pattern(rel, patterns):
                assigned[shard_id].append(rel)
                break
    validate_disjoint_shards(assigned)
    return assigned


def validate_disjoint_shards(shard_files: dict[str, list[str]]) -> None:
    """Raise ValueError on any file overlap across shards or Keep-Out leak."""
    seen: dict[str, str] = {}
    for shard_id, files in shard_files.items():
        for rel in files:
            if is_keep_out(rel):
                raise ValueError(f"Keep-out file leaked into shard {shard_id}: {rel}")
            if rel in seen:
                raise ValueError(f"File overlap between shards {seen[rel]} and {shard_id}: {rel}")
            seen[rel] = shard_id


def _strip_rust_test_blocks(lines: list[str]) -> tuple[list[tuple[int, str]], int]:
    """Strip #[cfg(test)] mod ... { ... } blocks while keeping exact 1-based line numbers."""
    result: list[tuple[int, str]] = []
    stripped_lines = 0
    idx = 0
    total = len(lines)

    while idx < total:
        raw = lines[idx]
        if raw.strip().startswith("#[cfg(test)]"):
            look = idx + 1
            while look < total and (
                not lines[look].strip()
                or lines[look].strip().startswith("#[")
                or lines[look].strip().startswith("//")
            ):
                look += 1
            if look < total and re.match(r"^(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{", lines[look].strip()):
                depth = 0
                started = False
                end_idx = look
                while end_idx < total:
                    cur = lines[end_idx]
                    in_line_comment = False
                    in_string = False
                    escape = False
                    pos = 0
                    while pos < len(cur):
                        ch = cur[pos]
                        nxt = cur[pos + 1] if pos + 1 < len(cur) else ""
                        if in_line_comment:
                            break
                        if in_string:
                            if escape:
                                escape = False
                            elif ch == "\\":
                                escape = True
                            elif ch == '"':
                                in_string = False
                            pos += 1
                            continue
                        if ch == "/" and nxt == "/":
                            in_line_comment = True
                            continue
                        if ch == '"':
                            in_string = True
                        elif ch == "{":
                            depth += 1
                            started = True
                        elif ch == "}":
                            depth -= 1
                        pos += 1
                    if started and depth <= 0:
                        break
                    end_idx += 1
                start_ln = idx + 1
                end_ln = min(end_idx + 1, total)
                result.append(
                    (
                        start_ln,
                        f"// [stripped #[cfg(test)] L{start_ln}..L{end_ln}; pass --include-tests to inspect]",
                    )
                )
                stripped_lines += end_ln - start_ln + 1
                idx = end_idx + 1
                continue
        result.append((idx + 1, raw))
        idx += 1

    return result, stripped_lines


def format_source_with_lines(text: str, rel_posix: str, strip_tests: bool = True) -> tuple[str, int]:
    """Format file content with real 1-based line numbers; returns (formatted, stripped_line_count)."""
    lines = text.splitlines()
    stripped = 0
    if strip_tests and rel_posix.endswith(".rs"):
        numbered, stripped = _strip_rust_test_blocks(lines)
    else:
        numbered = [(i + 1, ln) for i, ln in enumerate(lines)]

    rendered = "\n".join(f"{ln}|{body}" for ln, body in numbered)
    return rendered, stripped


def build_static_prefix(repo_root: pathlib.Path) -> str:
    """Build identical cacheable static prefix shared by master skeleton and every shard."""
    llms_path = repo_root / "llms.txt"
    invariants: list[str] = []
    if llms_path.is_file():
        for line in llms_path.read_text(encoding="utf-8").splitlines():
            if line.startswith(("- ", "PRIMARY_HARDWARE:", "SECONDARY_TOPOLOGY:", "TIER_0_SAFE_FLOOR:")):
                if line.startswith("- "):
                    if any(
                        tag in line
                        for tag in (
                            "KERNEL:",
                            "VRAM_CAP_",
                            "RAM_CEILING_",
                            "GAMING_VRAM_YIELD:",
                            "D3COLD_RULE:",
                            "CPU_AFFINITY:",
                            "TAINT_SECURITY:",
                            "INTENT_ABI:",
                            "CIRCUIT_BREAKER:",
                            "MUTABLE_STATE_ROOT:",
                            "EVIDENCE_RULE:",
                            "PRODUCT_SURFACES:",
                            "RPC_FRAMING:",
                            "SIGNING:",
                        )
                    ):
                        invariants.append(line)
                else:
                    invariants.append(line)

    inv_block = "\n".join(invariants) if invariants else "(llms.txt unavailable)"
    return "\n".join(
        [
            "<!-- STATIC_CACHE_PREFIX_START -->",
            "# AI-OS Audit Protocol (Shared Static Prefix)",
            "",
            "## Role & Tier-0 Sieve",
            "- Assume formatting, syntax, Clippy, Ruff, ShellCheck, CodeQL, and DeepSource already passed.",
            "- Report **ONLY** real logic bugs, boot/race/lockout hazards, security flaws, contract mismatches, or plan contradictions.",
            "- Do **NOT** report `ghost` (unimplemented roadmap) features as bugs: Phase 3 `kernel-ai/` eBPF-LSM, Creator Catalog Engine, Hyprland/Quickshell `dnf5` packaging, `ai-voice.service`, and legacy `bootc-image-builder --type iso` are intentionally absent.",
            "- Product B (`studio/` `:3000`, `tools/`) is never packaged inside `os/Containerfile`; `tools/ai_forge/webapp.py` (`:8795`) is `leftover`.",
            "",
            "## Hard Invariants",
            inv_block,
            "",
            "## Strict Output Contract (<= 800 output tokens; zero prose essays)",
            "Emit **one JSON object per line (JSONL)** for each finding using exact real 1-based line numbers shown before `|`:",
            '```jsonl',
            '{"shard":"01","severity":"P0","file":"relative/path.rs","line":42,"title":"short bug title","proof":"exact mechanism citing line","minimal_diff":"concrete fix","hits":["other/file"]}',
            '```',
            "If zero real defects exist in this shard, emit exactly: `NO_FINDINGS`",
            "<!-- STATIC_CACHE_PREFIX_END -->",
            "",
        ]
    )


def _git_output(repo_root: pathlib.Path, *args: str) -> str:
    try:
        return subprocess.check_output(
            ["git", *args],
            cwd=repo_root,
            text=True,
            encoding="utf-8",
            stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def _extract_rust_skeleton(repo_root: pathlib.Path, tracked: list[str]) -> list[str]:
    out: list[str] = []
    sym_re = re.compile(r"^\s*pub(?:\(crate\))?\s+(?:fn|struct|enum|const)\s+([A-Za-z0-9_]+)")
    rpc_re = re.compile(r'"(get_status|probe_hardware|evaluate_intent|scoped_read_file|scoped_write_file|control_service|yield_vram|select_inference_plan|list_containers|inspect_container|system_status|upgrade_bootc)"')
    for rel in tracked:
        if not rel.startswith("crates/") or not rel.endswith(".rs"):
            continue
        text = (repo_root / rel).read_text(encoding="utf-8", errors="replace")
        syms: list[str] = []
        rpcs: set[str] = set()
        for idx, line in enumerate(text.splitlines(), start=1):
            m = sym_re.match(line)
            if m and len(syms) < 18:
                syms.append(f"{m.group(1)}@{idx}")
            for rm in rpc_re.findall(line):
                rpcs.add(rm)
        if syms:
            extra = f" | rpc={','.join(sorted(rpcs))}" if rpcs else ""
            out.append(f"- `{rel}`: {', '.join(syms)}{extra}")
    return out


def _extract_systemd_graph(repo_root: pathlib.Path, tracked: list[str]) -> list[str]:
    keys = ("After=", "Before=", "Wants=", "Requires=", "Slice=", "ExecStart=", "ConditionPathExists=")
    out: list[str] = []
    for rel in tracked:
        if not rel.startswith("os/systemd/") or not rel.endswith((".service", ".slice", ".timer")):
            continue
        parts: list[str] = []
        for line in (repo_root / rel).read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if s.startswith(keys):
                parts.append(s)
        out.append(f"- `{rel}`: " + "; ".join(parts))
    return out


def _extract_containerfile_summary(repo_root: pathlib.Path) -> list[str]:
    cf = repo_root / "os" / "Containerfile"
    if not cf.is_file():
        return []
    out: list[str] = []
    for idx, line in enumerate(cf.read_text(encoding="utf-8").splitlines(), start=1):
        s = line.strip()
        if s.startswith(("FROM ", "RUN systemctl enable", "RUN bootc ", "RUN /usr/bin/systemd-analyze")):
            out.append(f"- L{idx}: `{s[:160]}`")
    return out


def _extract_workflow_map(repo_root: pathlib.Path, tracked: list[str]) -> list[str]:
    out: list[str] = []
    for rel in tracked:
        if not rel.startswith(".github/workflows/") or not rel.endswith((".yml", ".yaml")):
            continue
        lines = (repo_root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        jobs: list[str] = []
        in_jobs = False
        for ln in lines:
            if ln.startswith("jobs:"):
                in_jobs = True
                continue
            if in_jobs:
                if ln and not ln.startswith(" "):
                    break
                m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", ln)
                if m:
                    jobs.append(m.group(1))
        out.append(f"- `{rel}`: jobs=[{', '.join(jobs)}]")
    return out


def _extract_recent_lessons(repo_root: pathlib.Path, limit: int = 12) -> list[str]:
    path = repo_root / "knowledge" / "lessons.jsonl"
    if not path.is_file():
        return []
    entries = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    out: list[str] = []
    for raw in entries[-limit:]:
        obj = json.loads(raw)
        out.append(f"- **{obj.get('id')}** ({obj.get('phase')}): {obj.get('signature')} -> {obj.get('verified_fix')}")
    return out


def build_master_skeleton(repo_root: pathlib.Path, tracked: list[str], prefix: str) -> str:
    """Compile compact ~6K-9K token Master Architecture Skeleton."""
    branch = _git_output(repo_root, "rev-parse", "--abbrev-ref", "HEAD") or "unknown"
    sha = _git_output(repo_root, "rev-parse", "--short", "HEAD") or "unknown"
    diff_stat = _git_output(repo_root, "diff", "--stat", "master...HEAD") or "(no diff vs master)"
    effects_path = repo_root / "map" / "effects" / "CONTEXT.md"
    effects_text = effects_path.read_text(encoding="utf-8").strip() if effects_path.is_file() else ""

    sections = [
        prefix,
        f"# 00 Master Architecture Skeleton (`{branch}` @ `{sha}`)",
        "",
        "## Recent Verified Lessons (Do Not Repeat / Verify Fixes Hold)",
        *_extract_recent_lessons(repo_root, limit=12),
        "",
        "## Containerfile Stages & Gates",
        *_extract_containerfile_summary(repo_root),
        "",
        "## Systemd Unit Ordering Graph",
        *_extract_systemd_graph(repo_root, tracked),
        "",
        "## GitHub Workflows Map",
        *_extract_workflow_map(repo_root, tracked),
        "",
        "## Rust Public Symbol & RPC Skeleton",
        *_extract_rust_skeleton(repo_root, tracked),
        "",
        effects_text,
        "",
        "## Branch Diff Stat vs `master`",
        "```text",
        diff_stat[:2000],
        "```",
        "",
    ]
    return "\n".join(sections)


def build_shard_document(
    repo_root: pathlib.Path,
    shard_id: str,
    slug: str,
    description: str,
    files: list[str],
    prefix: str,
    strip_tests: bool = True,
) -> tuple[str, dict[str, Any]]:
    """Build one self-contained audit shard markdown file and its metadata."""
    parts = [
        prefix,
        f"# Audit Shard {shard_id}: `{slug}`",
        f"- **Scope:** {description}",
        f"- **File Count:** {len(files)}",
        f"- **Rust `#[cfg(test)]` Stripped:** `{strip_tests}` (original 1-based line numbers preserved)",
        "",
        "## File Manifest",
        *(f"- `{rel}`" for rel in files),
        "",
        "## Sources",
    ]
    total_stripped = 0
    for rel in files:
        content = (repo_root / rel).read_text(encoding="utf-8", errors="replace")
        formatted, stripped = format_source_with_lines(content, rel, strip_tests=strip_tests)
        total_stripped += stripped
        lang = pathlib.Path(rel).suffix.lstrip(".") or "text"
        parts.extend([f"### FILE: `{rel}`", f"```{lang}", formatted, "```", ""])

    doc = "\n".join(parts)
    tokens = estimate_tokens(doc)
    meta = {
        "worker_id": f"shard-{shard_id}",
        "shard_id": shard_id,
        "slug": slug,
        "file_name": f"{slug}.md",
        "description": description,
        "file_count": len(files),
        "files": files,
        "stripped_test_lines": total_stripped,
        "estimated_tokens": tokens,
        "bytes": len(doc.encode("utf-8")),
        "over_budget": tokens > DEFAULT_SHARD_WARN_TOKENS,
    }
    return doc, meta


def build_delta_pack(repo_root: pathlib.Path, base_ref: str, prefix: str) -> str:
    """Build a compact diff-only PR review pack with impacted lessons."""
    changed = _git_output(repo_root, "diff", "--name-only", f"{base_ref}...HEAD").splitlines()
    diff_text = _git_output(repo_root, "diff", "-U3", f"{base_ref}...HEAD")
    effects_path = repo_root / "map" / "effects" / "CONTEXT.md"
    effects_lines = (
        effects_path.read_text(encoding="utf-8").splitlines() if effects_path.is_file() else []
    )
    impacted: list[str] = []
    for ln in effects_lines:
        if ln.startswith("| `"):
            for ch in changed:
                top = ch.split("/", 1)[0]
                if top and top in ln and ln not in impacted:
                    impacted.append(ln)
    if not impacted:
        impacted = ["(no matching table rows in map/effects/CONTEXT.md)"]

    cap_chars = 24_000
    clipped = ""
    if len(diff_text) > cap_chars:
        clipped = f"\n\n[TRUNCATED diff at {cap_chars} chars of {len(diff_text)} total; inspect specific files directly]"
        diff_text = diff_text[:cap_chars]

    return "\n".join(
        [
            prefix,
            f"# Delta Review Pack (`{base_ref}...HEAD`)",
            f"- **Changed files ({len(changed)}):** " + ", ".join(f"`{c}`" for c in changed[:40]),
            "",
            "## Impacted Change-Impact Rows",
            *impacted,
            "",
            "## Unified Diff",
            "```diff",
            diff_text + clipped,
            "```",
            "",
        ]
    )


def _extract_map_links(md_text: str) -> list[str]:
    links: list[str] = []
    for target in re.findall(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)", md_text):
        t = target.strip()
        if not t or t.startswith(("http://", "https://", "mailto:", "file://")):
            continue
        links.append(t)
    return links


def check_map(repo_root: pathlib.Path) -> list[str]:
    """Validate ICM map links, shard disjointness, and Keep-Out exclusions."""
    errors: list[str] = []
    map_dir = repo_root / "map"
    if not map_dir.is_dir():
        return ["missing map/ directory"]
    required = ("AGENTS.md", "CONTEXT.md", "effects/CONTEXT.md")
    for req in required:
        if not (map_dir / req).is_file():
            errors.append(f"missing required map file: map/{req}")

    md_files = sorted(map_dir.rglob("*.md"))
    for md in md_files:
        text = md.read_text(encoding="utf-8")
        if "\r" in text:
            errors.append(f"CRLF line ending in {md.relative_to(repo_root).as_posix()}")
        for target in _extract_map_links(text):
            resolved = (md.parent / target).resolve()
            if not resolved.exists():
                errors.append(
                    f"broken link in {md.relative_to(repo_root).as_posix()}: {target}"
                )

    tracked = list_tracked_files(repo_root)
    try:
        assign_files_to_shards(tracked)
    except ValueError as exc:
        errors.append(str(exc))

    agents_md = map_dir / "AGENTS.md"
    if agents_md.is_file() and len(agents_md.read_text(encoding="utf-8").splitlines()) > 60:
        errors.append("map/AGENTS.md exceeds 60 lines (ICM invariant #2)")
    return errors


def _write_lf(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content.replace("\r\n", "\n").encode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=pathlib.Path, default=REPO_ROOT)
    parser.add_argument("--out-dir", type=pathlib.Path, default=None)
    parser.add_argument("--all", action="store_true", help="build 00 master skeleton + 01..05 shards")
    parser.add_argument("--swarm-manifest", action="store_true", help="write swarm_dispatch.json")
    parser.add_argument("--diff", metavar="BASE_REF", default=None, help="build delta_pack.md against BASE_REF")
    parser.add_argument("--include-tests", action="store_true", help="keep Rust #[cfg(test)] blocks")
    parser.add_argument("--check-map", action="store_true", help="run ICM walk-test & disjointness checks")
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    if args.check_map:
        errors = check_map(repo_root)
        if errors:
            for err in errors:
                print(f"[FAIL] {err}", file=sys.stderr)
            return 1
        print("[PASS] ICM map links, 60-line entry cap, disjoint shards, and keep-out rules verified.")
        if not (args.all or args.diff or args.swarm_manifest):
            return 0

    if not (args.all or args.diff or args.swarm_manifest):
        parser.error("specify at least one of --check-map, --all, --swarm-manifest, or --diff")

    short_sha = _git_output(repo_root, "rev-parse", "--short", "HEAD") or "head"
    out_dir = (args.out_dir or (repo_root / "_audit_packs" / short_sha)).resolve()
    tracked = list_tracked_files(repo_root)
    prefix = build_static_prefix(repo_root)
    shard_metas: list[dict[str, Any]] = []
    strip_tests = not args.include_tests

    if args.all or args.swarm_manifest:
        master = build_master_skeleton(repo_root, tracked, prefix)
        master_tokens = estimate_tokens(master)
        _write_lf(out_dir / "00_MASTER_SKELETON.md", master)

        shard_files = assign_files_to_shards(tracked)
        for shard_id, slug, desc, _patterns in SHARD_SPECS:
            doc, meta = build_shard_document(
                repo_root,
                shard_id,
                slug,
                desc,
                shard_files[shard_id],
                prefix,
                strip_tests=strip_tests,
            )
            _write_lf(out_dir / meta["file_name"], doc)
            shard_metas.append(meta)

        total_shard_tokens = sum(m["estimated_tokens"] for m in shard_metas)
        readme_lines = [
            f"# AI-OS Audit Pack Bundle (`{short_sha}`)",
            "",
            "| File | Est. Tokens | Files | Stripped Test Lines | Status |",
            "| :--- | ---: | ---: | ---: | :--- |",
            f"| `00_MASTER_SKELETON.md` | {master_tokens:,} | index | 0 | {'WARN' if master_tokens > DEFAULT_MASTER_WARN_TOKENS else 'OK'} |",
        ]
        for meta in shard_metas:
            status = "WARN (>32K)" if meta["over_budget"] else "OK"
            readme_lines.append(
                f"| `{meta['file_name']}` | {meta['estimated_tokens']:,} | {meta['file_count']} | {meta['stripped_test_lines']} | {status} |"
            )
        readme_lines.extend(
            [
                "",
                f"**Total (Master + 5 Disjoint Shards):** {master_tokens + total_shard_tokens:,} est. tokens (zero overlap across workers).",
                "",
                "## How to Run with ChatGPT 6.3 / Swarm",
                "1. Paste/upload `00_MASTER_SKELETON.md` + one shard per chat tab (or fan out via `swarm_dispatch.json`).",
                f"2. Save each reply into `{out_dir.as_posix()}/results/shard-XX.md` (or `.jsonl`).",
                f"3. Run `python scripts/audit_merge.py --results-dir {out_dir.as_posix()}/results --out-dir {out_dir.as_posix()}`.",
                "",
            ]
        )
        _write_lf(out_dir / "README.md", "\n".join(readme_lines))
        print(f"Wrote master skeleton ({master_tokens:,} tok) + {len(shard_metas)} disjoint shards ({total_shard_tokens:,} tok) to {out_dir}")

        if args.swarm_manifest:
            manifest = {
                "repo": repo_root.name,
                "commit": short_sha,
                "master_file": "00_MASTER_SKELETON.md",
                "master_estimated_tokens": master_tokens,
                "suggested_concurrency": len(shard_metas),
                "shared_prefix_marker": "STATIC_CACHE_PREFIX_START..END",
                "workers": shard_metas,
            }
            _write_lf(out_dir / "swarm_dispatch.json", json.dumps(manifest, indent=2) + "\n")

    if args.diff:
        delta = build_delta_pack(repo_root, args.diff, prefix)
        _write_lf(out_dir / "delta_pack.md", delta)
        print(f"Wrote delta_pack.md ({estimate_tokens(delta):,} tok) vs {args.diff} to {out_dir}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
