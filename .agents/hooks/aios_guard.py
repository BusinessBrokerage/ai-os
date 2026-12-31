#!/usr/bin/env python3
"""Deterministic Antigravity lifecycle guard for AI-OS (pure stdlib, fail-open).

Implements:
- PreToolUse: blocks direct git push to main/master and gates native Windows
  scoped-observation enrollment/staging/observer execution.
- Stop: checks dirty/untracked governed text files for UTF-8 BOM / CR bytes and
  validates knowledge/lessons.jsonl when modified.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]

_TEXT_POLICY_EXTENSIONS = frozenset({
    "c", "conf", "cpp", "cs", "css", "frag", "h", "hpp", "html", "js", "json", "jsonl",
    "md", "mjs", "nft", "ps1", "py", "qml", "rs", "rules", "service", "sh", "slice",
    "timer", "toml", "txt", "yaml", "yml",
})
_TEXT_POLICY_NAMES = frozenset({
    ".gitattributes", ".gitignore", ".containerignore", ".dockerignore", ".editorconfig",
    "cargo.lock", "justfile", "containerfile", "containerfile.overlay", "dockerfile.builder",
})
_LESSON_KEYS = ("id", "phase", "signature", "root_cause", "verified_fix", "regression_check")

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_GIT_GLOBAL_VALUE_OPTS = frozenset({
    "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--exec-path",
})
_GIT_PUSH_VALUE_OPTS = frozenset({"-o", "--push-option", "--repo", "--receive-pack", "--exec"})
_POWERSHELL_VALUE_OPTS = frozenset({
    "-executionpolicy", "-ep", "-inputformat", "-outputformat", "-windowstyle", "-configurationname",
})
_READONLY_OR_BUILD_CMDS = frozenset({
    "rg", "rg.exe", "grep", "grep.exe", "egrep", "fgrep", "cat", "type", "head", "tail",
    "sed", "awk", "ls", "dir", "echo", "printf", "find", "wc", "sha256sum", "certutil",
    "get-content", "select-string", "test-path", "get-item", "get-childitem",
    "cl", "cl.exe", "g++", "gcc", "clang", "clang++", "link", "link.exe",
    "python", "python3", "python.exe", "node", "node.exe", "cargo", "cargo.exe",
    "rustc", "rustc.exe", "ruff", "shellcheck", "pytest",
})

_PROTECTED_BRANCHES = frozenset({"main", "master"})
_GATED_EXES = frozenset({
    "enroll.exe",
    "observer.exe",
    "aios-scope-inert-controller.exe",
    "aios-scope-inert-child.exe",
})
_STAGE_VALUE_OPTS = frozenset({"-runid", "-enrollmentrecordpath", "-buildworkdir"})
_DENY_PUSH_REASON = (
    "Direct git push to main/master is forbidden by AGENTS.md. "
    "Push to a feature branch instead."
)
_FORCE_ASK_NATIVE_REASON = (
    "Native scoped-observation enrollment, staging, or observer execution is separately gated. "
    "Confirm explicit owner authorization before running."
)


def _split_segments(command: str) -> list[str]:
    """Split a shell command string on unquoted separators while preserving PowerShell '&'."""
    segments: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    n = len(command)

    def flush() -> None:
        seg = "".join(buf).strip()
        if seg:
            segments.append(seg)
        buf.clear()

    while i < n:
        ch = command[i]
        if quote is not None:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < n and command[i + 1] == '"':
                buf.append(command[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue

        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue

        if ch in (";", "|", "\n", "\r"):
            flush()
            if ch == "|" and i + 1 < n and command[i + 1] == "|":
                i += 2
            else:
                i += 1
            continue

        if ch == "&":
            if i + 1 < n and command[i + 1] == "&":
                flush()
                i += 2
                continue
            if "".join(buf).strip():
                # In POSIX shells, mid-line '&' backgrounds the preceding command.
                flush()
                i += 1
                continue
            # Leading '&' is the PowerShell call operator; keep it for the tokenizer.
            buf.append(ch)
            i += 1
            continue

        buf.append(ch)
        i += 1

    flush()
    return segments


def _tokenize_segment(segment: str) -> list[str]:
    """Tokenize one command segment without corrupting Windows backslashes."""
    tokens: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    in_token = False
    i = 0
    n = len(segment)

    while i < n:
        ch = segment[i]
        if quote is not None:
            if ch == "\\" and quote == '"' and i + 1 < n and segment[i + 1] == '"':
                buf.append('"')
                i += 2
                continue
            if ch == quote:
                quote = None
                i += 1
                continue
            buf.append(ch)
            i += 1
            continue

        if ch.isspace():
            if in_token:
                tokens.append("".join(buf))
                buf.clear()
                in_token = False
            i += 1
            continue

        if ch in ("'", '"'):
            quote = ch
            in_token = True
            i += 1
            continue

        buf.append(ch)
        in_token = True
        i += 1

    if in_token:
        tokens.append("".join(buf))
    return tokens


def _basename(raw: str) -> str:
    return raw.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _is_dry_run_flag(tokens: list[str]) -> bool:
    has_true = False
    i = 0
    while i < len(tokens):
        low = tokens[i].lower()
        if low in _STAGE_VALUE_OPTS:
            i += 2
            continue
        if low in ("-dryrun:$false", "-dryrun:0", "-dryrun:false"):
            return False
        if low in ("-dryrun", "-dryrun:$true", "-dryrun:1", "-dryrun:true"):
            has_true = True
        i += 1
    return has_true


def _git_current_branch(git_cwd: Path, git_dir: str | None = None) -> str | None:
    cmd = ["git"]
    if git_dir:
        cmd.append(f"--git-dir={git_dir}")
    cmd.extend(["rev-parse", "--abbrev-ref", "HEAD"])
    try:
        out = subprocess.check_output(
            cmd,
            cwd=str(git_cwd),
            stderr=subprocess.DEVNULL,
            timeout=3,
            text=True,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return out.strip()


def _check_git_push(tokens: list[str], default_cwd: Path) -> str | None:
    """Return deny reason if tokens invoke a direct git push to main/master."""
    i = 1
    git_dir_arg: str | None = None
    work_tree_arg: str | None = None
    c_arg: str | None = None
    subcmd: str | None = None

    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            i += 1
            break
        if tok in _GIT_GLOBAL_VALUE_OPTS:
            val = tokens[i + 1] if i + 1 < len(tokens) else None
            if tok == "-C" and val:
                c_arg = val
            elif tok == "--git-dir" and val:
                git_dir_arg = val
            elif tok == "--work-tree" and val:
                work_tree_arg = val
            i += 2
            continue
        if tok.startswith("-C") and len(tok) > 2:
            c_arg = tok[2:]
            i += 1
            continue
        if tok.startswith("-c") and len(tok) > 2:
            i += 1
            continue
        if tok.startswith("--git-dir="):
            git_dir_arg = tok.split("=", 1)[1]
            i += 1
            continue
        if tok.startswith("--work-tree="):
            work_tree_arg = tok.split("=", 1)[1]
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        subcmd = tok.lower()
        i += 1
        break

    if subcmd != "push":
        return None

    has_repo_flag = False
    dry_run = False
    push_all_or_mirror = False
    positionals: list[str] = []
    end_opts = False

    while i < len(tokens):
        tok = tokens[i]
        if not end_opts and tok == "--":
            end_opts = True
            i += 1
            continue
        if not end_opts and tok.startswith("-"):
            if tok in ("--dry-run", "-n"):
                dry_run = True
            elif tok in ("--all", "--mirror"):
                push_all_or_mirror = True
            elif tok == "--repo":
                has_repo_flag = True
                i += 2
                continue
            elif tok.startswith("--repo="):
                has_repo_flag = True
            elif tok in _GIT_PUSH_VALUE_OPTS:
                i += 2
                continue
            i += 1
            continue
        positionals.append(tok)
        i += 1

    if dry_run:
        return None
    if push_all_or_mirror:
        return _DENY_PUSH_REASON

    refspecs = positionals if has_repo_flag else positionals[1:]
    check_head = not refspecs

    for refspec in refspecs:
        cleaned = refspec.lstrip("+")
        if cleaned == ":":
            return _DENY_PUSH_REASON
        target = cleaned.split(":", 1)[1] if ":" in cleaned else cleaned
        if target.lower().startswith("refs/heads/"):
            target = target[len("refs/heads/"):]
        if target.lower() in _PROTECTED_BRANCHES:
            return _DENY_PUSH_REASON
        if target in ("HEAD", "@"):
            check_head = True

    if check_head:
        base = default_cwd
        if c_arg:
            p = Path(c_arg)
            base = p if p.is_absolute() else (base / p)
        if work_tree_arg:
            p = Path(work_tree_arg)
            base = p if p.is_absolute() else (base / p)
        resolved_git_dir = None
        if git_dir_arg:
            p = Path(git_dir_arg)
            resolved_git_dir = str(p if p.is_absolute() else (base / p))
        branch = _git_current_branch(base, resolved_git_dir)
        if branch and branch.lower() in _PROTECTED_BRANCHES:
            return _DENY_PUSH_REASON
    return None


def _is_gated_target(raw_path: str, arg_tokens: list[str]) -> bool:
    norm = raw_path.replace("\\", "/").lower()
    base = norm.rsplit("/", 1)[-1]
    if base in _GATED_EXES:
        return True
    if base == "controller.exe" and (
        "scoped_observation" in norm
        or "aiosobservationhost" in norm
        or norm in ("controller.exe", "./controller.exe")
    ):
        return True
    if base == "actor.exe" and (
        "scoped_observation" in norm
        or "aiosscopedinertconsentactor" in norm
        or norm in ("actor.exe", "./actor.exe")
    ):
        return True
    if base == "stage_scoped_observation.ps1":
        return not _is_dry_run_flag(arg_tokens)
    return False


def _evaluate_tokens(tokens: list[str], cwd: Path, depth: int = 0) -> tuple[str, str]:
    """Return ('deny'|'force_ask'|'allow', reason) for a tokenized command segment."""
    if depth > 4:
        return ("allow", "")

    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if _ENV_ASSIGN_RE.match(tok) or tok in ("&", "env", "sudo", "call"):
            idx += 1
            continue
        break
    if idx >= len(tokens):
        return ("allow", "")

    rest = list(tokens[idx:])
    if rest[0].startswith("&") and len(rest[0]) > 1:
        rest[0] = rest[0][1:]
    cmd_name = _basename(rest[0])

    # Unwrap shell launchers so inner commands are inspected accurately.
    if cmd_name in ("cmd", "cmd.exe"):
        for j in range(1, len(rest)):
            if rest[j].lower() in ("/c", "/k") and j + 1 < len(rest):
                return _evaluate_command(" ".join(rest[j + 1:]), cwd, depth + 1)
        return ("allow", "")

    if cmd_name in ("bash", "bash.exe", "sh", "sh.exe"):
        for j in range(1, len(rest)):
            low = rest[j].lower()
            if low in ("-n", "--noexec"):
                return ("allow", "")
            if low in ("-c", "-lc", "-ec") and j + 1 < len(rest):
                return _evaluate_command(rest[j + 1], cwd, depth + 1)
        return ("allow", "")

    if cmd_name in ("powershell", "powershell.exe", "pwsh", "pwsh.exe"):
        j = 1
        while j < len(rest):
            low = rest[j].lower()
            if low in _POWERSHELL_VALUE_OPTS:
                j += 2
                continue
            if low == "-file" and j + 1 < len(rest):
                if _is_gated_target(rest[j + 1], rest[j + 2:]):
                    return ("force_ask", _FORCE_ASK_NATIVE_REASON)
                return ("allow", "")
            if low in ("-command", "-c") and j + 1 < len(rest):
                return _evaluate_command(" ".join(rest[j + 1:]), cwd, depth + 1)
            if low.startswith("-"):
                j += 1
                continue
            if _is_gated_target(rest[j], rest[j + 1:]):
                return ("force_ask", _FORCE_ASK_NATIVE_REASON)
            return _evaluate_command(" ".join(rest[j:]), cwd, depth + 1)
        return ("allow", "")

    if cmd_name == "start-process":
        target = None
        arg_tokens: list[str] = []
        j = 1
        while j < len(rest):
            low = rest[j].lower()
            if low == "-filepath" and j + 1 < len(rest):
                target = rest[j + 1]
                j += 2
                continue
            if low == "-argumentlist" and j + 1 < len(rest):
                arg_tokens.extend(_tokenize_segment(rest[j + 1]))
                j += 2
                continue
            if not low.startswith("-") and target is None:
                target = rest[j]
            else:
                arg_tokens.append(rest[j])
            j += 1
        if target and _is_gated_target(target, arg_tokens):
            return ("force_ask", _FORCE_ASK_NATIVE_REASON)
        return ("allow", "")

    if cmd_name in ("git", "git.exe"):
        reason = _check_git_push(rest, cwd)
        if reason:
            return ("deny", reason)
        return ("allow", "")

    if cmd_name in _READONLY_OR_BUILD_CMDS:
        return ("allow", "")

    if _is_gated_target(rest[0], rest[1:]):
        return ("force_ask", _FORCE_ASK_NATIVE_REASON)

    # Handle unquoted Windows paths containing spaces (e.g. C:\Program Files\...\observer.exe).
    if re.match(r"^[A-Za-z]:[\\/]", rest[0]):
        joined = rest[0]
        for k in range(1, len(rest)):
            joined = f"{joined} {rest[k]}"
            low = joined.lower()
            if low.endswith((".exe", ".ps1")):
                if _is_gated_target(joined, rest[k + 1:]):
                    return ("force_ask", _FORCE_ASK_NATIVE_REASON)
                break

    return ("allow", "")


def _evaluate_command(command: str, cwd: Path, depth: int = 0) -> tuple[str, str]:
    """Evaluate all segments in a shell command; deny beats force_ask beats allow."""
    best: tuple[str, str] = ("allow", "")
    for seg in _split_segments(command):
        tokens = _tokenize_segment(seg)
        if not tokens:
            continue
        decision, reason = _evaluate_tokens(tokens, cwd, depth)
        if decision == "deny":
            return (decision, reason)
        if decision == "force_ask" and best[0] == "allow":
            best = (decision, reason)
    return best


def handle_pre_tool_use(payload: dict[str, Any], repo_root: Path) -> dict[str, Any]:
    tool_call = payload.get("toolCall") or {}
    args = tool_call.get("args") or {}
    cmd = args.get("CommandLine") or args.get("commandLine") or ""
    if not isinstance(cmd, str) or not cmd.strip():
        return {"decision": "allow"}
    raw_cwd = payload.get("cwd")
    cwd = Path(raw_cwd) if isinstance(raw_cwd, str) and raw_cwd else repo_root
    decision, reason = _evaluate_command(cmd, cwd)
    if decision == "allow":
        return {"decision": "allow"}
    return {"decision": decision, "reason": reason}


def _governed_text(rel: str) -> bool:
    norm = rel.replace("\\", "/")
    name = norm.rsplit("/", 1)[-1].lower()
    return (
        norm.startswith(".githooks/")
        or name in _TEXT_POLICY_NAMES
        or ("." in name and name.rsplit(".", 1)[-1] in _TEXT_POLICY_EXTENSIONS)
    )


def _dirty_paths(repo_root: Path) -> list[str]:
    out = subprocess.check_output(
        ["git", "status", "--porcelain=v1", "-z", "-uall"],
        cwd=str(repo_root),
        stderr=subprocess.DEVNULL,
        timeout=5,
    )
    if not out:
        return []
    parts = out.split(b"\0")
    paths: list[str] = []
    i = 0
    while i < len(parts):
        entry = parts[i]
        i += 1
        if len(entry) < 4:
            continue
        status = entry[:2]
        rel = os.fsdecode(entry[3:])
        if b"R" in status or b"C" in status:
            i += 1  # skip source path emitted for renames/copies
        paths.append(rel)
    return paths


def _check_lessons_jsonl(path: Path) -> list[str]:
    issues: list[str] = []
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return [f"knowledge/lessons.jsonl: unreadable UTF-8 ({exc})"]
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            issues.append(f"knowledge/lessons.jsonl:{lineno}: invalid JSON ({exc.msg})")
            continue
        if not isinstance(obj, dict):
            issues.append(f"knowledge/lessons.jsonl:{lineno}: expected JSON object")
            continue
        for key in _LESSON_KEYS:
            val = obj.get(key)
            if not isinstance(val, str) or not val.strip():
                issues.append(f"knowledge/lessons.jsonl:{lineno}: missing/empty '{key}'")
    return issues


def handle_stop(payload: dict[str, Any], repo_root: Path) -> dict[str, Any]:
    if payload.get("terminationReason") != "NO_TOOL_CALL":
        return {}
    if payload.get("continuationActive", False):
        return {}
    if payload.get("fullyIdle", True) is not True:
        return {}
    if not (repo_root / ".git").exists():
        return {}

    try:
        dirty = _dirty_paths(repo_root)
    except (OSError, subprocess.SubprocessError):
        return {}
    if not dirty:
        return {}

    resolved_root = repo_root.resolve()
    issues: list[str] = []
    for rel in dirty:
        if not _governed_text(rel):
            continue
        path = repo_root / rel
        if path.is_symlink() or not path.is_file():
            continue
        try:
            if not path.resolve().is_relative_to(resolved_root):
                continue
            data = path.read_bytes()
        except OSError:
            continue
        if data.startswith(b"\xef\xbb\xbf"):
            issues.append(f"{rel}: UTF-8 BOM")
        if b"\r" in data:
            issues.append(f"{rel}: CR/CRLF")
        if rel.replace("\\", "/") == "knowledge/lessons.jsonl":
            issues.extend(_check_lessons_jsonl(path))

    if issues:
        return {
            "decision": "continue",
            "reason": (
                "Workspace preflight gate failed on modified files:\n"
                + "\n".join(issues[:10])
                + "\nFix LF/BOM or lessons.jsonl errors and run "
                "python3 -B scripts/validate.py --byte-preflight before finishing."
            ),
        }
    return {}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--repo-root", default=None)
    args, _unknown = parser.parse_known_args(argv)
    repo_root = Path(args.repo_root).resolve() if args.repo_root else REPO_ROOT

    raw = sys.stdin.read()
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        sys.stdout.write("{}\n")
        return 0

    event = payload.get("hookEventName")
    if event == "PreToolUse":
        result = handle_pre_tool_use(payload, repo_root)
    elif event == "Stop":
        result = handle_stop(payload, repo_root)
    else:
        result = {}

    sys.stdout.write(json.dumps(result) + "\n")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        # User/workspace hooks fail open with valid empty JSON on stdout.
        sys.stdout.write("{}\n")
        raise SystemExit(0)
