"""Shared Windows/Linux pre-push and pre-build checks. Requires Python 3.12+."""

import argparse
import difflib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
DEFAULT = ROOT / "os" / "Containerfile"


def render_default() -> str:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from tools.ai_forge.layers import ProfileManager, render_containerfile

    return render_containerfile("default", ProfileManager(ROOT).load_layers("default"))


def copy_option(args: str) -> tuple[str, str]:
    """Consume one leading COPY option without splitting the remaining source list."""
    token, *rest = args.split(maxsplit=1)
    remaining = rest[0] if rest else ""
    flag, equals, value = token.partition("=")
    if flag in ("--link", "--parents"):
        if equals and value not in ("true", "false"):
            raise ValueError(f"invalid COPY boolean: {token}")
        return flag, remaining
    if flag not in ("--from", "--chown", "--chmod", "--exclude"):
        raise ValueError(f"unsupported COPY flag: {flag}")
    if not equals and remaining:
        value, *rest = remaining.split(maxsplit=1)
        remaining = rest[0] if rest else ""
    if not value or value.startswith("--"):
        raise ValueError(f"missing COPY value for {flag}")
    return flag, remaining


def copy_arguments(args: str) -> tuple[bool, list[str]]:
    """Parse the COPY forms used by our images, preserving JSON and quoted paths."""
    from_stage = False
    while args.startswith("--"):
        flag, args = copy_option(args)
        from_stage |= flag == "--from"
    paths = json.loads(args) if args.startswith("[") else shlex.split(args)
    if not isinstance(paths, list) or len(paths) < 2 or not all(
        isinstance(p, str) and p for p in paths
    ):
        raise ValueError("COPY requires source(s) and a destination")
    return from_stage, paths[:-1]


def validate_copy_source(source: str, root: Path) -> None:
    """Validate one Containerfile COPY source and reject Product B paths."""
    # Docker resolves a leading slash relative to the build context.
    path = PurePosixPath(source.lstrip("/"))
    if ".." in path.parts or "\\" in source or ":" in source:
        raise ValueError(f"invalid COPY source: {source}")
    if path.parts and path.parts[0] in ("studio", "tools"):
        raise ValueError(f"Product B path forbidden in OS Containerfile: {source}")
    if path.parts and not any(root.glob(path.as_posix(), case_sensitive=True)):
        raise ValueError(f"COPY source not found: {source}")


def validate_copies(text: str, root: Path) -> tuple[int, int]:
    local = stages = 0
    # Join continuations before looking for instructions; never expand globs in a shell.
    for line in re.sub(r"\\[ \t]*\n", "", text).splitlines():
        parts = line.strip().split(maxsplit=1)
        if not parts or parts[0].upper() != "COPY":
            continue
        from_stage, sources = copy_arguments(parts[1] if len(parts) == 2 else "")
        if from_stage:
            stages += 1
            continue
        local += 1
        for source in sources:
            validate_copy_source(source, root)
    if not local and not stages:
        raise ValueError("no COPY instructions found")
    return local, stages


def check_containerfile(path: Path) -> None:
    data = path.read_bytes()
    if b"\r" in data:
        raise ValueError(f"{path}: CR/CRLF found; use LF")
    text = data.decode("utf-8")
    local, stages = validate_copies(text, ROOT)
    if path == DEFAULT:
        expected = render_default()
        if expected != text:
            diff = difflib.unified_diff(
                text.splitlines(keepends=True), expected.splitlines(keepends=True),
                fromfile="os/Containerfile", tofile="render_containerfile(default)",
            )
            sys.stderr.writelines(diff)
            raise ValueError("os/Containerfile differs from the default profile")
    print(f"Checked {path.name}: {local} local COPY instructions, {stages} from other stages.")


def find_bash() -> str:
    if os.name == "nt":
        # Prefer Git Bash over the Windows System32 WSL launcher.
        git = shutil.which("git")
        if git:
            bash = Path(git).resolve().parents[1] / "bin" / "bash.exe"
            if bash.is_file():
                return str(bash)
        bash = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git/bin/bash.exe"
        if bash.is_file():
            return str(bash)
    if bash_path := shutil.which("bash"):
        return bash_path
    raise FileNotFoundError("Bash is required for the fixtures. On Windows install Git for Windows.")


def executable(name: str) -> str:
    """Preserve tool symlinks (e.g. cargo -> rustup) when locating a command."""
    path = shutil.which(name)
    if not path or not Path(path).is_absolute():
        raise FileNotFoundError(f"Cannot locate {name} on an absolute PATH entry")
    return path


def run(command: str, *args: str) -> None:
    print("==>", command, *args, flush=True)
    subprocess.run([executable(command), *args], check=True, cwd=ROOT)


def run_unittest(*args: str) -> None:
    """Print per-suite slowest tests without changing selection or exit behavior."""
    durations = ("--durations", "12") if sys.version_info >= (3, 12) else ()
    run(sys.executable, "-m", "unittest", *args, *durations)


def lint(tool: str, *args: str) -> None:
    # Optional tools may be installed for this clone without changing the user PATH.
    search_path = os.pathsep.join((str(ROOT / ".git" / "ai-os-tools"), os.environ["PATH"]))
    path = shutil.which(tool, path=search_path)
    if path:
        run(path, *args)
    else:
        print(f"[SKIP] {tool} unavailable")


_TEXT_POLICY_EXTENSIONS = frozenset({
    "c", "conf", "css", "h", "html", "js", "json", "jsonl", "md", "mjs", "nft",
    "ps1", "py", "qml", "rs", "rules", "service", "sh", "slice", "timer", "toml",
    "yaml", "yml",
})


def text_policy_offenders(paths: list[str], root: Path) -> list[str]:
    """Return files with UTF-8 BOM or CR bytes; JSON/Python remain UTF-8 without BOM."""
    offenders: list[str] = []
    for rel in paths:
        path = root / rel
        if not path.is_file():
            continue
        data = path.read_bytes()
        if data.startswith(b"\xef\xbb\xbf"):
            offenders.append(f"{rel}: UTF-8 BOM")
        if b"\r" in data:
            offenders.append(f"{rel}: CR/CRLF")
    return offenders


def check_byte_policy() -> int:
    listed = subprocess.check_output([executable("git"), "ls-files", "-z"], cwd=ROOT)
    paths = [
        os.fsdecode(raw)
        for raw in listed.split(b"\0")
        if raw and (
            os.fsdecode(raw).startswith(".githooks/")
            or os.fsdecode(raw).rsplit(".", 1)[-1] in _TEXT_POLICY_EXTENSIONS
        )
    ]
    offenders = text_policy_offenders(paths, ROOT)
    if offenders:
        raise ValueError("text byte policy violation: " + "; ".join(offenders))
    return len(paths)


def preflight(path: Path) -> None:
    check_containerfile(path)
    entries = subprocess.check_output([executable("git"), "ls-files", "-z", "--eol"], cwd=ROOT)
    for entry in entries.split(b"\0"):
        flags, _, name = entry.partition(b"\t")
        if any(flag in flags.split() for flag in (b"i/crlf", b"i/mixed", b"w/crlf", b"w/mixed")):
            raise ValueError(f"{os.fsdecode(name)}: CRLF or mixed line endings in Git index or checkout")
    checked = check_byte_policy()
    print(f"Checked byte policy (no BOM/CR) for {checked} text files.")

    bash = find_bash()
    scripts = sorted(
        p.relative_to(ROOT).as_posix()
        for pattern in ("os/**/*.sh", "hud/*.sh", "scripts/*.sh")
        for p in ROOT.glob(pattern)
    )
    scripts.append(".githooks/pre-push")
    for script in scripts:
        subprocess.run([bash, "--noprofile", "--norc", "-n", script], cwd=ROOT, check=True)
    print(f"Checked syntax of {len(scripts)} shell scripts with {bash}.")
    lint("shellcheck", *scripts)
    lint("actionlint")
    lint("hadolint", str(path))
    if linux_buildx_available():
        run("docker", "buildx", "build", "--check", "-f", str(path), ".")
    else:
        print("[SKIP] Linux Docker Buildx unavailable")


def linux_buildx_available() -> bool:
    if not shutil.which("docker"):
        return False
    docker = executable("docker")
    if os.name == "nt":
        engine = subprocess.run(
            [docker, "info", "--format", "{{.OSType}}"],
            capture_output=True, text=True, check=False, timeout=20,
        )
        if engine.returncode or engine.stdout.strip() != "linux":
            return False
    return subprocess.run(
        [docker, "buildx", "version"], stdout=subprocess.DEVNULL, check=False
    ).returncode == 0


def check_base_images(path: Path) -> None:
    engines = [executable(engine) for engine in ("docker", "podman") if shutil.which(engine)]
    text = path.read_text(encoding="utf-8")
    for image in re.findall(r"^FROM\s+([^\s-]\S*)", text, re.IGNORECASE | re.MULTILINE):
        if not any(
            subprocess.run(
                [engine, "manifest", "inspect", image], stdout=subprocess.DEVNULL, check=False
            ).returncode == 0
            for engine in engines
        ):
            print(f"[WARN] Could not verify base image: {image}", file=sys.stderr)


_FULL_FALLBACK_PREFIXES = ("Cargo.toml", "Cargo.lock", ".github/workflows/", "scripts/validate.py")
_ONBOARDING_FILES = frozenset({"AGENTS.md", "llms.txt", "CLAUDE.md", ".github/copilot-instructions.md"})


def _parse_changed_repo_files(cached: bytes, unstaged: bytes, untracked: bytes) -> list[str] | None:
    """NUL paths only. Unknown Git status/path means full verification."""
    def fields(raw: bytes) -> list[str]:
        if not raw:
            return []
        if not raw.endswith(b"\0"):
            raise ValueError("incomplete Git output")
        return raw[:-1].decode("utf-8").split("\0")

    try:
        staged_changes, working_changes = fields(cached), fields(unstaged)
        if len(staged_changes) % 2 or len(working_changes) % 2:
            return None
        # --no-renames reveals both sides; removals/type changes/conflicts
        # cannot safely be reduced to the new path's test module.
        changes = staged_changes + working_changes
        if any(status not in {"A", "M"} for status in changes[::2]):
            return None
        paths = changes[1::2] + fields(untracked)
        if any(
            not rel or any(ord(c) < 32 or ord(c) == 127 for c in rel)
            or "\\" in rel or ":" in rel
            or any(part in {"", ".", ".."} for part in rel.split("/"))
            for rel in paths
        ):
            return None
        return sorted(set(paths))
    except (UnicodeError, ValueError):
        return None


def _changed_repo_files() -> list[str] | None:
    """Inspect exact worktree/index paths relative to HEAD; no user filename rewriting."""
    if any(key in os.environ for key in (
        "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_PREFIX",
    )):
        return None
    try:
        git = executable("git")
        cached = subprocess.check_output(
            [git, "--no-optional-locks", "diff", "--name-status", "--no-renames",
             "--no-ext-diff", "--no-textconv", "-z", "--cached", "HEAD", "--"],
            cwd=ROOT, stderr=subprocess.DEVNULL, timeout=10,
        )
        unstaged = subprocess.check_output(
            [git, "--no-optional-locks", "diff", "--name-status", "--no-renames",
             "--no-ext-diff", "--no-textconv", "-z", "--"],
            cwd=ROOT, stderr=subprocess.DEVNULL, timeout=10,
        )
        untracked = subprocess.check_output(
            [git, "--no-optional-locks", "ls-files", "--others", "--exclude-standard", "-z"],
            cwd=ROOT, stderr=subprocess.DEVNULL, timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return _parse_changed_repo_files(cached, unstaged, untracked)


def _record_forge_path(rel: str, forge_modules: set[str], plan: dict[str, object]) -> None:
    if rel == "tools/ai_forge/layers.py":
        plan["os_preflight"] = True
        return
    if rel.startswith("tools/ai_forge/cto/"):
        forge_modules.add("tools.ai_forge.tests.test_cto")
        return
    if rel.startswith("tools/ai_forge/tests/test_") and rel.endswith(".py"):
        forge_modules.add(rel[:-3].replace("/", "."))
        return
    if rel.startswith("tools/ai_forge/") and rel.endswith(".py"):
        stem = Path(rel).stem
        candidate = ROOT / "tools" / "ai_forge" / "tests" / f"test_{stem}.py"
        if candidate.is_file():
            forge_modules.add(f"tools.ai_forge.tests.test_{stem}")
        else:
            forge_modules.add("tools.ai_forge.tests.test_ai_forge")


def _select_fast_plan(changed: list[str] | None) -> dict[str, object]:
    """Deterministically map changed repo files to minimal affected verification checks."""
    if changed is None:
        return {"full_fallback": True}
    for rel in changed:
        if rel in _FULL_FALLBACK_PREFIXES or rel.startswith(_FULL_FALLBACK_PREFIXES):
            return {"full_fallback": True}
    forge_modules: set[str] = set()
    plan: dict[str, object] = {
        "full_fallback": False,
        "rust": False,
        "benchmarks": False,
        "scripts": False,
        "os_preflight": False,
        "studio": False,
        "forge_modules": [],
    }
    for rel in changed:
        if rel.startswith("crates/"):
            plan["rust"] = True
        elif rel.startswith("benchmarks/"):
            plan["benchmarks"] = True
        elif rel.startswith("scripts/"):
            plan["scripts"] = True
        elif rel.startswith("os/"):
            plan["os_preflight"] = True
        elif rel.startswith("studio/"):
            plan["studio"] = True
        elif rel.startswith("workstation/") or rel in _ONBOARDING_FILES:
            forge_modules.add("tools.ai_forge.tests.test_cto")
        elif rel.startswith("tools/ai_forge/"):
            _record_forge_path(rel, forge_modules, plan)
    plan["forge_modules"] = sorted(forge_modules)
    return plan


# Deliberately small audited allowlist. Native/security/policy/config and every
# unknown path conservatively request full CI; expand only after review.
_IMPACT_TARGETS = frozenset({
    "tools/ai_forge/tests/test_bench_db.py",
    "studio/performance-statistics.js",  # pure advisory statistics only
    "studio/tests/performance-statistics.test.mjs",
    "studio/public/styles.css",
    "studio/public/tokens.css",
})


def _impact_advice(changed: list[str] | None) -> dict[str, object]:
    """Advisory affected-suite plan; never evidence, execution, or approval."""
    unknown = changed is None or any(rel not in _IMPACT_TARGETS for rel in changed)
    plan = {"full_fallback": True} if unknown else _select_fast_plan(changed)
    fallback = bool(plan["full_fallback"])
    return {
        "schema_version": 1,
        "advisory_only": True,
        "authorizes_dispatch": False,
        "full_ci_required_before_commit": True,
        "classification": "FULL" if fallback else ("TARGETED" if changed else "NO_CHANGES"),
        "changed_paths": changed,
        "reason": ("git inspection unavailable/ambiguous" if changed is None else
                   "unmapped/protected change" if unknown else
                   "audited edit-loop scope" if changed else "no pending changes relative to HEAD"),
        "plan": plan,
        "studio_command": ["npm", "--prefix", "studio", "run", "check"] if not fallback and plan["studio"] else None,
    }


def run_fast(path: Path) -> bool:
    """Run affected-scope checks only. Return False when full CI fallback is required."""
    changed = _changed_repo_files()
    plan = _impact_advice(changed)["plan"]
    if plan["full_fallback"]:
        print("[FAST] Core config/unknown change detected; falling back to full CI.")
        return False
    if not any(
        (plan["rust"], plan["benchmarks"], plan["scripts"], plan["os_preflight"], plan["studio"], plan["forge_modules"])
    ):
        print("[FAST] No matching code changes; running preflight only.")
        preflight(path)
        return True
    if plan["os_preflight"]:
        preflight(path)
        run_unittest("tools.ai_forge.tests.test_layers", "tools.ai_forge.tests.test_preboot_gates", "-v")
    if plan["rust"]:
        run("cargo", "check", "--workspace", "--locked")
        run("cargo", "test", "--workspace", "--locked")
    if plan["scripts"]:
        run_unittest("discover", "-s", "scripts", "-v")
    if plan["benchmarks"]:
        run_unittest("discover", "-s", "benchmarks", "-v")
        run(sys.executable, "benchmarks/bench_matrix.py", "--dry-run")
    forge_modules = plan["forge_modules"]
    if forge_modules:
        run_unittest(*forge_modules, "-v")
    print("[FAST] Affected checks passed. Run full scripts/local-ci.ps1 before committing.")
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("containerfile", nargs="?", type=Path, default=DEFAULT)
    parser.add_argument("--render", action="store_true", help="print the generated default image definition")
    parser.add_argument("--preflight", action="store_true", help="only check image inputs and shell scripts")
    parser.add_argument("--fast", action="store_true", help="run affected-scope checks only for fast edit loops; default remains full CI")
    parser.add_argument("--online", action="store_true", help="also check base images (advisory)")
    parser.add_argument("--impact-plan", action="store_true", help="print advisory changed-file verification scope; never run tests")
    args = parser.parse_args()
    if args.impact_plan:
        if args.render or args.preflight or args.fast or args.online or args.containerfile != DEFAULT:
            parser.error("--impact-plan must be standalone")
        print(json.dumps(_impact_advice(_changed_repo_files()), sort_keys=True))
        return
    if args.render:
        sys.stdout.buffer.write(render_default().encode("utf-8"))
        return
    if sys.version_info < (3, 12):
        parser.error("use Python 3.12 or newer")
    path = args.containerfile.resolve()
    # Check the canonical exact Forge inventory (including ignored files)
    # before any expensive or scoped verification. Keep the existing full
    # discovery test as an independent later check; never filter by Git.
    run_unittest("tools.ai_forge.tests.test_ai_forge.TestAiForge.test_repo_structural_constraints", "-v")
    if args.fast and run_fast(path):
        return
    preflight(path)
    if args.online:
        check_base_images(path)
    if args.preflight:
        return

    run("cargo", "check", "--workspace", "--locked")
    run("cargo", "clippy", "--workspace", "--locked", "--all-targets", "--", "-D", "warnings")
    run("cargo", "test", "--workspace", "--locked")
    # This also builds the daemon executable used by the SDK integration tests.
    run("cargo", "run", "--locked", "-q", "-p", "ai-osd", "--", "--demo-taint-audit")
    run(find_bash(), "os/scripts/test_ai-os-gpu-yield-test.sh")
    for suite in ("scripts", "benchmarks", "tools/ai_forge/tests"):
        run_unittest("discover", "-s", suite, "-v")
    run(sys.executable, "benchmarks/bench_matrix.py", "--dry-run")
    print("All required local checks passed.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"[FAIL] {error}")
