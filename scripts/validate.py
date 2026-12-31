"""Shared Windows/Linux pre-push and pre-build checks. Requires Python 3.12+."""

import argparse
import difflib
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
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
    "c", "conf", "cpp", "cs", "css", "frag", "h", "hpp", "html", "js", "json", "jsonl", "md", "mjs", "nft",
    "ps1", "py", "qml", "rs", "rules", "service", "sh", "slice", "timer", "toml",
    "txt", "yaml", "yml",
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


# Extensionless/compound-name files used as source and repository policy.
_TEXT_POLICY_NAMES = frozenset({
    ".gitattributes", ".gitignore", ".containerignore", ".dockerignore", ".editorconfig",
    "cargo.lock", "justfile", "containerfile", "containerfile.overlay", "dockerfile.builder",
})


def _governed_text(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1].lower()
    return (rel.startswith(".githooks/") or name in _TEXT_POLICY_NAMES
            or name.rsplit(".", 1)[-1] in _TEXT_POLICY_EXTENSIONS)


def _git_blob_oid(data: bytes, object_format: str) -> bytes:
    digest = hashlib.new(object_format)
    digest.update(b"blob " + str(len(data)).encode("ascii") + b"\0")
    digest.update(data)
    return digest.hexdigest().encode("ascii")


def _batch_blob_contents(git: str, oids: set[bytes], object_format: str) -> dict[bytes, bytes]:
    """Fetch exact staged object identities, not mutable paths, in one Git call."""
    if not oids:
        return {}
    order = sorted(oids)
    raw = subprocess.check_output([git, "cat-file", "--batch"], cwd=ROOT,
                                  input=b"\n".join(order) + b"\n")
    result: dict[bytes, bytes] = {}
    cursor = 0
    for oid in order:
        end = raw.find(b"\n", cursor)
        if end < 0:
            raise ValueError("incomplete staged byte-policy blob response")
        fields = raw[cursor:end].split()
        if len(fields) != 3 or fields[:2] != [oid, b"blob"] or not fields[2].isdigit():
            raise ValueError("invalid staged byte-policy blob response")
        size = int(fields[2])
        lower, upper = end + 1, end + 1 + size
        if upper >= len(raw) or raw[upper:upper + 1] != b"\n":
            raise ValueError("truncated staged byte-policy blob response")
        data = raw[lower:upper]
        if _git_blob_oid(data, object_format) != oid:
            raise ValueError("staged byte-policy blob identity mismatch")
        result[oid] = data
        cursor = upper + 1
    if cursor != len(raw):
        raise ValueError("extra staged byte-policy blob response")
    return result


def check_byte_policy() -> int:
    git = executable("git")
    object_format = subprocess.check_output([git, "rev-parse", "--show-object-format"],
                                            cwd=ROOT).strip().decode("ascii")
    if object_format not in {"sha1", "sha256"}:
        raise ValueError("unsupported Git object format for byte policy")
    oid_length = 40 if object_format == "sha1" else 64
    listed = subprocess.check_output([git, "ls-files", "--stage", "-z"], cwd=ROOT)
    tracked: dict[str, bytes] = {}
    for entry in listed.split(b"\0"):
        if not entry:
            continue
        metadata, separator, raw_path = entry.partition(b"\t")
        rel = os.fsdecode(raw_path)
        if not separator or not rel:
            raise ValueError("invalid Git index byte-policy entry")
        if not _governed_text(rel):
            continue
        mode, oid, stage = metadata.split()
        if (mode not in {b"100644", b"100755"} or stage != b"0" or rel in tracked
                or len(oid) != oid_length or not re.fullmatch(b"[0-9a-f]+", oid)):
            raise ValueError(f"{rel}: ambiguous or nonregular governed Git index entry")
        tracked[rel] = oid
    untracked = subprocess.check_output([git, "ls-files", "--others", "--exclude-standard", "-z"],
                                        cwd=ROOT)
    paths = sorted(set(tracked) | {os.fsdecode(raw) for raw in untracked.split(b"\0")
                                   if raw and _governed_text(os.fsdecode(raw))})
    offenders: list[str] = []
    pending: dict[str, bytes] = {}
    root = ROOT.resolve()

    def inspect(data: bytes, label: str) -> None:
        if data.startswith(b"\xef\xbb\xbf"):
            offenders.append(f"{label}: UTF-8 BOM")
        if b"\r" in data:
            offenders.append(f"{label}: CR/CRLF")

    for rel in paths:
        path = ROOT / rel
        if path.is_symlink() or not path.resolve().is_relative_to(root):
            raise ValueError(f"{rel}: governed path is not a direct repository file")
        data = path.read_bytes() if path.is_file() else None
        if data is not None:
            inspect(data, rel)
        oid = tracked.get(rel)
        # Exact raw blob equality makes hashing cheaper than fetching every
        # unchanged index object. Dirty or absent worktree bytes never stand in
        # for the staged bytes that can be committed.
        if oid is not None and (data is None or _git_blob_oid(data, object_format) != oid):
            pending[rel] = oid
    staged = _batch_blob_contents(git, set(pending.values()), object_format)
    for rel, oid in pending.items():
        inspect(staged[oid], rel + " (index)")
    if offenders:
        raise ValueError("text byte policy violation: " + "; ".join(offenders))
    return len(paths)


def check_text_preflight() -> int:
    """Reject index/checkout byte drift before any scoped or full CI."""
    entries = subprocess.check_output([executable("git"), "ls-files", "-z", "--eol"], cwd=ROOT)
    for entry in entries.split(b"\0"):
        flags, _, name = entry.partition(b"\t")
        if any(flag in flags.split() for flag in (b"i/crlf", b"i/mixed", b"w/crlf", b"w/mixed")):
            raise ValueError(f"{os.fsdecode(name)}: CRLF or mixed line endings in Git index or checkout")
    checked = check_byte_policy()
    print(f"Checked byte policy (no BOM/CR) for {checked} text files.")
    return checked


_MAX_REVIEW_PATCH = 16 * 1024 * 1024


def check_review_helper_location(path: Path) -> dict:
    """Check a proposed NEW transient review helper path, not tracked source.

    Read-only observation only. No path is created; require an exclusive-create
    and fresh identical location check at the later authorized write boundary.
    No content, inventory, ACL, runtime or authorization claim is made here.
    """
    if not path.is_absolute() or not path.name or ".." in path.parts:
        raise ValueError("review helper destination must be an explicit absolute file path")
    if os.name == "nt" and (re.fullmatch(r"[A-Za-z]:", path.drive) is None
            or path.is_reserved() or any(part.endswith((".", " ")) or ":" in part for part in path.parts[1:])):
        raise ValueError("review helper destination must use a direct Windows drive path")
    root = ROOT.resolve(strict=True)
    # Check lexical location before resolving any aliases. Existing source in
    # the checkout may be intentionally reviewed via the tracked workflow, but
    # it is never a transient review-helper destination.
    if path == root or path.is_relative_to(root):
        raise ValueError("transient review helper must be outside the repository")
    for current in (path, *path.parents):
        try:
            info = current.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
            raise ValueError("review helper destination has a linked/reparse ancestor or target")
        if current == path:
            raise ValueError("review helper destination already exists; no overwrite")
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("review helper destination ancestor is not a directory")
        # Avoid dropping unreviewed executables into another checkout/worktree.
        try:
            (current / ".git").lstat()
        except FileNotFoundError:
            pass
        else:
            raise ValueError("transient review helper must not enter another Git checkout")
    resolved = path.resolve(strict=False)
    if resolved != path or resolved == root or resolved.is_relative_to(root):
        raise ValueError("review helper destination resolves through an alias or inside the repository")
    return {"scope": "REVIEW_HELPER_LOCATION_ONLY", "path": str(resolved),
            "destination_absent_at_observation": True, "byte_policy_checked": False,
            "inventory_checked": False, "requires_exclusive_create_and_recheck": True,
            "authorizes_write": False, "authorizes_dispatch": False}


def check_review_patch(path: Path) -> str:
    """Check exact read bytes, never repair, apply or infer authorization."""
    with path.open("rb") as stream:
        data = stream.read(_MAX_REVIEW_PATCH + 1)
    if not data or len(data) > _MAX_REVIEW_PATCH:
        raise ValueError("review patch empty or exceeds 16 MiB")
    if b"\r" in data or b"\x00" in data or data.startswith(b"\xef\xbb\xbf"):
        raise ValueError("review patch transport contains CR/CRLF, NUL or BOM; regenerate exact LF Git diff")
    if not data.endswith(b"\n"):
        raise ValueError("review patch transport lacks final LF")
    subprocess.run([executable("git"), "-c", "core.autocrlf=false", "apply", "--check", "-"],
                   cwd=ROOT, input=data, check=True)
    digest = hashlib.sha256(data).hexdigest()
    print(f"Review patch transport and applicability checked: SHA256 {digest}")
    return digest


def preflight(path: Path) -> None:
    check_containerfile(path)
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
    parser.add_argument("--byte-preflight", action="store_true", help="read-only index/checkout byte gate; optionally check a review patch")
    parser.add_argument("--patch", type=Path, help="exact review patch to check (requires --byte-preflight); never applies")
    parser.add_argument("--helper-path", type=Path, help="proposed new transient review helper (requires --byte-preflight); placement-only, never creates")
    args = parser.parse_args()
    if (args.patch is not None or args.helper_path is not None) and not args.byte_preflight:
        parser.error("--patch and --helper-path require --byte-preflight")
    if args.patch is not None and args.helper_path is not None:
        parser.error("--patch and --helper-path are mutually exclusive")
    if args.byte_preflight:
        if args.render or args.preflight or args.fast or args.online or args.impact_plan or args.containerfile != DEFAULT:
            parser.error("--byte-preflight must be standalone except --patch or --helper-path")
        if args.helper_path is not None:
            print(json.dumps(check_review_helper_location(args.helper_path), sort_keys=True))
            return  # Explicit placement-only submode, not a byte-policy PASS.
        check_text_preflight()
        if args.patch is not None:
            check_review_patch(args.patch)
        return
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
    run_unittest(
        "tools.ai_forge.tests.test_ai_forge.TestAiForge.test_repo_structural_constraints",
        "scripts.test_local_ci.EnvironmentIsolationTests",
        "-v",
    )
    check_text_preflight()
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
