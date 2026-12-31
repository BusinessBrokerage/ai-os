"""Offline project snapshots for the advisory Virtual CTO."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

MAX_CHANGED_FILE_BYTES = 64 * 1024 * 1024
POLICY_FILES = ("AGENTS.md", "llms.txt")
_GIT_REPO_OVERRIDE_VARS = frozenset(
    {
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_PREFIX",
    }
)
TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_-]{1,}")
STOPWORDS = frozenset(
    {
        "about", "after", "before", "check", "from", "have", "into", "local",
        "make", "more", "need", "only", "over", "plan", "repo", "state",
        "task", "test", "that", "them", "then", "this", "verify", "what",
        "when", "with", "work", "your",
    }
)
TASK_ROUTING_RULES: tuple[tuple[str, tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]], ...] = (
    (
        "bootc_and_os",
        ("bootc", "containerfile", "image", "iso", "kargs", "greenboot", "systemd", "udev", "layer"),
        (
            "docs/adr/001-kernel-and-os-base.md",
            "docs/adr/005-enterprise-os-reference-architecture.md",
            "tools/ai_forge/layers.py",
        ),
        ("Never hand-edit os/Containerfile; edit tools/ai_forge/layers.py and render via python scripts/validate.py --render.",),
        ("python -m unittest tools.ai_forge.tests.test_preboot_gates tools.ai_forge.tests.test_layers -v",),
    ),
    (
        "hardware_and_models",
        ("vram", "gpu", "yield", "model", "quant", "benchmark", "llama", "rtx", "d3cold", "hardware", "probe"),
        (
            "docs/adr/002-hardware-and-model-matrix.md",
            "benchmarks/models.manifest.json",
            "benchmarks/challengers.json",
        ),
        ("Respect 1 resident GPU model, 5,300/4,800 MB VRAM caps, 13,500 MB host RAM ceiling, and fixed 127.0.0.1:8080 gaming yield.",),
        ("python benchmarks/bench_matrix.py --dry-run",),
    ),
    (
        "security_and_ipc",
        ("taint", "sandbox", "intent", "breaker", "rpc", "protocol", "airgap", "security", "audit", "approval", "pr"),
        (
            "docs/adr/003-taint-security-and-sandbox.md",
            "crates/ai-osd-core/src/protocol.rs",
            "studio/bridge-contract.js",
            "scripts/verify_production_approval.py",
        ),
        ("Keep crates/ai-osd-core/src/protocol.rs RpcMethod in 1:1 parity with studio/bridge-contract.js and require named human approval.",),
        ("cargo test --workspace --locked",),
    ),
    (
        "skills_governance",
        ("skill", "nvidia", "oms", "promote_skill", "candidates", "agentskills"),
        (
            "docs/adr/007-agent-skills-standard-and-nvidia-skill-governance.md",
            "os/presets/skill-manifest.schema.json",
            "scripts/verify_skill_candidate.py",
        ),
        ("Require dual-gate OMS signature verification (for nvidia_verified), explicit human approval, and SHA-256 tree pinning.",),
        ("python -m unittest discover -s scripts -v",),
    ),
    (
        "mvp_cloud_and_studio",
        ("studio", "ui", "hud", "dashboard", "lancedb", "rag", "overflow", "posthog", "cloudflare", "groq", "telemetry", "mvp"),
        (
            "docs/adr/006-zero-submission-cloud-overflow-and-telemetry.md",
            "studio/bridge-contract.js",
        ),
        ("Cloud overflow and telemetry default OFF (0), fail closed on airgap or TAINT_SECRET_READ, and keep Studio out of the OS image.",),
        ("npm --prefix studio run check",),
    ),
    (
        "performance_registry",
        ("pir", "performance", "latency", "instrumentation", "trace", "kaizen"),
        (
            "docs/operations/performance-registry.md",
            "studio/performance-registry.js",
            "tools/studio_mcp.py",
        ),
        ("Use existing evidence and stable operation IDs; distinguish historical, live and unmeasured data. Never infer authorization from a metric.",),
        ('node --test --test-name-pattern="EAA|performance registry" studio/tests/studio.test.mjs',),
    ),
    (
        "virtual_cto_and_forge",
        ("cto", "checkpoint", "handover", "resume", "forge", "history", "brief"),
        (
            "tools/ai_forge/cto/README.md",
            "tools/ai_forge/tests/test_ai_forge.py",
        ),
        ("Update expected_py in test_ai_forge.py if adding Python files under tools/ai_forge/; never commit .cto/ or local SQLite state.",),
        ("python -m unittest tools.ai_forge.tests.test_cto -v",),
    ),
)


# Reviewed prevention rules, not executable instructions taken from a ledger.
# A matching history entry only cites the reason for a check; it never
# demonstrates that the check passed on the current checkout or host.
_L145_KEYWORDS = frozenset({"gpgv", "msys", "cygdrive", "signature",
                             "seed", "qemu", "mount", "cpu-pilot"})
_PREVENTION_RULES = (
    ("forge_inventory", frozenset({"ci", "inventory", "forge", "build", "python"}), "L140",
     "Ignored Forge compile helper discovered late in full CI",
     "Full CI discovered an ignored OBS8 compile helper as an unexpected Python module",
     ("python", "-B", "scripts/validate.py", "--preflight")),
    ("cloud_account", frozenset({"cloud", "openrouter", "provider", "quota", "catalog"}), "L130",
     "OpenRouter advice accepted daily-only quota coverage",
     "OpenRouter advisory could propose a free lane with daily quota alone",
     ("python", "-B", "tools/ai-forge.py", "cto", "cloud-preflight")),
    ("offline_auto_route", frozenset({"forge", "backend", "dispatch", "batch"}), "L137",
     "Forge CLI auto run and batch could enter backend execution when no local route was available",
     "Forge CLI `run --route auto` and `batch --route auto` could enter backend execution after an unavailable recommendation",
     ("python", "-B", "-m", "unittest", "tools.ai_forge.tests.test_ai_forge.TestAiForge.test_cli_auto_run_and_batch_stop_before_backend_when_unavailable")),
    ("local_profile_budget", frozenset({"local-worker", "local_worker", "worker", "scout", "builder", "context-budget"}), "L135",
     "Local worker could burn its output budget on thinking tokens or overrun the single-model profile context",
     "Local worker responses could exhaust the 512-token JSON budget on thinking tokens or overrun the single-model profile context",
     ("python", "-B", "-m", "unittest",
      "scripts.test_local_worker.LocalWorkerContractTests.test_role_models_and_context_match_single_model_profiles",
      "scripts.test_local_worker.LocalWorkerContractTests.test_oversize_and_budget_rejections_send_no_request", "-v")),
    ("windows_nvml_environment", frozenset({"nvml", "nvidia", "telemetry", "programfiles", "sensor"}), "L116",
     "Native Windows service outer HOLD; exact-source normal GPU telemetry subprocess fails",
     "Third disposable Windows service HOLD after high-integrity handshake and outer lifecycle error",
     ("python", "-B", "-m", "unittest",
      "tools.ai_forge.tests.test_governor_windows_service_plan.ServiceFixtureCompileTests.test_controller_exact_receipts_without_native_execution")),
    ("opencode_acp_diagnostics", frozenset({"opencode", "acp", "deny-text"}), "L123",
     "Native ACP malformed initialize frame lost captured diagnostics",
     "ACP initialize rejection lost bounded diagnostic streams",
     ("python", "-B", "-m", "unittest",
      "tools.ai_forge.tests.test_eaa_opencode_offer_guest.OfferControllerTests.test_actual_capture_rejection_retains_only_bounded_diagnostic",
      "tools.ai_forge.tests.test_eaa_opencode_offer_guest.OfferControllerTests.test_initialize_failure_diagnostic_is_bounded_and_never_licenses_retry",
      "tools.ai_forge.tests.test_eaa_opencode_offer_guest.OfferControllerTests.test_peak_diagnostic_is_bounded_and_unknown_is_not_zero")),
    ("host_signature_preflight", _L145_KEYWORDS, "L145",
     "V8 offline mount diagnostic stopped at Ubuntu GPGv signature verification",
     "V8 offline mount diagnostic stopped at Ubuntu signature verifier (L145)",
     ("python", "-B", "-m", "unittest",
      "scripts.test_eaa_signature_preflight.SignaturePreflightTests", "-v")),
    ("optimization_catalog", frozenset({"optimization", "opt", "catalog"}), "L141",
     "Catalog design mistaken for implementation evidence",
     "Optimization catalog could imply client implementation where no wiring was found",
     ("python", "-B", "-m", "unittest", "tools.ai_forge.tests.test_ai_forge.TestAiForge.test_optimization_catalog_structure_and_dimensions")),
)


_L145_TEST_SOURCE = "scripts/test_eaa_signature_preflight.py"
_L145_IMPLEMENTATION_SOURCE = "scripts/eaa_signature_preflight.py"
_L145_RULE_SOURCE = "tools/ai_forge/cto/core.py"


def _l145_test_target_present(source: str) -> bool:
    """Static fixed-class check, never import or execute the test source."""
    import ast
    if type(source) is not str or not 1 <= len(source) <= 1024 * 1024:
        return False
    try:
        tree = ast.parse(source)
        classes = [node for node in tree.body if isinstance(node, ast.ClassDef)
                   and node.name == "SignaturePreflightTests"]
        if len(classes) != 1:
            return False
        methods = [node.name for node in classes[0].body if isinstance(node, ast.FunctionDef)
                   and node.name.startswith("test_")]
        return bool(methods) and len(methods) == len(set(methods))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False


def _prevention_checks(tokens: set[str], ledger: str, lessons: str, *,
                       l145_test_source: str = "", l145_implementation_source: str = "",
                       l145_rule_source: str = "") -> list[dict[str, Any]]:
    """Pure fixed check suggestions; no input text is executed or echoed."""
    def unique_fields(pairs):
        row = {}
        for key, value in pairs:
            if key in row:
                raise ValueError("duplicate lesson field")
            row[key] = value
        return row

    def reject_constant(_):
        raise ValueError("non-JSON lesson constant")

    rows: dict[str, list[tuple[int, str]]] = {}
    lessons_valid = bool(lessons)
    for number, line in enumerate(lessons.splitlines(), 1):
        try:
            row = json.loads(line, object_pairs_hook=unique_fields, parse_constant=reject_constant)
            if type(row) is not dict or type(row.get("id")) is not str or type(row.get("signature")) is not str:
                raise ValueError("invalid lesson record")
            rows.setdefault(row["id"], []).append((number, row["signature"]))
        except (ValueError, RecursionError):
            # Do not silently hide a possible conflicting duplicate ID behind
            # an invalid line while claiming another row is uniquely linked.
            lessons_valid = False
    issues = {}
    for number, line in enumerate(ledger.splitlines(), 1):
        line = line.strip()
        # Identify the issue column even in a malformed row: a missing border,
        # bad phase or truncated duplicate must not disappear from the count.
        fields = line.split("|", 3)
        candidate = 2 if line.startswith("|") else 1
        if len(fields) <= candidate:
            continue
        issue = fields[candidate].strip()
        # Split actual table separators, not escaped pipes or inline code.
        cells, start, ticks = [], 0, 0
        for token in re.finditer(r"\\.|\x60+|\|", line):
            part = token.group()
            if part.startswith("\x60"):
                if not ticks:
                    ticks = len(part)
                elif ticks == len(part):
                    ticks = 0
            elif part == "|" and not ticks:
                cells.append(line[start:token.start()].strip())
                start = token.end()
        cells.append(line[start:].strip())
        valid = (not ticks and len(cells) == 7 and cells[0] == cells[-1] == ""
                 and all(cells[1:-1]) and re.fullmatch(r"P[0-9]+", cells[1]))
        issues.setdefault(issue, []).append((number, cells[1] if valid else None))
    # Hash the exact decoded UTF-8 worktree text, not the current Git commit.
    # Matching hashes permit citation readback, not provenance or approval.
    source_hashes = {path: hashlib.sha256(text.encode("utf-8")).hexdigest() if text else None
                     for path, text in (("knowledge/lessons.jsonl", lessons), ("docs/ERROR_LEDGER.md", ledger))}
    result = []
    for check_id, keywords, lesson_id, signature, issue, argv in _PREVENTION_RULES:
        if not tokens.intersection(keywords):
            continue
        source = rows.get(lesson_id, [])
        ledger_lines = issues.get(issue, [])
        linked = (lessons_valid and len(source) == 1 and source[0][1] == signature and
                  len(ledger_lines) == 1 and ledger_lines[0][1] == "P2")
        check = {
            "check_id": check_id,
            "suggested_argv": list(argv),
            "status": "NOT_RUN",
            "source_status": "HISTORICAL_MATCH" if linked else "UNKNOWN",
            "source_trust": "LOCAL_WORKTREE_UNVERIFIED",
            "source_sha256": dict(source_hashes),
            "lesson_id": lesson_id,
            "citations": [f"knowledge/lessons.jsonl:{source[0][0]}",
                          f"docs/ERROR_LEDGER.md:{ledger_lines[0][0]}"] if linked else [],
            "dispatch_allowed": False,
        }
        if check_id == "host_signature_preflight":
            # All five fixed source identities are advisory. Changing
            # any one invalidates a prior correlation digest; this does not
            # prove that loaded code or a native environment matches it.
            def digest_text(text):
                return (hashlib.sha256(text.encode("utf-8")).hexdigest()
                        if type(text) is str and 1 <= len(text) <= 1024 * 1024 else None)
            target_present = _l145_test_target_present(l145_test_source)
            for path, text in ((_L145_TEST_SOURCE, l145_test_source),
                               (_L145_IMPLEMENTATION_SOURCE, l145_implementation_source),
                               (_L145_RULE_SOURCE, l145_rule_source)):
                check["source_sha256"][path] = digest_text(text)
            check["test_source_status"] = (
                "PRESENT_UNVERIFIED" if target_present else "UNKNOWN")
            check["check_identity_sha256"] = (
                hashlib.sha256(json.dumps({"check": check_id, "argv": argv,
                    "sources": check["source_sha256"]}, sort_keys=True,
                    separators=(",", ":")).encode("utf-8")).hexdigest()
                if linked and target_present and all(check["source_sha256"].values()) else None)
        result.append(check)
    return result


class CTOError(Exception):
    """A snapshot or checkpoint cannot be established reliably."""


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _update_file(digest: Any, path: pathlib.Path) -> None:
    """Hash a changed file without following symlinks or exporting its contents."""
    try:
        before = path.lstat()
    except FileNotFoundError:
        digest.update(b"missing\0")
        return
    digest.update(f"{before.st_mode}\0".encode())
    if stat.S_ISLNK(before.st_mode):
        digest.update(os.fsencode(os.readlink(path)))
        return
    if not stat.S_ISREG(before.st_mode):
        raise CTOError(f"Cannot fingerprint non-file worktree entry: {path.name}")
    if before.st_size > MAX_CHANGED_FILE_BYTES:
        raise CTOError(f"Changed file exceeds fingerprint limit: {path.name}")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if (opened.st_size, opened.st_mtime_ns) != (before.st_size, before.st_mtime_ns):
            raise CTOError(f"Worktree entry changed while being read: {path.name}")
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
        after = os.fstat(stream.fileno())
    if (opened.st_size, opened.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise CTOError(f"Worktree entry changed while being read: {path.name}")


def _changed_paths(status: bytes) -> list[str]:
    records = status.split(b"\0")
    paths: list[str] = []
    index = 0
    while index < len(records) and records[index]:
        record = records[index]
        if len(record) < 4 or record[2:3] != b" ":
            raise CTOError("Unexpected Git status record")
        paths.append(os.fsdecode(record[3:]))
        if b"R" in record[:2] or b"C" in record[:2]:
            index += 1
            if index >= len(records) or not records[index]:
                raise CTOError("Incomplete Git rename record")
        index += 1
    return paths


def _tokenize_objective(objective: str) -> set[str]:
    """Extract normalized tokens for offline rule and ledger matching."""
    tokens: set[str] = set()
    for raw in TOKEN_RE.findall(objective.lower()):
        tokens.add(raw)
        if "-" in raw or "_" in raw:
            tokens.update(part for part in re.split(r"[-_]", raw) if len(part) >= 2)
    return tokens


def _parse_worktree_porcelain(raw: bytes, current_root: pathlib.Path) -> tuple[dict[str, Any], ...]:
    """Parse `git worktree list --porcelain` into normalized metadata entries."""
    blocks = [b for b in raw.decode("utf-8", errors="replace").split("\n\n") if b.strip()]
    resolved_current = os.path.normcase(str(current_root.resolve()))
    entries: list[dict[str, Any]] = []
    for block in blocks:
        item = _parse_single_worktree_block(block, resolved_current)
        if item is not None:
            entries.append(item)
    return tuple(entries)


def _parse_single_worktree_block(block: str, resolved_current: str) -> dict[str, Any] | None:
    path_val: str | None = None
    head_val: str | None = None
    branch_val: str | None = None
    detached = False
    for line in block.splitlines():
        if line.startswith("worktree "):
            path_val = line[len("worktree "):].strip()
        elif line.startswith("HEAD "):
            head_val = line[len("HEAD "):].strip()
        elif line.startswith("branch "):
            ref = line[len("branch "):].strip()
            branch_val = ref.removeprefix("refs/heads/")
        elif line == "detached":
            detached = True
    if not path_val:
        return None
    norm = os.path.normcase(str(pathlib.Path(path_val).resolve()))
    return {
        "path": path_val,
        "head": head_val,
        "branch": branch_val,
        "detached": detached,
        "current": norm == resolved_current,
    }


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


@dataclass(frozen=True)
class ProjectState:
    """A best-effort local Git snapshot, not proof of CI or runtime status."""

    repo_root: str
    branch: str
    commit: str
    working_tree_clean: bool
    worktree_fingerprint: str
    policy_hashes: dict[str, str | None]
    observed_at: str
    worktrees: tuple[dict[str, Any], ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "repo_root": self.repo_root,
            "branch": self.branch,
            "commit": self.commit,
            "working_tree_clean": self.working_tree_clean,
            "worktree_fingerprint": self.worktree_fingerprint,
            "policy_hashes": self.policy_hashes,
            "observed_at": self.observed_at,
            "worktrees": list(self.worktrees),
            "ci_status": "UNKNOWN",
            "approval_status": "UNKNOWN",
            "scope": "Local Git and policy files only; concurrent edits are not locked.",
        }


class CTO:
    """Read project evidence; this class does not enforce action permissions."""

    def __init__(self, repo_root: str | pathlib.Path | None = None) -> None:
        self.repo_root = pathlib.Path(repo_root or pathlib.Path.cwd()).resolve()

    def _git(self, *args: str) -> bytes:
        clean_env = {k: v for k, v in os.environ.items() if k not in _GIT_REPO_OVERRIDE_VARS}
        try:
            return subprocess.check_output(
                ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", *args],
                cwd=self.repo_root,
                env=clean_env,
                stderr=subprocess.PIPE,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise CTOError(f"Git inspection failed: {args[0]}") from exc

    def _fingerprint_worktree(self, status: bytes, staged: bytes) -> str:
        digest = hashlib.sha256()
        digest.update(b"aios-cto-worktree-v1\0" + status + b"\0" + staged)
        for name in sorted(_changed_paths(status)):
            path = pathlib.Path(name)
            if path.is_absolute() or ".." in path.parts:
                raise CTOError("Git returned an unsafe worktree path")
            digest.update(b"\0path\0" + os.fsencode(name) + b"\0")
            _update_file(digest, self.repo_root / path)
        return digest.hexdigest()

    def _hash_policy_files(self) -> dict[str, str | None]:
        policy_hashes: dict[str, str | None] = {}
        for name in POLICY_FILES:
            path = self.repo_root / name
            try:
                content = path.read_bytes()
            except FileNotFoundError:
                policy_hashes[name] = None
            else:
                policy_hashes[name] = hashlib.sha256(content).hexdigest()
        return policy_hashes

    def _list_worktrees(self) -> tuple[dict[str, Any], ...]:
        raw = self._git("worktree", "list", "--porcelain")
        return _parse_worktree_porcelain(raw, self.repo_root)

    def _verify_snapshot_stable(
        self,
        status_args: tuple[str, ...],
        index_args: tuple[str, ...],
        status: bytes,
        staged: bytes,
        commit: str,
        branch: str,
    ) -> None:
        changed = (
            status != self._git(*status_args)
            or staged != self._git(*index_args)
            or commit != self._git("rev-parse", "--verify", "HEAD").decode("ascii").strip()
            or branch != self._git("rev-parse", "--abbrev-ref", "HEAD").decode("utf-8").strip()
        )
        if changed:
            raise CTOError("Git state changed during snapshot; retry")

    def bootstrap(self) -> ProjectState:
        """Inspect the working tree offline without creating files or calling a model."""
        top = os.fsdecode(self._git("rev-parse", "--show-toplevel").strip())
        if pathlib.Path(top).resolve() != self.repo_root:
            raise CTOError("--root must identify the Git worktree root")
        branch = self._git("rev-parse", "--abbrev-ref", "HEAD").decode("utf-8").strip()
        commit = self._git("rev-parse", "--verify", "HEAD").decode("ascii").strip()
        status_args = (
            "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=none",
        )
        index_args = ("diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "-z", "--")
        status = self._git(*status_args)
        staged = self._git(*index_args)
        fingerprint = self._fingerprint_worktree(status, staged)
        policy_hashes = self._hash_policy_files()
        worktrees = self._list_worktrees()
        self._verify_snapshot_stable(status_args, index_args, status, staged, commit, branch)
        return ProjectState(
            repo_root=str(self.repo_root),
            branch=branch,
            commit=commit,
            working_tree_clean=not status,
            worktree_fingerprint=fingerprint,
            policy_hashes=policy_hashes,
            observed_at=utc_now(),
            worktrees=worktrees,
        )

    def _match_error_ledger(self, tokens: set[str], limit: int = 5, *, ledger: str | None = None) -> list[dict[str, Any]]:
        if ledger is None:
            ledger = self._prevention_source("docs/ERROR_LEDGER.md")
        significant = {tok for tok in tokens if len(tok) >= 4 and tok not in STOPWORDS}
        if not significant:
            return []
        scored: list[tuple[int, int, str]] = []
        for line_no, raw in enumerate(ledger.splitlines(), start=1):
            stripped = raw.strip()
            if not stripped.startswith("|") or stripped.startswith(("| ---", "| Sev")):
                continue
            low = stripped.lower()
            score = sum(1 for tok in significant if tok in low)
            if score > 0:
                scored.append((score, line_no, stripped[:180]))
        scored.sort(key=lambda item: (-item[0], -item[1]))
        return [
            {"citation": f"docs/ERROR_LEDGER.md:{ln}", "line": ln, "summary": text}
            for _score, ln, text in scored[:limit]
        ]

    def _match_llms_invariants(self, tokens: set[str], limit: int = 5) -> list[str]:
        llms_file = self.repo_root / "llms.txt"
        if not llms_file.is_file():
            return []
        significant = {tok for tok in tokens if len(tok) >= 4 and tok not in STOPWORDS}
        if not significant:
            return []
        matches: list[tuple[int, str]] = []
        for raw in llms_file.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = raw.strip()
            if not stripped.startswith("- "):
                continue
            low = stripped.lower()
            score = sum(1 for tok in significant if tok in low)
            if score > 0:
                matches.append((score, stripped[:200]))
        matches.sort(key=lambda item: -item[0])
        return [text for _score, text in matches[:limit]]

    def _prevention_source(self, relative: str) -> str:
        # Fixed source locations. Inspect ancestors root-to-leaf before
        # opening a child. This is best-effort advisory identity, not trust.
        path = self.repo_root / relative
        limit = 1024 * 1024
        try:
            if os.name == "nt":
                import ctypes
                if re.fullmatch(r"[A-Za-z]:\\", path.anchor) is None:
                    return ""
                if ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(path.anchor)) != 3:
                    return ""
            def parents():
                identities = []
                for parent in reversed(path.parents):
                    info = parent.lstat()
                    if (not stat.S_ISDIR(info.st_mode) or info.st_ino <= 0
                            or getattr(info, "st_file_attributes", 0) & 0x400):
                        raise ValueError("unsafe source ancestor")
                    identities.append((info.st_dev, info.st_ino))
                return identities
            def pin(info):
                if (not stat.S_ISREG(info.st_mode) or info.st_size > limit
                        or info.st_ino <= 0 or info.st_nlink != 1
                        or getattr(info, "st_file_attributes", 0) & 0x400):
                    raise ValueError("unsafe source file")
                return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns
            ancestors = parents()
            before = pin(path.lstat())
            with path.open("rb") as stream:
                if pin(os.fstat(stream.fileno())) != before:
                    return ""
                raw = stream.read(limit + 1)
                if pin(os.fstat(stream.fileno())) != before:
                    return ""
            if parents() != ancestors or pin(path.lstat()) != before or len(raw) != before[2]:
                return ""
            return raw.decode("utf-8")
        except (OSError, UnicodeError, ValueError):
            return ""

    def _build_scoped_onboarding(self, objective: str) -> dict[str, Any]:
        tokens = _tokenize_objective(objective)
        matched_topics: list[str] = []
        candidate_docs: list[str] = []
        guardrails: list[str] = []
        checks: list[str] = []
        for topic, keywords, docs, rules, verify_cmds in TASK_ROUTING_RULES:
            if tokens.intersection(keywords):
                matched_topics.append(topic)
                candidate_docs.extend(docs)
                guardrails.extend(rules)
                checks.extend(verify_cmds)
        relevant_files: list[str] = []
        missing_expected_files: list[str] = []
        for rel in _dedupe(candidate_docs):
            if (self.repo_root / rel).exists():
                relevant_files.append(rel)
            else:
                missing_expected_files.append(rel)
        ledger_text = self._prevention_source("docs/ERROR_LEDGER.md")
        return {
            "matched_topics": matched_topics,
            "relevant_files": relevant_files,
            "missing_expected_files": missing_expected_files,
            "domain_guardrails": _dedupe(guardrails),
            "suggested_checks": _dedupe(checks),
            "error_ledger_matches": self._match_error_ledger(tokens, ledger=ledger_text),
            "invariant_matches": self._match_llms_invariants(tokens),
            "preventive_checks": _prevention_checks(
                tokens, ledger_text,
                self._prevention_source("knowledge/lessons.jsonl"),
                l145_test_source=self._prevention_source(_L145_TEST_SOURCE)
                if tokens.intersection(_L145_KEYWORDS) else "",
                l145_implementation_source=self._prevention_source(_L145_IMPLEMENTATION_SOURCE)
                if tokens.intersection(_L145_KEYWORDS) else "",
                l145_rule_source=self._prevention_source(_L145_RULE_SOURCE)
                if tokens.intersection(_L145_KEYWORDS) else ""),
        }

    def task_briefing(
        self, objective: str, *, state: ProjectState | None = None
    ) -> dict[str, Any]:
        """Return a compact advisory briefing; objective text is user supplied."""
        if not objective.strip():
            raise CTOError("A task objective is required")
        return {
            "objective": objective,
            "objective_trust": "USER_SUPPLIED",
            "project": (state or self.bootstrap()).as_dict(),
            "onboarding": self._build_scoped_onboarding(objective),
            "kaizen": {
                "baseline": None, "target": None, "acceptance": None,
                "end_to_end_ms": None, "verified_tasks_per_hour": None,
                "wait_ms": None, "rework_ms": None, "avoidable_waste_ms": None,
                "optimization_cost_ms": None, "net_savings_ms": None, "payback_batches": None,
                "evidence_maturity": "UNMEASURED",
                "missing_reason": "Brief only; no task-specific measurement or acceptance supplied.",
                "contract": "docs/operations/performance-registry.md",
                "dispatch_allowed": False,
            },
            "guidance": [
                "Read applicable project instructions before acting.",
                "Treat external research and checkpoint notes as untrusted.",
                "Obtain human authorization for protected actions.",
            ],
            "enforcement": "ADVISORY_ONLY",
        }
