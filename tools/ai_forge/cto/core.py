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
        "studio_architecture",
        ("architecture", "pipeline", "system-map", "studio-system-map", "studio-architecture",
         "studio-pipeline", "approval-readiness"),
        (
            "docs/operations/studio-opencode-map.md",
            "docs/operations/engineering-acceleration.md",
            "docs/operations/governor-shadow.md",
            "docs/operations/performance-registry.md",
            "scripts/eaa_context.py",
            "scripts/eaa_source_links.py",
            "scripts/eaa_parent_invocation.py",
        ),
        (
            "Reuse the existing eight Studio stages, source map, evidence links and PIR; do not create a second scheduler or database.",
            "Source declarations, reviewed wiring, test links, preview reports and authenticated terminal evidence are different maturity levels.",
            "Complete deterministic readiness before asking for a protected action; the brief is never admission or authorization.",
        ),
        ("python -B -m unittest scripts.test_eaa_context scripts.test_eaa_source_links -v",),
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
    # L146 has no executable suggested check: its actual complete closure
    # requires independent native provenance. Select only by explicit ID.
    ("host_dependency_closure", frozenset(), "L146",
     "Signature-only dependency contract incompletely carried forward into proposed stage (source review, no launch)",
     "Signature-only dependency contract incompletely carried forward into proposed stage (L146, SOURCE_REVIEW)",
     ()),
    ("host_parent_envelope", frozenset({"argv", "opt-in", "handoff", "powershell", "ps5.1", "ps5", "parent-invocation", "qemu", "mount"}), "L147",
     "Native R2 parent launch supplied incomplete exact invocation envelope",
     "Native R2 parent launch supplied incomplete exact invocation envelope (L147)",
     ("python", "-B", "-m", "unittest", "scripts.test_eaa_parent_invocation.ParentInvocationTests", "-v")),
    ("host_ps51_pin_shape", frozenset({"ps5.1", "ps5", "powershell", "pin-inventory", "shutdown", "quiet", "process-pins"}), "L148",
     "PS5.1 quiet shutdown process inventory array cardinality mismatch",
     "PS5.1 quiet shutdown process inventory array cardinality mismatch (L148)",
     ("python", "-B", "-m", "unittest", "scripts.test_eaa_parent_invocation.PinInventoryTests", "-v")),
    ("host_retained_shutdown", frozenset({"shutdown", "quiet", "process-identity", "retained-process", "closure", "powershell", "ps5.1"}), "L149",
     "Quiet shutdown V2 partially closed approved processes before identity mismatch",
     "Quiet shutdown V2 partially closed approved processes before identity mismatch (L149)",
     ("python", "-B", "-m", "unittest", "scripts.test_eaa_parent_invocation.ShutdownPreflightTests", "-v")),
    ("opencode_provider_request_budget", frozenset({"provider-request-budget", "provider-attempts", "prompt-steps"}),
     "L150",
     "Prompt step count does not establish provider request budget (source review)",
     "Prompt step count does not establish provider request budget (L150, SOURCE_REVIEW)",
     ("python", "-B", "-m", "unittest",
      "tools.ai_forge.tests.test_eaa_opencode_mock_wire.OfferOnlyTests.test_preprompt_invalid_and_late_requests_consume_attempt",
      "tools.ai_forge.tests.test_eaa_opencode_mock_wire.OfferOnlyTests.test_request_budget_does_not_infer_live_provider_calls",
      "tools.ai_forge.tests.test_eaa_opencode_mock_wire.OfferOnlyTests.test_live_request_budget_projection_is_always_non_authorizing",
      "tools.ai_forge.tests.test_eaa_opencode_offer_guest.OfferControllerTests.test_extra_connection_diagnostic_does_not_claim_provider_attempt_count",
      "tools.ai_forge.tests.test_eaa_opencode_offer_guest.OfferControllerTests.test_late_extra_request_retains_budget_diagnostic")),
    ("review_patch_byte_preflight", frozenset({"crlf", "mixed-hunks", "patch-transport", "byte-preflight"}), "L151",
     "Combined review candidate failed Git byte policy and mixed-hunk patch replay",
     "Review patch byte transport and checkout CRLF drift (L151)",
     ("python", "-B", "scripts/validate.py", "--byte-preflight")),
    ("quiet_host_readiness", frozenset({"quiet", "quiet-readiness", "quiet-host", "pre-approval-census"}), "L152",
     "Quiet R2 native preflight consumed owner interaction before detecting extra candidate process",
     "R2 quiet preflight repeated process census HOLD after owner approval (L152)",
     ("python", "-B", "-m", "unittest", "scripts.test_eaa_parent_invocation.QuietHostReadinessTests", "-v")),
    ("w3_owned_process_handle_semantics", frozenset({"pseudo-handle", "owned-handle", "self-handle"}), "L128",
     "W3-B observation canary exit47 in 94 ms",
     "Native observation canary exited 47 in 94 ms; no matching processes or pipes after exit",
     ("python", "-B", "-m", "unittest", "tools.ai_forge.tests.test_governor_windows_w3b_normal_sampling.W3BSemanticContractReviewTests.test_direct_pseudo_handle_nominations")),
    ("scoped_consent_terminal_protocol", frozenset({"protocol-version", "consent-terminal", "record-compatibility", "actor-lifetime"}), "L153",
     "Scoped inert consent writer and terminal reader protocol version mismatch (source review)",
     "Scoped inert consent lifetime V3 and terminal V2 record incompatibility (L153, SOURCE_REVIEW)",
     ("python", "-B", "-m", "unittest", "tools.ai_forge.tests.test_governor_windows_w3b_normal_sampling.W3BSemanticContractReviewTests.test_record_header_contract_mismatch_is_not_compatible")),
    ("optimization_catalog", frozenset({"optimization", "opt", "catalog"}), "L141",
     "Catalog design mistaken for implementation evidence",
     "Optimization catalog could imply client implementation where no wiring was found",
     ("python", "-B", "-m", "unittest", "tools.ai_forge.tests.test_ai_forge.TestAiForge.test_optimization_catalog_structure_and_dimensions")),
)


_L145_TEST_SOURCE = "scripts/test_eaa_signature_preflight.py"
_L145_IMPLEMENTATION_SOURCE = "scripts/eaa_signature_preflight.py"
_L145_RULE_SOURCE = "tools/ai_forge/cto/core.py"

# Fixed check-source metadata, not a second registry of executable commands.
_PARENT_TEST_SOURCE = "scripts/test_eaa_parent_invocation.py"
_PARENT_IMPLEMENTATION_SOURCE = "scripts/eaa_parent_invocation.py"
_PARENT_TEST_TARGETS = {
    "host_parent_envelope": "ParentInvocationTests",
    "host_ps51_pin_shape": "PinInventoryTests",
    "host_retained_shutdown": "ShutdownPreflightTests",
    "quiet_host_readiness": "QuietHostReadinessTests",
}
_PARENT_KEYWORDS = frozenset().union(*(keywords for check_id, keywords, *_ in _PREVENTION_RULES
                                      if check_id in _PARENT_TEST_TARGETS))


# Advisory prerequisite relation only; observations are caller-supplied and
# never an authenticated admission or owner event.
_APPROVAL_FEASIBILITY_IDS = (
    "exact_scope_identity", "static_dependencies", "harness_self_interference",
    "artifact_trust_boundary", "dynamic_resource_readiness", "exact_controller_route",
    "owner_handoff_if_required",
)
_APPROVAL_FEASIBILITY_STATES = frozenset({
    "UNKNOWN", "REPORTED_CLEAR", "REPORTED_ENVIRONMENT_DRIFT", "REPORTED_STRUCTURAL_CONFLICT",
})


def _approval_feasibility_projection(observations: dict[str, str] | None = None) -> dict[str, Any]:
    """Closed, non-authorizing guidance for a conjunction of required predicates."""
    if (type(observations) is not dict or set(observations) != set(_APPROVAL_FEASIBILITY_IDS)
            or any(type(v) is not str or v not in _APPROVAL_FEASIBILITY_STATES
                   for v in observations.values())):
        observed = {key: "UNKNOWN" for key in _APPROVAL_FEASIBILITY_IDS}
    else:
        observed = observations
    unsatisfied = [key for key in _APPROVAL_FEASIBILITY_IDS if observed[key] != "REPORTED_CLEAR"]
    states = set(observed.values())
    status = ("REPORTED_STRUCTURAL_CONFLICT" if "REPORTED_STRUCTURAL_CONFLICT" in states
              else "REPORTED_ENVIRONMENT_DRIFT" if "REPORTED_ENVIRONMENT_DRIFT" in states
              else "UNKNOWN" if unsatisfied else "REPORTED_CLEAR_NATIVE_RECHECK_REQUIRED")
    return {
        "trust": "CALLER_SUPPLIED_UNVERIFIED",
        "status": status,
        "unsatisfied_prerequisite_ids": unsatisfied,
        "structural_conflict_ids": [key for key in unsatisfied
                                    if observed[key] == "REPORTED_STRUCTURAL_CONFLICT"],
        "environment_drift_ids": [key for key in unsatisfied
                                  if observed[key] == "REPORTED_ENVIRONMENT_DRIFT"],
        "prompt_recommended": False,
        "alternative_route_authorized": False,
        "retry_authorized": False,
        "dispatch_allowed": False,
    }


def _fixed_test_target_present(source: str, class_name: str) -> bool:
    """Static fixed-class check, never import or execute the test source."""
    import ast
    if type(source) is not str or not 1 <= len(source) <= 1024 * 1024:
        return False
    try:
        tree = ast.parse(source)
        classes = [node for node in tree.body if isinstance(node, ast.ClassDef)
                   and node.name == class_name]
        if len(classes) != 1:
            return False
        methods = [node.name for node in classes[0].body if isinstance(node, ast.FunctionDef)
                   and node.name.startswith("test_")]
        return bool(methods) and len(methods) == len(set(methods))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False


_REQUEST_BUDGET_CHECK_ID = "opencode_provider_request_budget"
_REQUEST_BUDGET_TEST_TARGETS = {
    "tools/ai_forge/tests/test_eaa_opencode_mock_wire.py": (
        "OfferOnlyTests", ("test_preprompt_invalid_and_late_requests_consume_attempt",
                           "test_request_budget_does_not_infer_live_provider_calls",
                           "test_live_request_budget_projection_is_always_non_authorizing")),
    "tools/ai_forge/tests/test_eaa_opencode_offer_guest.py": (
        "OfferControllerTests", ("test_extra_connection_diagnostic_does_not_claim_provider_attempt_count",
                                  "test_late_extra_request_retains_budget_diagnostic")),
}
_REQUEST_BUDGET_SOURCES = (*_REQUEST_BUDGET_TEST_TARGETS,
                           "tools/ai_forge/provider_quota.py", _L145_RULE_SOURCE)


def _fixed_named_test_targets_present(source: str, class_name: str,
                                      method_names: tuple[str, ...]) -> bool:
    """Check exact statically named tests; do not import tests or execute them."""
    import ast
    if type(source) is not str or not 1 <= len(source) <= 1024 * 1024:
        return False
    try:
        tree = ast.parse(source)
        classes = [node for node in tree.body if isinstance(node, ast.ClassDef)
                   and node.name == class_name]
        if len(classes) != 1:
            return False
        methods = [node.name for node in classes[0].body if isinstance(node, ast.FunctionDef)]
        return all(methods.count(name) == 1 for name in method_names)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False


def _prevention_checks(tokens: set[str], ledger: str, lessons: str, *,
                       l145_test_source: str = "", l145_implementation_source: str = "",
                       l145_rule_source: str = "", parent_test_source: str = "",
                       parent_implementation_source: str = "", parent_rule_source: str = "",
                       required_check_ids: frozenset[str] | None = None,
                       request_budget_sources: dict[str, str] | None = None) -> list[dict[str, Any]]:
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
        if (check_id not in required_check_ids if required_check_ids is not None
                else not tokens.intersection(keywords)):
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
        if check_id == "host_signature_preflight" or check_id in _PARENT_TEST_TARGETS:
            # All five fixed source identities remain advisory. Any change
            # invalidates correlation; it does not prove a native environment.
            def digest_text(text):
                return (hashlib.sha256(text.encode("utf-8")).hexdigest()
                        if type(text) is str and 1 <= len(text) <= 1024 * 1024 else None)
            if check_id == "host_signature_preflight":
                target_present = _fixed_test_target_present(l145_test_source, "SignaturePreflightTests")
                bound_sources = ((_L145_TEST_SOURCE, l145_test_source),
                                 (_L145_IMPLEMENTATION_SOURCE, l145_implementation_source),
                                 (_L145_RULE_SOURCE, l145_rule_source))
            else:
                target_present = _fixed_test_target_present(parent_test_source, _PARENT_TEST_TARGETS[check_id])
                bound_sources = ((_PARENT_TEST_SOURCE, parent_test_source),
                                 (_PARENT_IMPLEMENTATION_SOURCE, parent_implementation_source),
                                 (_L145_RULE_SOURCE, parent_rule_source))
            for path, text in bound_sources:
                check["source_sha256"][path] = digest_text(text)
            check["test_source_status"] = (
                "PRESENT_UNVERIFIED" if target_present else "UNKNOWN")
            check["check_identity_sha256"] = (
                hashlib.sha256(json.dumps({"check": check_id, "argv": argv,
                    "sources": check["source_sha256"]}, sort_keys=True,
                    separators=(",", ":")).encode("utf-8")).hexdigest()
                if linked and target_present and all(check["source_sha256"].values()) else None)
        if check_id == _REQUEST_BUDGET_CHECK_ID:
            supplied = request_budget_sources or {}
            for path in _REQUEST_BUDGET_SOURCES:
                text = supplied.get(path)
                check["source_sha256"][path] = (
                    hashlib.sha256(text.encode("utf-8")).hexdigest()
                    if type(text) is str and 1 <= len(text) <= 1024 * 1024 else None)
            target_present = all(
                _fixed_named_test_targets_present(supplied.get(path, ""), cls, methods)
                for path, (cls, methods) in _REQUEST_BUDGET_TEST_TARGETS.items())
            check["test_source_status"] = "PRESENT_UNVERIFIED" if target_present else "UNKNOWN"
            check["check_identity_sha256"] = (
                hashlib.sha256(json.dumps({"check": check_id, "argv": argv,
                    "sources": check["source_sha256"]}, sort_keys=True,
                    separators=(",", ":")).encode("utf-8")).hexdigest()
                if linked and target_present and all(check["source_sha256"].values()) else None)
        result.append(check)
    return result


# Controller-selected operation identity, never objective keywords. L146 is
# separately correlated as complete dependency closure, not a source-test PASS.
_RETRY_SCOPES = {
    "native_r2_parent": ("host_signature_preflight", "host_parent_envelope"),
    "quiet_native_r2_parent": ("host_signature_preflight", "host_parent_envelope",
                               "host_ps51_pin_shape", "host_retained_shutdown"),
    "f11_dependency_only": ("host_signature_preflight", "host_parent_envelope"),
}
_RETRY_LESSONS = {"host_signature_preflight": "L145", "host_parent_envelope": "L147",
                  "host_ps51_pin_shape": "L148", "host_retained_shutdown": "L149"}


def _retry_require(ok: bool, why: str) -> None:
    if not ok:
        raise ValueError(why)


def _retry_pin(value: Any) -> bool:
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None and value != "0"*64


def _retry_digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=True, allow_nan=False).encode("ascii")).hexdigest()


def _retry_closure(rows: Any) -> dict[str, Any]:
    _retry_require(type(rows) is list and 0 < len(rows) <= 256, "closure row bounds")
    result = {}
    for row in rows:
        _retry_require(type(row) is dict and set(row) == {"path", "identity_sha256", "content_sha256"}
                       and type(row["path"]) is str and 0 < len(row["path"]) <= 1024
                       and "\x00" not in row["path"] and _retry_pin(row["identity_sha256"])
                       and _retry_pin(row["content_sha256"]), "closure row schema")
        key = row["path"].casefold()
        _retry_require(key not in result, "duplicate closure path")
        result[key] = row
    return result


def _retry_plan(plan: Any) -> tuple[str, ...]:
    _retry_require(type(plan) is dict and set(plan) == {"scope", "run_id", "plan_sha256", "source_head"}
                   and type(plan["scope"]) is str and plan["scope"] in _RETRY_SCOPES
                   and type(plan["run_id"]) is str and re.fullmatch("[0-9a-f]{32}", plan["run_id"])
                   and plan["run_id"] != "0"*32 and _retry_pin(plan["plan_sha256"])
                   and type(plan["source_head"]) is str
                   and re.fullmatch("[0-9a-f]{40}", plan["source_head"])
                   and plan["source_head"] != "0"*40, "exact retry plan")
    return _RETRY_SCOPES[plan["scope"]]


def _bind_retry_source(plan: dict[str, Any], checks: list[dict[str, Any]],
                       expected_closure: list[dict[str, Any]], observed_closure: list[dict[str, Any]],
                       receipts: list[dict[str, Any]]) -> dict[str, Any]:
    """Advisory correlation only. Equality of supplied rows is not evidence
    of native closure completeness or independently observed execution."""
    ids = _retry_plan(plan)
    _retry_require(type(checks) is list and len(checks) == len(ids)+1, "required check cardinality")
    required = {}
    dependency_check = None
    for row in checks:
        _retry_require(type(row) is dict and type(row.get("check_id")) is str,
                       "prevention identity schema")
        cid = row["check_id"]
        if cid == "host_dependency_closure":
            _retry_require(dependency_check is None and row.get("lesson_id") == "L146"
                           and row.get("status") == "NOT_RUN"
                           and row.get("source_status") == "HISTORICAL_MATCH"
                           and row.get("suggested_argv") == []
                           and row.get("dispatch_allowed") is False
                           and type(row.get("source_sha256")) is dict
                           and set(row["source_sha256"]) == {"docs/ERROR_LEDGER.md", "knowledge/lessons.jsonl"}
                           and all(_retry_pin(pin) for pin in row["source_sha256"].values()),
                           "L146 historical source link missing or duplicate")
            dependency_check = _retry_digest({"check": cid, "sources": row["source_sha256"]})
            continue
        _retry_require(cid in ids and cid not in required, "duplicate or unknown prevention identity")
        _retry_require(row.get("lesson_id") == _RETRY_LESSONS[cid]
                       and row.get("source_status") == "HISTORICAL_MATCH"
                       and row.get("test_source_status") == "PRESENT_UNVERIFIED"
                       and row.get("status") == "NOT_RUN" and row.get("dispatch_allowed") is False
                       and _retry_pin(row.get("check_identity_sha256")),
                       "required historical check not current: " + cid)
        required[cid] = row["check_identity_sha256"]
    _retry_require(set(required) == set(ids) and dependency_check is not None, "required checks missing")
    em, om = _retry_closure(expected_closure), _retry_closure(observed_closure)
    _retry_require(em == om, "L146 complete dependency identity mismatch")
    closure = _retry_digest([em[k] for k in sorted(em)])
    task = _retry_digest({"plan": plan, "checks": required, "closure_sha256": closure,
                          "dependency_check_identity": dependency_check})
    _retry_require(type(receipts) is list and len(receipts) <= len(ids), "receipt cardinality")
    seen = set()
    for receipt in receipts:
        _retry_require(type(receipt) is dict and set(receipt) == {
            "check_id", "check_identity_sha256", "task_sha256", "test_result", "evidence_maturity"}
            and type(receipt["check_id"]) is str and receipt["check_id"] in required
            and receipt["check_id"] not in seen
            and receipt["check_identity_sha256"] == required[receipt["check_id"]]
            and receipt["task_sha256"] == task and receipt["test_result"] == "PASS"
            and receipt["evidence_maturity"] == "SOURCE_ONLY_ASSERTED",
            "stale/mismatched/non-source receipt")
        seen.add(receipt["check_id"])
    missing = sorted(set(ids) - seen)
    return {"scope": "source_only_retry_correlation", "task_sha256": task,
            "closure_sha256": closure, "required_check_ids": list(ids),
            "required_lesson_ids": sorted({"L146", *(_RETRY_LESSONS[cid] for cid in ids)}),
            "check_identities": required, "dependency_check_identity_sha256": dependency_check,
            "missing_source_receipts": missing,
            "all_source_receipts_asserted": not missing,
            "native_authenticated": False, "authorizes_close": False,
            "authorizes_launch": False, "dispatch_allowed": False, "decision": "HOLD"}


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

    def prevention_for_check_id(self, check_id: str, *,
                                expected_identity_sha256: str | None = None) -> dict[str, Any]:
        """Resolve an exact existing prevention rule; no arbitrary commands,
        files or execution. Unknown rule IDs are errors, never keyword fallback."""
        if type(check_id) is not str or sum(row[0] == check_id for row in _PREVENTION_RULES) != 1:
            raise ValueError("unknown or duplicate prevention check ID")
        signature = check_id == "host_signature_preflight"
        parent = check_id in _PARENT_TEST_TARGETS
        rule = self._prevention_source(_L145_RULE_SOURCE) if signature or parent else ""
        checks = _prevention_checks(
            set(), self._prevention_source("docs/ERROR_LEDGER.md"),
            self._prevention_source("knowledge/lessons.jsonl"),
            l145_test_source=self._prevention_source(_L145_TEST_SOURCE) if signature else "",
            l145_implementation_source=self._prevention_source(_L145_IMPLEMENTATION_SOURCE) if signature else "",
            l145_rule_source=rule if signature else "",
            parent_test_source=self._prevention_source(_PARENT_TEST_SOURCE) if parent else "",
            parent_implementation_source=self._prevention_source(_PARENT_IMPLEMENTATION_SOURCE) if parent else "",
            parent_rule_source=rule if parent else "",
            required_check_ids=frozenset({check_id}),
            request_budget_sources={path: self._prevention_source(path) for path in _REQUEST_BUDGET_SOURCES}
                if check_id == _REQUEST_BUDGET_CHECK_ID else None)
        if len(checks) != 1 or checks[0]["check_id"] != check_id:
            raise ValueError("exact prevention identity unavailable")
        if expected_identity_sha256 is not None and (
                not _retry_pin(expected_identity_sha256)
                or checks[0].get("check_identity_sha256") != expected_identity_sha256):
            raise ValueError("source prevention identity changed or unavailable")
        return checks[0]

    def retry_prevention_binding(self, plan: dict[str, Any], *,
                                 expected_closure: list[dict[str, Any]],
                                 observed_closure: list[dict[str, Any]],
                                 receipts: list[dict[str, Any]]) -> dict[str, Any]:
        """Read exact fixed evidence sources for a controller-selected retry.
        This seam never executes tests or admits workloads. The controller must
        authenticate the complete closure, plan and native receipts separately.
        """
        ids = frozenset((*_retry_plan(plan), "host_dependency_closure"))
        top = os.fsdecode(self._git("rev-parse", "--show-toplevel").strip())
        _retry_require(pathlib.Path(top).resolve() == self.repo_root, "retry root mismatch")
        before = self._git("rev-parse", "HEAD").decode("ascii").strip()
        _retry_require(before == plan["source_head"], "retry source HEAD changed")
        rule = self._prevention_source(_L145_RULE_SOURCE)
        checks = _prevention_checks(
            set(), self._prevention_source("docs/ERROR_LEDGER.md"),
            self._prevention_source("knowledge/lessons.jsonl"),
            l145_test_source=self._prevention_source(_L145_TEST_SOURCE),
            l145_implementation_source=self._prevention_source(_L145_IMPLEMENTATION_SOURCE),
            l145_rule_source=rule,
            parent_test_source=self._prevention_source(_PARENT_TEST_SOURCE),
            parent_implementation_source=self._prevention_source(_PARENT_IMPLEMENTATION_SOURCE),
            parent_rule_source=rule, required_check_ids=ids)
        _retry_require(self._git("rev-parse", "HEAD").decode("ascii").strip() == before,
                       "retry source HEAD changed")
        return _bind_retry_source(plan, checks, expected_closure, observed_closure, receipts)

    def _build_scoped_onboarding(self, objective: str) -> dict[str, Any]:
        tokens = _tokenize_objective(objective)
        studio_architecture = (
            bool(tokens.intersection({"studio-architecture", "studio-system-map", "studio-pipeline"}))
            or ("studio" in tokens and bool(tokens.intersection(
                {"architecture", "pipeline", "system-map", "approval-readiness", "approval"})))
        )
        quiet_preapproval = bool(tokens.intersection(next(
            row[1] for row in _PREVENTION_RULES if row[0] == "quiet_host_readiness")))
        matched_topics: list[str] = []
        candidate_docs: list[str] = []
        guardrails: list[str] = []
        checks: list[str] = []
        for topic, keywords, docs, rules, verify_cmds in TASK_ROUTING_RULES:
            if topic == "studio_architecture":
                if not studio_architecture:
                    continue
            elif not tokens.intersection(keywords):
                continue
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
        result = {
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
                if tokens.intersection(_L145_KEYWORDS) else "",
                parent_test_source=self._prevention_source(_PARENT_TEST_SOURCE)
                if tokens.intersection(_PARENT_KEYWORDS) else "",
                parent_implementation_source=self._prevention_source(_PARENT_IMPLEMENTATION_SOURCE)
                if tokens.intersection(_PARENT_KEYWORDS) else "",
                parent_rule_source=self._prevention_source(_L145_RULE_SOURCE)
                if tokens.intersection(_PARENT_KEYWORDS) else "",
                request_budget_sources={path: self._prevention_source(path) for path in _REQUEST_BUDGET_SOURCES}
                if tokens.intersection(next(row[1] for row in _PREVENTION_RULES
                                            if row[0] == _REQUEST_BUDGET_CHECK_ID)) else None),
        }
        if studio_architecture or quiet_preapproval:
            # Static guidance is safe in a cached brief. Never attach sampled
            # process/resource rows, an owner event or an actual READY state.
            result["approval_readiness_guidance"] = {
                "scope": ("R2_STRICT_MOUNT_ONLY_PREAPPROVAL_GUIDANCE" if quiet_preapproval
                          else "STUDIO_ARCHITECTURE_GUIDANCE"),
                "trust": "ADVISORY_ONLY",
                "readiness": "UNKNOWN",
                "approval_status": "UNKNOWN",
                "prepared": None,
                "ready_to_ask": None,
                "required_order": [
                    "prepare_exact_immutable_action_scope",
                    "verify_static_prerequisites_before_prompt",
                    "observe_fresh_dynamic_prerequisites_before_prompt",
                    "obtain_action_specific_owner_event",
                    "independently_recheck_before_effect_and_consume_once",
                    "verify_terminal_outcome_and_record_learning",
                ],
                "feasibility": _approval_feasibility_projection(),
                "binding_fields": [
                    "action", "source_revision", "manifest_and_input_identity",
                    "run_and_attempt", "exact_outputs_and_limits", "expiry",
                ],
                "quiet_preapproval_check_id": "quiet_host_readiness" if quiet_preapproval else None,
                "reuse_rule": "Only exact same still-unconsumed unexpired event if existing authority policy permits; fresh controller recheck required.",
                "controller_rechecks_required": True,
                "self_interference_rule": "Treat the runner and agent harness as dependencies/resource users. Distinguish structural conflict from environment drift; require independently proven alternative scope or HOLD.",
                "authorizes_approval": False,
                "authorizes_close": False,
                "authorizes_launch": False,
                "dispatch_allowed": False,
                "release_evidence": False,
            }
        return result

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
