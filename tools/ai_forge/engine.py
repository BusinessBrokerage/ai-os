"""Core ai-forge orchestration engine: policy -> plan -> generate -> verify -> rollback -> learn."""

from __future__ import annotations

import json

import difflib
import hashlib
import inspect
import pathlib
import re
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urlparse

from .backends import LocalGatewayBackend, extract_file_content
from .escalation import build_escalation_pack
from .governor import RAM_CAP_MIB, _number
from .governor_client import preview as governor_preview
from .ledger import Ledger
from .policy import (
    COMPLEXITY_CRITICAL,
    CPU_MODEL_ID,
    DEFAULT_BASELINE_CLOUD_TOKENS,
    GPU_DEFAULT_ENDPOINT,
    GPU_MODEL_ID,
    LOCAL_MAX_OUTPUT_TOKENS,
    LOCAL_TICKET_TOKEN_BUDGET,
    LOCAL_TICKET_WALL_BUDGET_MS,
    MAX_BATCH_SIZE,
    MAX_LOCAL_ATTEMPTS,
    PREVIOUS_ERROR_MAX_CHARS,
    CPU_DEFAULT_ENDPOINT,
    estimate_tokens,
    normalize_rel_path,
    prompt_limit_for_tier,
    recommend_route_for_ticket,
    score_task_complexity,
    validate_ticket_for_local,
)
from .queue import TaskQueue, TaskTicket


def audit_unix_lf(repo_root: pathlib.Path, target_files: list[str]) -> dict[str, Any]:
    """Tier 0 deterministic check: shell/nftables targets must use Unix LF line endings."""
    checked: list[str] = []
    crlf_found: list[str] = []
    root_resolved = repo_root.resolve()
    for rel in target_files:
        if not rel.endswith((".sh", ".nft")):
            continue
        full = (root_resolved / rel).resolve()
        if root_resolved not in full.parents or not full.exists():
            continue
        checked.append(rel)
        if b"\r" in full.read_bytes():
            crlf_found.append(rel)
    return {
        "checked": checked,
        "crlf_found": crlf_found,
        "ok": len(crlf_found) == 0,
    }


def _infer_route(backend: Any) -> str:
    if getattr(backend, "name", "") == "dry-run":
        return "dry_run"
    if getattr(backend, "role", "") == "cpu":
        return "cpu_router"
    ep = str(getattr(backend, "endpoint", "") or "")
    if ep:
        try:
            if urlparse(ep).port == 8081:
                return "cpu_router"
        except ValueError:
            pass
    return "gpu_gateway"


ORACLE_RETRY_TEMPS: tuple[float, ...] = (0.25, 0.55, 0.80)
_CORRUPT_OUTPUT_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufffd]")
# Cache for backend.generate() signature inspection to avoid repeated reflection
_BACKEND_SIG_CACHE: dict[type, tuple[set[str], bool]] = {}
_BACKEND_SIG_CACHE_LOCK = threading.Lock()


def _plan_governor_preview(request: object, *, route: str, eligible: bool) -> dict[str, Any]:
    """Optional read-only planning annotation; never changes routing or execution."""
    hold = {"mode": "shadow_preview", "decision": "HOLD",
            "reason": "invalid or ineligible preview request",
            "authorizes_dispatch": False, "releases_resources": False}
    context = {"estimate_source": "USER_SUPPLIED_UNVERIFIED", "planned_route": route,
               "reservation_acquired": False, "execution_guarded": False}
    if (not isinstance(request, dict)
            or set(request) != {"enabled", "ram_mib", "vram_mib"}
            or request["enabled"] is not True or not eligible
            or route not in ("cpu_router", "gpu_gateway")):
        return {**hold, **context}
    ram, vram = request["ram_mib"], request["vram_mib"]
    if (not _number(ram) or not _number(vram) or ram > RAM_CAP_MIB or vram > 5300
            or (route == "cpu_router" and vram != 0)):
        return {**hold, **context}
    try:
        result = governor_preview(enabled=True, ram_mib=ram, vram_mib=vram,
                                  gpu=route == "gpu_gateway")
        if (not isinstance(result, dict)
                or set(result) != {"mode", "decision", "reason", "authorizes_dispatch", "releases_resources"}
                or result["mode"] != "shadow_preview" or result["decision"] not in ("HOLD", "WOULD_FIT")
                or not isinstance(result["reason"], str) or len(result["reason"]) > 200
                or (result["decision"] == "HOLD" and not result["reason"])
                or (result["decision"] == "WOULD_FIT" and result["reason"])
                or result["authorizes_dispatch"] is not False or result["releases_resources"] is not False):
            raise ValueError("invalid preview response")
    except Exception:  # noqa: BLE001 - planning must not turn preview failures into permission
        result = {**hold, "reason": "preview unavailable or invalid"}
    return {**result, **context}


def max_output_tokens_for_target(original_text: str = "", existed: bool = False) -> int:
    """Bounds local generation to roughly twice the current target size (never 5k blindly)."""
    if not existed or not original_text.strip():
        return min(2048, LOCAL_MAX_OUTPUT_TOKENS)
    src_tokens = estimate_tokens(original_text)
    return max(512, min(LOCAL_MAX_OUTPUT_TOKENS, int(src_tokens * 2.0) + 256))


def _compact_previous_error(previous_error: str) -> str:
    """Keeps retry feedback short and stable so prompt growth stays bounded."""
    clean = "".join(ch for ch in (previous_error or "") if ch in "\n\t" or ord(ch) >= 32)
    clean = clean.replace("\ufffd", " ").strip()
    lines = clean.splitlines()[-12:]
    tail = "\n".join(lines)
    if len(tail) > PREVIOUS_ERROR_MAX_CHARS:
        tail = tail[-PREVIOUS_ERROR_MAX_CHARS:]
    return tail.strip()


def _unapplied_review_hold(ticket_id: str, route: str = "unassigned") -> dict[str, Any]:
    """No candidate verification or completion evidence from the unchanged file."""
    return {"ticket_id": ticket_id, "status": "review_only_unverified",
            "reason": "isolated unapplied builder review is not available; no work executed",
            "route": route, "candidate_applied": False, "candidate_verified": False,
            "dispatch_allowed": False, "cloud_tokens_saved": 0}


def validate_output_content(new_content: str) -> str:
    """Deterministic quality gate applied before writing or verifying local output."""
    if not new_content.strip():
        return "worker output was empty"
    match = _CORRUPT_OUTPUT_RE.search(new_content)
    if match:
        ch = match.group(0)
        if ch == "\ufffd":
            return "worker output contains Unicode replacement characters (encoding corruption)"
        return f"worker output contains control character U+{ord(ch):04X}"
    return ""


def _cached_backend_sig(backend: Any) -> tuple[set[str], bool]:
    """Cache inspect.signature() results per backend class to avoid repeated reflection."""
    backend_cls = type(backend)
    with _BACKEND_SIG_CACHE_LOCK:
        cached = _BACKEND_SIG_CACHE.get(backend_cls)
        if cached is not None:
            return cached
    supported: set[str] = set()
    accepts_var_kw = False
    try:
        for name, param in inspect.signature(backend.generate).parameters.items():
            if param.kind == inspect.Parameter.VAR_KEYWORD:
                accepts_var_kw = True
            elif name in ("temperature", "min_p", "max_tokens"):
                supported.add(name)
    except (TypeError, ValueError):
        pass
    result = (supported, accepts_var_kw)
    with _BACKEND_SIG_CACHE_LOCK:
        _BACKEND_SIG_CACHE[backend_cls] = result
    return result


def _call_backend_generate(
    backend: Any,
    prompt: str,
    current_file_content: str | None,
    *,
    temperature: float = 0.15,
    min_p: float = 0.05,
    max_tokens: int | None = None,
    ticket_id: str | None = None,
) -> Any:
    """Calls backend.generate with only the keyword arguments its signature supports."""
    supported, accepts_var_kw = _cached_backend_sig(backend)
    kwargs: dict[str, Any] = {}
    if max_tokens is not None and ("max_tokens" in supported or accepts_var_kw):
        kwargs["max_tokens"] = int(max_tokens)
    if "temperature" in supported or accepts_var_kw:
        kwargs["temperature"] = temperature
    if "min_p" in supported or accepts_var_kw:
        kwargs["min_p"] = min_p
    if "ticket_id" in supported or accepts_var_kw:
        kwargs["ticket_id"] = ticket_id
    return backend.generate(
        prompt,
        current_file_content=current_file_content,
        **kwargs,
    )


def _derive_adapted_hints(learning_summary: dict[str, Any]) -> list[str]:
    tax = learning_summary.get("failure_taxonomy") or {}
    hints: list[str] = []
    if tax.get("bad_output", 0) > 0:
        hints.append(
            "Require one fenced code block containing the complete target file (prior bad_output observed)."
        )
    if tax.get("verify_failed", 0) > 0:
        hints.append(
            "Preserve existing public symbols and satisfy verify_cmd invariants (prior verify_failed observed)."
        )
    if tax.get("budget_exceeded", 0) > 0:
        hints.append(
            "Trim target context or split large files (prior prompt_budget_exceeded observed)."
        )
    if tax.get("policy_blocked", 0) > 0:
        hints.append(
            "Route protected paths or >2-file edits directly to Tier 3 cloud escalation."
        )
    if tax.get("backend_error", 0) > 0:
        hints.append(
            "Verify a resident model is loaded on :12349/:8080 or CPU :8081 before execution."
        )
    route_stats = learning_summary.get("route_stats") or {}
    for route_name, stats in sorted(route_stats.items()):
        runs = int(stats.get("runs", 0) or 0)
        pass_rate = float(stats.get("pass_rate", 1.0) or 0.0)
        if runs >= 2 and pass_rate < 0.5:
            hints.append(
                f"Route '{route_name}' pass rate is {pass_rate:.0%} across {runs} runs; planner prefers healthier fallback."
            )
    return hints


class ForgeEngine:
    def __init__(
        self,
        repo_root: pathlib.Path,
        queue_path: pathlib.Path | None = None,
        ledger_path: pathlib.Path | None = None,
        escalations_dir: pathlib.Path | None = None,
    ) -> None:
        self.repo_root = repo_root.resolve()
        self.queue = TaskQueue(queue_path or (self.repo_root / "tasks" / "queue.json"))
        self.ledger = Ledger(
            ledger_path or (self.repo_root / "tools" / "ai_forge" / "state" / "ledger.db")
        )
        self.escalations_dir = escalations_dir or (
            self.repo_root / "tools" / "ai_forge" / "escalations"
        )

    def _resolve_safe_path(self, rel_path: str) -> pathlib.Path:
        norm = normalize_rel_path(rel_path)
        full = (self.repo_root / norm).resolve()
        if self.repo_root not in full.parents and full != self.repo_root:
            raise ValueError(f"target path escapes repo root: {rel_path!r}")
        return full

    def build_prompt(self, ticket: TaskTicket, previous_error: str = "") -> str:
        # Re-read source, task and policy: ticket identity alone is not a cache key.
        llms_path = self.repo_root / "llms.txt"
        llms_snippet = ""
        if llms_path.exists():
            llms_snippet = "\n".join(llms_path.read_text(encoding="utf-8").splitlines()[:22])

        primary_rel = ticket.target_files[0]
        primary_path = self._resolve_safe_path(primary_rel)
        current_content = (
            primary_path.read_text(encoding="utf-8") if primary_path.exists() else ""
        )

        constraints = "\n".join(f"- {c}" for c in ticket.constraints) or "- Keep minimal and idiomatic."
        base_parts = [
            f"TASK: {ticket.id} — {ticket.title}",
            f"TARGET_FILE: {primary_rel}",
            f"GOAL: {ticket.goal}",
            f"CONSTRAINTS:\n{constraints}",
            f"VERIFY_CMD: {ticket.verify_cmd}",
        ]
        if llms_snippet:
            base_parts.append(f"INVARIANTS:\n{llms_snippet}")
        if current_content:
            base_parts.append(f"CURRENT_FILE:\n```\n{current_content}\n```")

        compact_error = _compact_previous_error(previous_error)
        parts = list(base_parts)
        if compact_error:
            parts.append(f"PREVIOUS_FAILURE:\n```\n{compact_error}\n```")

        limit = prompt_limit_for_tier(ticket.tier)
        hint_line = ""
        if compact_error:
            if "fenced code block" in compact_error.lower():
                hint_line = "ADAPTIVE_HINT: Wrap the entire updated file in exactly one ```...``` fenced code block."
            else:
                hint_line = "ADAPTIVE_HINT: Address the verification failure above with minimal targeted changes."
        else:
            try:
                tax = self.ledger.learning_summary().get("failure_taxonomy") or {}
                if tax.get("bad_output", 0) > 0:
                    hint_line = "ADAPTIVE_HINT: Prior runs showed bad_output; emit ONLY one complete fenced code block."
            except Exception:
                hint_line = ""

        if hint_line:
            candidate = "\n\n".join(parts + [hint_line, "OUTPUT: Return ONLY the full updated target file inside one fenced code block."])
            if estimate_tokens(candidate) <= limit:
                parts.append(hint_line)

        parts.append("OUTPUT: Return ONLY the full updated target file inside one fenced code block.")
        prompt = "\n\n".join(parts)

        tokens = estimate_tokens(prompt)
        if tokens > limit:
            raise ValueError(
                f"prompt token budget exceeded for {ticket.id}: {tokens} > {limit} ({ticket.tier})"
            )
        return prompt

    def run_ticket_optimized(
        self,
        ticket_id: str,
        route_info: dict[str, Any],
        apply_changes: bool = True,
        backend: Any = None,
    ) -> dict[str, Any]:
        """Run a ticket using pre-computed route info (model_id, endpoint, vram_mb).

        Creates a backend specific to the chosen route, enabling per-task model
        assignment (GPU Qwen3.5-4B for complex, CPU LFM3-1.7B for simple).
        If ``backend`` is provided, it is used directly instead of creating one
        from route_info (allows callers to override endpoints from config).
        """
        ticket = self.queue.get(ticket_id)
        if not apply_changes and ticket.tier != "tier0_audit":
            return _unapplied_review_hold(ticket_id, str(route_info.get("route", "unassigned")))

        # Validate policy first
        violations = validate_ticket_for_local(ticket.to_dict())
        if violations:
            ticket.status = "escalated"
            ticket.last_error = "; ".join(violations)
            self.queue.update(ticket)
            esc_path = build_escalation_pack(
                self.repo_root,
                ticket,
                "",
                ticket.last_error,
                self.escalations_dir,
                reason="policy_blocked_for_local",
            )
            self.ledger.record_run(
                ticket_id=ticket.id,
                tier=ticket.tier,
                backend="policy",
                model="none",
                attempt=ticket.attempts,
                status="escalated",
                prompt_tokens=0,
                output_tokens=0,
                cloud_tokens_saved=0,
                duration_ms=0,
            )
            self.ledger.record_learning_signal(
                ticket_id=ticket.id,
                route="tier3_cloud",
                model="none",
                tier=ticket.tier,
                outcome="escalated",
                reward=-0.8,
                prompt_tokens=0,
                output_tokens=0,
                duration_ms=0,
                error_kind="policy_blocked",
            )
            self.ledger.update_latest_plan_status(ticket.id, "escalated", ticket.last_error)
            return {
                "ticket_id": ticket.id,
                "status": "escalated",
                "reason": ticket.last_error,
                "escalation_pack": str(esc_path),
                "route": "tier3_cloud",
                "error_kind": "policy_blocked",
            }

        # Tier0 audit: deterministic, 0 AI tokens
        if ticket.tier == "tier0_audit":
            t0 = time.monotonic()
            proc = subprocess.run(
                ticket.verify_cmd,
                cwd=self.repo_root,
                shell=True,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            supervisor = audit_unix_lf(self.repo_root, ticket.target_files)
            ok = proc.returncode == 0 and bool(supervisor["ok"])
            detail = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            if not supervisor["ok"]:
                detail = f"CR bytes detected in: {supervisor['crlf_found']}\n{detail}".strip()
            duration_ms = int((time.monotonic() - t0) * 1000)
            ticket.attempts += 1
            ticket.status = "passed" if ok else "failed"
            ticket.last_error = "" if ok else detail[-400:]
            self.queue.update(ticket)
            saved = 1500 if ok else 0
            self.ledger.record_run(
                ticket_id=ticket.id,
                tier=ticket.tier,
                backend="tier0_local",
                model="deterministic",
                attempt=ticket.attempts,
                status=ticket.status,
                prompt_tokens=0,
                output_tokens=0,
                cloud_tokens_saved=saved,
                duration_ms=duration_ms,
            )
            self.ledger.update_latest_plan_status(
                ticket.id,
                "passed" if ok else "failed",
                f"tier0 deterministic check exit={proc.returncode}",
            )
            return {
                "ticket_id": ticket.id,
                "status": ticket.status,
                "attempts": ticket.attempts,
                "route": "tier0_local",
                "exit_code": proc.returncode,
                "duration_ms": duration_ms,
                "cloud_tokens_saved": saved,
                "supervisor": supervisor,
                "detail": detail[-400:],
            }

        # Use provided backend or create one from route_info
        if backend is None:
            route = str(route_info.get("route", "gpu_gateway"))
            if not route_info.get("available", True):
                return {
                    "ticket_id": ticket_id,
                    "status": "backend_offline",
                    "reason": route_info.get("reason", "no local route available"),
                    "route": route,
                }
            role = "cpu" if route == "cpu_router" else "gpu"
            default_model, default_endpoint = (
                (CPU_MODEL_ID, CPU_DEFAULT_ENDPOINT) if role == "cpu"
                else (GPU_MODEL_ID, GPU_DEFAULT_ENDPOINT)
            )
            backend = LocalGatewayBackend(
                endpoint=str(route_info.get("endpoint", default_endpoint)),
                model=str(route_info.get("model_id", default_model)),
                role=role,
                reasoning_effort="none",
                max_tokens=max_output_tokens_for_target(
                    (ticket.target_files[0] and pathlib.Path(ticket.target_files[0]).read_text(encoding="utf-8"))
                    if pathlib.Path(ticket.target_files[0]).exists()
                    else "",
                    False,
                ),
            )
        else:
            # Backend provided by caller: infer route from backend, not route_info
            route = _infer_route(backend)

        # Delegate to the existing run_ticket logic but with our custom backend
        return self._execute_with_backend(ticket, backend, route, apply_changes=apply_changes)

    def _run_verify(self, cmd: str) -> tuple[bool, str]:
        proc = subprocess.run(
            cmd,
            cwd=self.repo_root,
            shell=True,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        combined = (proc.stdout + "\n" + proc.stderr).strip()
        return proc.returncode == 0, combined

    def plan_ticket(
        self,
        ticket_id: str,
        gpu_healthy: bool = True,
        cpu_healthy: bool = False,
        *,
        resource_preview: object = None,
    ) -> dict[str, Any]:
        """Generates a 5-step adaptive execution plan, guarding policy before build_prompt()."""
        ticket = self.queue.get(ticket_id)
        violations = validate_ticket_for_local(ticket.to_dict())
        limit = prompt_limit_for_tier(ticket.tier)
        est_tokens = 0
        budget_error = ""
        if not violations:
            try:
                est_tokens = estimate_tokens(self.build_prompt(ticket))
            except ValueError as exc:
                budget_error = str(exc)

        learning = self.ledger.learning_summary()
        rec = recommend_route_for_ticket(
            ticket.to_dict(),
            gpu_healthy=gpu_healthy,
            cpu_healthy=cpu_healthy,
            route_stats=learning.get("route_stats"),
        )
        if budget_error:
            route_chosen = "tier3_cloud"
            route_available = True
            route_reason = budget_error
            confidence = 0.95
        else:
            route_chosen = str(rec["route"])
            route_available = bool(rec["available"])
            route_reason = str(rec["reason"])
            confidence = float(rec["confidence"])

        hints = _derive_adapted_hints(learning)
        if not budget_error and est_tokens > int(limit * 0.85):
            hints.append(f"Prompt near tier cap ({est_tokens}/{limit} tokens); keep context minimal.")
        if not route_available:
            hints.append("Local GPU/CPU gateways offline; start :12349/:8080 or :8081 before running.")
        advisory = None
        if resource_preview is not None:
            advisory = _plan_governor_preview(
                resource_preview, route=route_chosen,
                eligible=not (violations or budget_error) and route_available,
            )
            hints.append(
                f"Resource preview: {advisory['decision']} (advisory only; execution is not guarded)."
            )

        target_desc = ", ".join(ticket.target_files) if ticket.target_files else "(none)"
        max_tries = min(max(1, ticket.max_attempts), MAX_LOCAL_ATTEMPTS)
        blocked_or_over = bool(violations or budget_error)
        steps = [
            {
                "step": 1,
                "name": "Policy & Taint Audit",
                "status": "blocked" if violations else "ready",
                "detail": "; ".join(violations)
                if violations
                else f"LOCAL_SAFE ({ticket.tier}, targets={target_desc})",
            },
            {
                "step": 2,
                "name": "Route & Budget Selection",
                "status": "escalate"
                if blocked_or_over
                else ("ready" if route_available else "offline"),
                "detail": f"route={route_chosen}, tokens={est_tokens}/{limit}: {route_reason}",
            },
            {
                "step": 3,
                "name": "Local Execution",
                "status": "skip_to_cloud" if blocked_or_over else "pending",
                "detail": (
                    "Generate <=1,500-token escalation pack for Tier 3 cloud"
                    if blocked_or_over
                    else f"Dispatch bounded prompt via {route_chosen} (max {max_tries} attempts)"
                ),
            },
            {
                "step": 4,
                "name": "Tier-0 Verification",
                "status": "skip" if blocked_or_over else "pending",
                "detail": ticket.verify_cmd or "(missing verify_cmd)",
            },
            {
                "step": 5,
                "name": "Learning Update / Rollback",
                "status": "pending",
                "detail": "Record 1 outcome signal in SQLite learning_signals; roll back disk edits on verify failure",
            },
        ]

        episode_id = self.ledger.record_plan_episode(
            ticket_id=ticket.id,
            goal=ticket.goal,
            route_chosen=route_chosen,
            steps=steps,
            confidence=confidence,
            status="planned",
            notes="; ".join(hints),
        )
        plan = {
            "ok": True,
            "episode_id": episode_id,
            "ticket_id": ticket.id,
            "goal": ticket.goal,
            "policy_status": "LOCAL_SAFE" if not blocked_or_over else "ESCALATE_CLOUD",
            "violations": violations + ([budget_error] if budget_error else []),
            "estimated_prompt_tokens": est_tokens,
            "tier_token_limit": limit,
            "route_chosen": route_chosen,
            "route_available": route_available,
            "route_reason": route_reason,
            "confidence": confidence,
            "hints": hints,
            "steps": steps,
            "status": "planned",
        }
        if advisory is not None:
            plan["resource_preview"] = advisory
        return plan

    def get_learning_state(self) -> dict[str, Any]:
        summary = self.ledger.learning_summary()
        tickets = self.queue.list_tickets()
        queue_counts = {
            "total": len(tickets),
            "pending": sum(1 for t in tickets if t.status == "pending"),
            "passed": sum(1 for t in tickets if t.status == "passed"),
            "failed": sum(1 for t in tickets if t.status == "failed"),
            "escalated": sum(1 for t in tickets if t.status == "escalated"),
        }
        return {
            **summary,
            "adapted_hints": _derive_adapted_hints(summary),
            "queue": queue_counts,
        }

    def run_ticket(
        self, ticket_id: str, backend: Any, apply_changes: bool = True
    ) -> dict[str, Any]:
        ticket = self.queue.get(ticket_id)
        route = _infer_route(backend)
        if not apply_changes and ticket.tier != "tier0_audit":
            return _unapplied_review_hold(ticket_id, route)
        violations = validate_ticket_for_local(ticket.to_dict())
        if violations:
            ticket.status = "escalated"
            ticket.last_error = "; ".join(violations)
            self.queue.update(ticket)
            esc_path = build_escalation_pack(
                self.repo_root,
                ticket,
                "",
                ticket.last_error,
                self.escalations_dir,
                reason="policy_blocked_for_local",
            )
            self.ledger.record_run(
                ticket_id=ticket.id,
                tier=ticket.tier,
                backend=getattr(backend, "name", "policy"),
                model=getattr(backend, "model", "none"),
                attempt=ticket.attempts,
                status="escalated",
                prompt_tokens=0,
                output_tokens=0,
                cloud_tokens_saved=0,
                duration_ms=0,
            )
            self.ledger.record_learning_signal(
                ticket_id=ticket.id,
                route="tier3_cloud",
                model=getattr(backend, "model", "none"),
                tier=ticket.tier,
                outcome="escalated",
                reward=-0.8,
                prompt_tokens=0,
                output_tokens=0,
                duration_ms=0,
                error_kind="policy_blocked",
            )
            self.ledger.update_latest_plan_status(ticket.id, "escalated", ticket.last_error)
            return {
                "ticket_id": ticket.id,
                "status": "escalated",
                "reason": ticket.last_error,
                "escalation_pack": str(esc_path),
                "route": "tier3_cloud",
                "error_kind": "policy_blocked",
            }

        if ticket.tier == "tier0_audit":
            # Deterministic audit tickets are read-only Tier 0 checks: 0 AI tokens, no model lease.
            t0 = time.monotonic()
            proc = subprocess.run(
                ticket.verify_cmd,
                cwd=self.repo_root,
                shell=True,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            supervisor = audit_unix_lf(self.repo_root, ticket.target_files)
            ok = proc.returncode == 0 and bool(supervisor["ok"])
            detail = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            if not supervisor["ok"]:
                detail = f"CR bytes detected in: {supervisor['crlf_found']}\n{detail}".strip()
            duration_ms = int((time.monotonic() - t0) * 1000)
            ticket.attempts += 1
            ticket.status = "passed" if ok else "failed"
            ticket.last_error = "" if ok else detail[-400:]
            self.queue.update(ticket)
            saved = 1500 if ok else 0
            self.ledger.record_run(
                ticket_id=ticket.id,
                tier=ticket.tier,
                backend="tier0_local",
                model="deterministic",
                attempt=ticket.attempts,
                status=ticket.status,
                prompt_tokens=0,
                output_tokens=0,
                cloud_tokens_saved=saved,
                duration_ms=duration_ms,
            )
            self.ledger.update_latest_plan_status(
                ticket.id,
                "passed" if ok else "failed",
                f"tier0 deterministic check exit={proc.returncode}",
            )
            return {
                "ticket_id": ticket.id,
                "status": ticket.status,
                "attempts": ticket.attempts,
                "route": "tier0_local",
                "exit_code": proc.returncode,
                "duration_ms": duration_ms,
                "cloud_tokens_saved": saved,
                "supervisor": supervisor,
                "detail": detail[-400:],
            }

        return self._execute_with_backend(ticket, backend, route, apply_changes)

    def _execute_with_backend(
        self,
        ticket: TaskTicket,
        backend: Any,
        route: str,
        apply_changes: bool = True,
    ) -> dict[str, Any]:
        """Core execution logic shared by run_ticket and run_ticket_optimized.

        Handles health check, bounded generation with oracle retry,
        verification, rollback, ledger recording, and escalation.
        """
        ticket_id = ticket.id
        if not apply_changes:
            return _unapplied_review_hold(ticket_id, route)

        healthy, health_msg = backend.health_check()
        if not healthy:
            return {
                "ticket_id": ticket_id,
                "status": "backend_offline",
                "reason": health_msg,
                "route": route,
            }

        primary_rel = ticket.target_files[0]
        primary_path = self._resolve_safe_path(primary_rel)
        existed = primary_path.exists()
        original_bytes = primary_path.read_bytes() if existed else None
        original_text = primary_path.read_text(encoding="utf-8") if existed else ""

        max_tries = min(max(1, ticket.max_attempts), MAX_LOCAL_ATTEMPTS)
        last_error = ticket.last_error
        last_diff = ""
        last_error_kind = ""
        total_prompt_tokens = 0
        total_output_tokens = 0
        total_duration_ms = 0
        output_cap = max_output_tokens_for_target(original_text, existed)
        stop_retries = False

        while ticket.attempts < max_tries and not stop_retries:
            t0 = time.monotonic()
            ticket.attempts += 1
            try:
                prompt = self.build_prompt(ticket, previous_error=last_error)
            except ValueError as exc:
                duration_ms = int((time.monotonic() - t0) * 1000)
                total_duration_ms += duration_ms
                last_error = str(exc)
                ticket.status = "escalated"
                ticket.last_error = last_error
                self.queue.update(ticket)
                esc_path = build_escalation_pack(
                    self.repo_root,
                    ticket,
                    "",
                    last_error,
                    self.escalations_dir,
                    reason="prompt_budget_exceeded",
                )
                self.ledger.record_learning_signal(
                    ticket_id=ticket_id,
                    route=route,
                    model=getattr(backend, "model", "unknown"),
                    tier=ticket.tier,
                    outcome="escalated",
                    reward=-0.8,
                    prompt_tokens=total_prompt_tokens,
                    output_tokens=total_output_tokens,
                    duration_ms=total_duration_ms,
                    error_kind="budget_exceeded",
                )
                self.ledger.update_latest_plan_status(ticket_id, "escalated", last_error)
                return {
                    "ticket_id": ticket_id,
                    "status": "escalated",
                    "reason": last_error,
                    "escalation_pack": str(esc_path),
                    "route": route,
                    "error_kind": "budget_exceeded",
                }

            backend_name = getattr(backend, "name", "")
            prior_kind = last_error_kind
            if ticket.attempts < 2 or backend_name == "dry-run":
                candidate_temps: tuple[float, ...] = (0.15,)
            elif prior_kind == "verify_failed":
                candidate_temps = ORACLE_RETRY_TEMPS
            elif prior_kind == "bad_output":
                # Structural/no-op output rarely benefits from a full multi-temperature sweep.
                candidate_temps = (ORACLE_RETRY_TEMPS[0],)
            else:
                candidate_temps = (0.15,)

            oracle_candidates_tried = 0
            last_res_model = getattr(backend, "model", "unknown")
            last_res_p_tok = 0
            last_res_o_tok = 0
            passed_candidate = False
            hit_backend_error = False
            hit_local_budget = False

            for cand_temp in candidate_temps:
                elapsed_total_ms = total_duration_ms + int((time.monotonic() - t0) * 1000)
                projected_tokens = (
                    total_prompt_tokens
                    + total_output_tokens
                    + last_res_p_tok
                    + last_res_o_tok
                    + estimate_tokens(prompt)
                )
                if (
                    projected_tokens > LOCAL_TICKET_TOKEN_BUDGET
                    or elapsed_total_ms > LOCAL_TICKET_WALL_BUDGET_MS
                ):
                    last_error = (
                        f"local retry budget exceeded: ~{projected_tokens}/"
                        f"{LOCAL_TICKET_TOKEN_BUDGET} tokens, "
                        f"{elapsed_total_ms}/{LOCAL_TICKET_WALL_BUDGET_MS} ms"
                    )
                    last_error_kind = "budget_exceeded"
                    hit_local_budget = True
                    break

                oracle_candidates_tried += 1
                res = _call_backend_generate(
                    backend,
                    prompt,
                    original_text if existed else None,
                    temperature=cand_temp,
                    min_p=0.05,
                    max_tokens=output_cap,
                    ticket_id=ticket_id,
                )
                last_res_model = res.model
                last_res_p_tok += res.prompt_tokens
                last_res_o_tok += res.output_tokens
                if not res.ok:
                    last_error = res.error or "worker generation failed"
                    last_error_kind = "backend_error"
                    hit_backend_error = True
                    break
                if getattr(res, "finish_reason", "") == "length":
                    last_error = f"worker output hit max_tokens={output_cap} limit (truncated)"
                    last_error_kind = "bad_output"
                    break

                new_content = extract_file_content(res.content)
                if new_content is None:
                    last_error = "worker output did not contain a valid fenced code block"
                    last_error_kind = "bad_output"
                    break

                new_content = new_content.replace("\r\n", "\n").replace("\r", "\n")
                if not new_content.endswith("\n"):
                    new_content += "\n"

                quality_error = validate_output_content(new_content)
                if quality_error:
                    last_error = quality_error
                    last_error_kind = "bad_output"
                    break

                if (
                    getattr(backend, "name", "") == "local-gateway"
                    and existed
                    and new_content == original_text
                ):
                    # Local models sometimes echo the current file back. Without this guard
                    # a weak verify_cmd can pass with zero real work and claim token savings.
                    last_error = "worker returned the existing file unchanged (no diff)"
                    last_error_kind = "bad_output"
                    break

                diff_lines = difflib.unified_diff(
                    original_text.splitlines(keepends=True),
                    new_content.splitlines(keepends=True),
                    fromfile=f"a/{primary_rel}",
                    tofile=f"b/{primary_rel}",
                )
                last_diff = "".join(diff_lines)

                if apply_changes:
                    primary_path.parent.mkdir(parents=True, exist_ok=True)
                    primary_path.write_text(new_content, encoding="utf-8", newline="\n")

                try:
                    ok, verify_out = self._run_verify(ticket.verify_cmd)
                except Exception as exc:  # pragma: no cover - defensive restore
                    ok, verify_out = False, str(exc)

                if ok:
                    passed_candidate = True
                    break

                # Roll back immediately on Tier 0 failure before trying next oracle candidate.
                if apply_changes:
                    if existed and original_bytes is not None:
                        primary_path.write_bytes(original_bytes)
                    elif not existed and primary_path.exists():
                        primary_path.unlink()
                last_error = verify_out or "verification command returned non-zero"
                last_error_kind = "verify_failed"

            duration_ms = int((time.monotonic() - t0) * 1000)
            total_prompt_tokens += last_res_p_tok
            total_output_tokens += last_res_o_tok
            total_duration_ms += duration_ms

            if passed_candidate:
                reward = 1.0 if ticket.attempts == 1 else 0.6
                ticket.status = "passed"
                ticket.last_error = ""
                self.queue.update(ticket)
                self.ledger.record_run(
                    ticket_id=ticket_id,
                    tier=ticket.tier,
                    backend=backend.name,
                    model=last_res_model,
                    attempt=ticket.attempts,
                    status="passed",
                    prompt_tokens=last_res_p_tok,
                    output_tokens=last_res_o_tok,
                    cloud_tokens_saved=DEFAULT_BASELINE_CLOUD_TOKENS,
                    duration_ms=duration_ms,
                )
                self.ledger.record_learning_signal(
                    ticket_id=ticket_id,
                    route=route,
                    model=last_res_model,
                    tier=ticket.tier,
                    outcome="passed",
                    reward=reward,
                    prompt_tokens=total_prompt_tokens,
                    output_tokens=total_output_tokens,
                    duration_ms=total_duration_ms,
                    error_kind="",
                )
                self.ledger.update_latest_plan_status(
                    ticket_id, "passed", f"passed in {ticket.attempts} attempt(s)"
                )
                return {
                    "ticket_id": ticket_id,
                    "status": "passed",
                    "attempts": ticket.attempts,
                    "oracle_candidates_tried": oracle_candidates_tried,
                    "cloud_tokens_saved": DEFAULT_BASELINE_CLOUD_TOKENS,
                    "route": route,
                    "reward": reward,
                }

            ticket.last_error = last_error
            self.queue.update(ticket)
            self.ledger.record_run(
                ticket_id=ticket_id,
                tier=ticket.tier,
                backend=backend.name,
                model=last_res_model,
                attempt=ticket.attempts,
                status="failed",
                prompt_tokens=last_res_p_tok,
                output_tokens=last_res_o_tok,
                cloud_tokens_saved=0,
                duration_ms=duration_ms,
            )
            if hit_backend_error or hit_local_budget:
                stop_retries = True
                break

        # Max local attempts exhausted (or bounded by retry budget) -> escalate cleanly.
        escalation_reason = "max_local_attempts_exhausted"
        if last_error_kind == "backend_error":
            escalation_reason = "backend_error"
        elif last_error_kind == "budget_exceeded":
            escalation_reason = "local_budget_exceeded"
        ticket.status = "escalated"
        self.queue.update(ticket)
        esc_path = build_escalation_pack(
            self.repo_root,
            ticket,
            last_diff,
            last_error,
            self.escalations_dir,
            reason=escalation_reason,
        )
        self.ledger.record_run(
            ticket_id=ticket_id,
            tier=ticket.tier,
            backend=backend.name,
            model=getattr(backend, "model", "unknown"),
            attempt=ticket.attempts,
            status="escalated",
            prompt_tokens=0,
            output_tokens=0,
            cloud_tokens_saved=0,
            duration_ms=0,
        )
        final_error_kind = last_error_kind or "max_local_attempts_exhausted"
        final_reward = -0.4 if final_error_kind in ("verify_failed", "max_local_attempts_exhausted") else -0.8
        self.ledger.record_learning_signal(
            ticket_id=ticket_id,
            route=route,
            model=getattr(backend, "model", "unknown"),
            tier=ticket.tier,
            outcome="escalated",
            reward=final_reward,
            prompt_tokens=total_prompt_tokens,
            output_tokens=total_output_tokens,
            duration_ms=total_duration_ms,
            error_kind=final_error_kind,
        )
        self.ledger.update_latest_plan_status(
            ticket_id, "escalated", last_error or "max_local_attempts_exhausted"
        )
        return {
            "ticket_id": ticket_id,
            "status": "escalated",
            "attempts": ticket.attempts,
            "escalation_pack": str(esc_path),
            "reason": escalation_reason,
            "route": route,
            "error_kind": final_error_kind,
            "reward": final_reward,
        }

    def run_batch(
        self, limit: int, backend: Any, apply_changes: bool = True
    ) -> list[dict[str, Any]]:
        if limit < 1 or limit > MAX_BATCH_SIZE:
            raise ValueError(f"batch limit must be between 1 and {MAX_BATCH_SIZE}, got {limit}")

        results: list[dict[str, Any]] = []
        pending = self.queue.next_local_pending(limit)
        for ticket in pending:
            outcome = self.run_ticket(ticket.id, backend, apply_changes=apply_changes)
            results.append(outcome)
            if outcome.get("status") == "backend_offline":
                break
        return results

    def run_batch_optimized(
        self,
        limit: int,
        gpu_healthy: bool,
        cpu_healthy: bool,
        route_stats: dict[str, Any] | None = None,
        vram_cap_mb: int | None = None,
        apply_changes: bool = True,
    ) -> list[dict[str, Any]]:
        """Execute a batch of pending tasks with per-task optimal model assignment.

        Groups tasks by route (GPU vs CPU) so CPU tasks can proceed without
        waiting on the GPU lease lock, maximizing throughput on RTX 3060 Laptop
        where GPU VRAM is the bottleneck.
        """
        if limit < 1 or limit > MAX_BATCH_SIZE:
            raise ValueError(f"batch limit must be between 1 and {MAX_BATCH_SIZE}, got {limit}")

        pending = self.queue.next_local_pending(limit)
        if not pending:
            return []
        if not apply_changes:
            # No builder route assignment, thread pool or model construction.
            return [self.run_ticket_optimized(ticket.id, {"route": "tier0_local"}, apply_changes=False)
                    if ticket.tier == "tier0_audit" else _unapplied_review_hold(ticket.id)
                    for ticket in pending]

        # Pre-compute route info for all tickets (uses policy + complexity scoring)
        route_infos: dict[str, dict[str, Any]] = {}
        for ticket in pending:
            rec = recommend_route_for_ticket(
                ticket.to_dict(),
                gpu_healthy=gpu_healthy,
                cpu_healthy=cpu_healthy,
                route_stats=route_stats,
                vram_cap_mb=vram_cap_mb,
            )
            # Populate ticket metadata for UI/observability
            ticket.complexity = rec.get("complexity", "")
            ticket.task_type = rec.get("task_type", "")
            ticket.model_preference = rec.get("model_id", "")
            ticket.vram_req_mb = rec.get("vram_mb", 0)
            ticket.estimated_tokens = rec.get("estimated_tokens", 0)
            ticket.route_hint = rec.get("route", "")
            self.queue.update(ticket)
            route_infos[ticket.id] = rec

        # Partition strictly by allowlisted routes; reject unknown or non-local routes.
        allowed_routes = frozenset({"tier0_local", "cpu_router", "gpu_gateway"})
        gpu_tickets: list[TaskTicket] = []
        cpu_tickets: list[TaskTicket] = []
        tier0_tickets: list[TaskTicket] = []
        results: list[dict[str, Any]] = []

        for ticket in pending:
            route = route_infos[ticket.id].get("route", "")
            if route == "tier0_local":
                tier0_tickets.append(ticket)
            elif route == "cpu_router":
                cpu_tickets.append(ticket)
            elif route == "gpu_gateway":
                gpu_tickets.append(ticket)
            else:
                results.append({
                    "ticket_id": ticket.id,
                    "status": "route_rejected",
                    "reason": f"Unrecognized or non-local route: {route!r}",
                    "route": route,
                })

        # Execute tier0 audits first (deterministic, 0 AI tokens)
        for ticket in tier0_tickets:
            results.append(self.run_ticket_optimized(ticket.id, route_infos[ticket.id], apply_changes=apply_changes))

        # Group compatible GPU tickets by model_id (preserving first-seen priority order)
        # to minimize unload/reload swaps while keeping strictly 1 resident GPU model.
        gpu_groups: dict[str, list[TaskTicket]] = {}
        for ticket in gpu_tickets:
            model_key = str(route_infos[ticket.id].get("model_id") or "")
            gpu_groups.setdefault(model_key, []).append(ticket)
        gpu_tickets = [ticket for group in gpu_groups.values() for ticket in group]

        # Overlap RAM-conservative CPU tasks (max 2 workers) with serialized GPU execution.
        cpu_futures = []
        if cpu_tickets and cpu_healthy:
            cpu_pool = ThreadPoolExecutor(max_workers=min(len(cpu_tickets), 2))
            try:
                cpu_futures = [
                    cpu_pool.submit(
                        self.run_ticket_optimized,
                        ticket.id,
                        route_infos[ticket.id],
                        apply_changes=apply_changes,
                    )
                    for ticket in cpu_tickets
                ]
                for ticket in gpu_tickets:
                    if not gpu_healthy:
                        results.append({
                            "ticket_id": ticket.id,
                            "status": "backend_offline",
                            "reason": "GPU gateway offline",
                            "route": "gpu_gateway",
                        })
                        continue
                    fresh = recommend_route_for_ticket(
                        ticket.to_dict(),
                        gpu_healthy=gpu_healthy,
                        cpu_healthy=cpu_healthy,
                        route_stats=route_stats,
                        vram_cap_mb=vram_cap_mb,
                    )
                    fresh_route = fresh.get("route", "")
                    if fresh_route != "gpu_gateway" or fresh_route not in allowed_routes:
                        results.append({
                            "ticket_id": ticket.id,
                            "status": "route_revalidated_skip",
                            "reason": f"Route changed before GPU execution: {fresh_route!r}",
                            "route": fresh_route,
                        })
                        continue
                    outcome = self.run_ticket_optimized(ticket.id, fresh, apply_changes=apply_changes)
                    if isinstance(outcome, dict) and "model_id" not in outcome:
                        outcome["model_id"] = str(fresh.get("model_id") or "")
                    results.append(outcome)
                for future in cpu_futures:
                    results.append(future.result())
            finally:
                cpu_pool.shutdown(wait=True)
            return results

        if cpu_tickets:
            for ticket in cpu_tickets:
                results.append({
                    "ticket_id": ticket.id,
                    "status": "backend_offline",
                    "reason": "CPU router offline",
                    "route": "cpu_router",
                })

        for ticket in gpu_tickets:
            if not gpu_healthy:
                results.append({
                    "ticket_id": ticket.id,
                    "status": "backend_offline",
                    "reason": "GPU gateway offline",
                    "route": "gpu_gateway",
                })
                continue
            fresh = recommend_route_for_ticket(
                ticket.to_dict(),
                gpu_healthy=gpu_healthy,
                cpu_healthy=cpu_healthy,
                route_stats=route_stats,
                vram_cap_mb=vram_cap_mb,
            )
            fresh_route = fresh.get("route", "")
            if fresh_route != "gpu_gateway" or fresh_route not in allowed_routes:
                results.append({
                    "ticket_id": ticket.id,
                    "status": "route_revalidated_skip",
                    "reason": f"Route changed before GPU execution: {fresh_route!r}",
                    "route": fresh_route,
                })
                continue
            outcome = self.run_ticket_optimized(ticket.id, fresh, apply_changes=apply_changes)
            if isinstance(outcome, dict) and "model_id" not in outcome:
                outcome["model_id"] = str(fresh.get("model_id") or "")
            results.append(outcome)

        return results


# ---------------------------------------------------------------------------
# Multi-agent supervision layer
#
# Layers role-based pipeline (builder -> reviewer -> QA -> judge) on top of
# ForgeEngine with file-scope locks, durable resumable state, and protected-path
# enforcement. Uses only Python stdlib.
# ---------------------------------------------------------------------------

SUPERVISION_DIR = ".ai-forge/supervision"
LOCKS_DIR = "locks"
STATES_DIR = "states"
WORKTREES_DIR = "worktrees"

PROTECTED_PATH_PREFIXES = (
    "tools/ai_forge/tests/",
    "tools/ai_forge/policy.py",
    "tools/ai_forge/queue.py",
    "tools/ai_forge/ledger.py",
    "tools/ai_forge/backends.py",
    "tools/ai_forge/escalation.py",
    "tools/ai_forge/engine.py",
    "tools/ai_forge/cli.py",
    "tools/ai_forge/webapp.py",
    ".github/",
    "crates/ai-osd-core/src/intent.rs",
    "crates/ai-osd-core/src/security.rs",
    "crates/ai-osd-core/src/sandbox.rs",
    "os/Containerfile",
    "os/systemd/",
    "os/nftables/",
    "AGENTS.md",
    "llms.txt",
    "docs/ARCHITECTURE.md",
)


class SupervisionEngine:
    """Role-based multi-agent supervision for ai-forge tickets.

    Runs each ticket through: builder (Tier 2 local generation) -> reviewer
    (independent diff/test check) -> QA (Tier 0 deterministic verify) -> judge
    (human approval for privileged actions). All state is durable and resumable.
    """

    def __init__(self, forge_engine: ForgeEngine) -> None:
        self.engine = forge_engine
        self.repo_root = forge_engine.repo_root
        self.sup_dir = self.repo_root / SUPERVISION_DIR
        self.locks_dir = self.sup_dir / LOCKS_DIR
        self.states_dir = self.sup_dir / STATES_DIR
        self.worktrees_dir = self.sup_dir / WORKTREES_DIR
        self._lock = threading.Lock()
        for d in (self.sup_dir, self.locks_dir, self.states_dir, self.worktrees_dir):
            d.mkdir(parents=True, exist_ok=True)

    def _get_ticket(self, ticket_id: str) -> TaskTicket | None:
        try:
            return self.engine.queue.get(ticket_id)
        except KeyError:
            return None

    def _terminal(
        self,
        ticket_id: str,
        state: dict[str, Any],
        stage: str,
        status: str,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Persist a terminal stage and release ticket file locks."""
        state["stage"] = stage
        self._write_state(ticket_id, state)
        if stage in ("merged", "rejected", "blocked", "escalated", "failed"):
            self.release_all_locks(ticket_id)
        result: dict[str, Any] = {"ticket_id": ticket_id, "status": status}
        if extra:
            result.update(extra)
        return result

    def _acquire_target_locks(self, ticket_id: str, target_files: list[str]) -> str:
        """Acquire exclusive locks for every target file; return conflicting path or ''."""
        for rel in target_files:
            if not self.acquire_file_lock(ticket_id, rel):
                self.release_all_locks(ticket_id)
                return rel
        return ""

    # -- file-scope locks ---------------------------------------------------

    def _lock_path(self, file_path: str) -> pathlib.Path:
        safe = hashlib.sha256(file_path.encode("utf-8")).hexdigest()[:16]
        return self.locks_dir / f"{safe}.lock"

    def acquire_file_lock(self, ticket_id: str, file_path: str, ttl_s: int = 3600) -> bool:
        """Acquire an exclusive file-scope lock. Returns True if acquired."""
        with self._lock:
            lp = self._lock_path(file_path)
            now = time.time()
            if lp.exists():
                try:
                    data = json.loads(lp.read_text(encoding="utf-8"))
                    if data.get("ticket_id") != ticket_id:
                        if now - data.get("timestamp", 0) > ttl_s:
                            lp.unlink()
                        else:
                            return False
                    else:
                        data["timestamp"] = now
                        lp.write_text(json.dumps(data), encoding="utf-8")
                        return True
                except (OSError, json.JSONDecodeError):
                    lp.unlink()
            data = {
                "ticket_id": ticket_id,
                "file_path": file_path,
                "timestamp": now,
                "ttl_s": ttl_s,
            }
            lp.write_text(json.dumps(data), encoding="utf-8")
            return True

    def release_file_lock(self, ticket_id: str, file_path: str) -> None:
        """Release a file-scope lock held by this ticket."""
        with self._lock:
            lp = self._lock_path(file_path)
            if lp.exists():
                try:
                    data = json.loads(lp.read_text(encoding="utf-8"))
                    if data.get("ticket_id") == ticket_id:
                        lp.unlink()
                except (OSError, json.JSONDecodeError):
                    lp.unlink(missing_ok=True)  # type: ignore[attr-defined]

    def release_all_locks(self, ticket_id: str) -> None:
        """Release all locks held by a ticket."""
        with self._lock:
            for lp in self.locks_dir.glob("*.lock"):
                try:
                    data = json.loads(lp.read_text(encoding="utf-8"))
                    if data.get("ticket_id") == ticket_id:
                        lp.unlink()
                except (OSError, json.JSONDecodeError):
                    lp.unlink(missing_ok=True)  # type: ignore[attr-defined]

    # -- path protection ---------------------------------------------------

    def is_path_protected(self, rel_path: str) -> bool:
        """True if builders are forbidden from writing to this path."""
        norm = normalize_rel_path(rel_path)
        for prefix in PROTECTED_PATH_PREFIXES:
            if prefix.endswith("/"):
                if norm.startswith(prefix):
                    return True
            elif norm == prefix:
                return True
        return False

    def validate_builder_scope(self, target_files: list[str]) -> list[str]:
        """Return list of protected paths in target_files, or [] if all clear."""
        return [f for f in target_files if self.is_path_protected(f)]

    # -- durable state -----------------------------------------------------

    def _state_path(self, ticket_id: str) -> pathlib.Path:
        return self.states_dir / f"{ticket_id}.json"

    def _read_state(self, ticket_id: str) -> dict[str, Any]:
        sp = self._state_path(ticket_id)
        if not sp.exists():
            return {}
        try:
            return json.loads(sp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}

    def _write_state(self, ticket_id: str, state: dict[str, Any]) -> None:
        sp = self._state_path(ticket_id)
        sp.parent.mkdir(parents=True, exist_ok=True)
        payload = dict(state)
        payload["ticket_id"] = ticket_id
        payload["updated_at"] = time.time()
        tmp = sp.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(sp)

    def get_supervision_state(self, ticket_id: str) -> dict[str, Any]:
        """Return the current supervision state for a ticket."""
        state = self._read_state(ticket_id)
        state["ticket_id"] = ticket_id
        state["held_locks"] = [
            lp.stem for lp in self.locks_dir.glob("*.lock")
            if self._lock_ticket(lp) == ticket_id
        ]
        return state

    def _lock_ticket(self, lock_path: pathlib.Path) -> str:
        try:
            return json.loads(lock_path.read_text(encoding="utf-8")).get("ticket_id", "")
        except (OSError, json.JSONDecodeError):
            return ""

    # -- role pipeline -----------------------------------------------------

    def supervise_ticket(
        self,
        ticket_id: str,
        gpu_healthy: bool = True,
        cpu_healthy: bool = False,
        apply_changes: bool = True,
        require_human: bool = False,
        backend: Any = None,
    ) -> dict[str, Any]:
        """Execute the full multi-agent pipeline for a ticket.

        Stages:
          1. planner/plan: route & budget selection (ForgeEngine.plan_ticket)
          2. builder: Tier 2 local generation (file locks held across review/QA)
          3. reviewer: independent diff + scope inspection
          4. QA: Tier 0 verify_cmd execution
          5. judge: human approval for privileged/mutating actions

        State is durable and resumable; terminal stages release all file locks.
        """
        ticket = self._get_ticket(ticket_id)
        if ticket is None:
            return {"ticket_id": ticket_id, "status": "not_found"}
        # Stop resumed review/QA/judge stages too, without changing their state.
        if not apply_changes and ticket.tier != "tier0_audit":
            return _unapplied_review_hold(ticket_id)

        state = self._read_state(ticket_id)
        if not state:
            state = {"ticket_id": ticket_id, "stage": "planned"}

        # Bounded loop lets a clean ticket traverse plan -> builder -> reviewer ->
        # QA -> judge in one call while persisting every transition.
        for _ in range(8):
            stage = state.get("stage", "planned")

            if stage == "planned":
                # tier0_audit is read-only and may verify protected paths; builders
                # for all other tiers are blocked from protected write scopes before
                # planning so a policy hold never turns into a cloud escalation.
                protected = (
                    []
                    if ticket.tier == "tier0_audit"
                    else self.validate_builder_scope(ticket.target_files)
                )
                if protected:
                    reason = f"builder cannot write protected paths: {protected}"
                    state["reason"] = reason
                    return self._terminal(
                        ticket_id, state, "blocked", "blocked", {"reason": reason}
                    )

                plan = self.engine.plan_ticket(
                    ticket_id, gpu_healthy=gpu_healthy, cpu_healthy=cpu_healthy
                )
                state["plan"] = plan
                if plan["policy_status"] == "ESCALATE_CLOUD":
                    reason = plan.get("violations", [])
                    state["reason"] = reason
                    return self._terminal(
                        ticket_id,
                        state,
                        "escalated",
                        "escalated",
                        {"reason": reason, "route": "tier3_cloud"},
                    )
                state["stage"] = "building"
                self._write_state(ticket_id, state)
                continue

            if stage == "building":
                blocked_path = self._acquire_target_locks(ticket_id, ticket.target_files)
                if blocked_path:
                    reason = f"file lock held by another ticket: {blocked_path}"
                    state["reason"] = reason
                    return self._terminal(
                        ticket_id, state, "blocked", "blocked", {"reason": reason}
                    )
                builder_result = self._builder_stage(
                    ticket_id, apply_changes=apply_changes, backend=backend
                )
                state["builder_result"] = builder_result
                if builder_result["status"] == "built":
                    state["stage"] = "reviewing"
                    self._write_state(ticket_id, state)
                    continue
                if builder_result["status"] == "escalated":
                    reason = builder_result.get("reason", "builder escalated")
                    state["reason"] = reason
                    return self._terminal(
                        ticket_id,
                        state,
                        "escalated",
                        "escalated",
                        {
                            "reason": reason,
                            "route": builder_result.get("route", "tier3_cloud"),
                        },
                    )
                reason = builder_result.get("reason", "builder failed")
                state["reason"] = reason
                return self._terminal(
                    ticket_id, state, "failed", "failed", {"reason": reason}
                )

            if stage == "reviewing":
                review_result = self._reviewer_stage(ticket_id)
                state["review_result"] = review_result
                rstatus = review_result["status"]
                if rstatus == "passed":
                    state["stage"] = "qa"
                    self._write_state(ticket_id, state)
                    continue
                if rstatus == "changes_requested":
                    state["stage"] = "building"
                    self._write_state(ticket_id, state)
                    return {
                        "ticket_id": ticket_id,
                        "status": "changes_requested",
                        "review": review_result,
                    }
                reason = review_result.get("reason", rstatus)
                final_stage = "blocked" if rstatus == "blocked" else "failed"
                state["reason"] = reason
                return self._terminal(
                    ticket_id,
                    state,
                    final_stage,
                    final_stage,
                    {"reason": reason, "review": review_result},
                )

            if stage == "qa":
                qa_result = self._qa_stage(ticket_id)
                state["qa_result"] = qa_result
                if qa_result["status"] == "passed":
                    state["stage"] = "judge"
                    self._write_state(ticket_id, state)
                    continue
                reason = qa_result.get("reason", "QA failed")
                state["reason"] = reason
                return self._terminal(
                    ticket_id, state, "failed", "failed", {"reason": reason, "qa": qa_result}
                )

            if stage == "judge":
                needs_human = require_human or self._requires_human_approval(ticket)
                if needs_human:
                    state["stage"] = "awaiting_human"
                    self._write_state(ticket_id, state)
                    return {
                        "ticket_id": ticket_id,
                        "status": "awaiting_human",
                        "reason": "privileged or mutating action requires human approval",
                    }
                judge_result = self._judge_auto_approve(ticket_id)
                state["judge_result"] = judge_result
                return self._terminal(
                    ticket_id, state, "merged", "merged", {"judge": judge_result}
                )

            # awaiting_human, merged, rejected, escalated, blocked, failed, or unknown
            return {"ticket_id": ticket_id, "status": stage, "state": state}

        return {
            "ticket_id": ticket_id,
            "status": state.get("stage", "unknown"),
            "state": state,
        }

    def _requires_human_approval(self, ticket: TaskTicket) -> bool:
        if ticket.tier in ("tier3_security", "tier3_cloud"):
            return True
        if ticket.tier != "tier0_audit":
            for f in ticket.target_files:
                if self.is_path_protected(f):
                    return True
        complexity = str(getattr(ticket, "complexity", "") or "")
        if ticket.tier != "tier0_audit" and not complexity:
            try:
                complexity = score_task_complexity(ticket.to_dict())[0]
            except Exception:
                complexity = ""
        return complexity in (COMPLEXITY_CRITICAL, "architectural") and ticket.tier != "tier0_audit"

    # -- individual stages --------------------------------------------------

    def _builder_stage(
        self, ticket_id: str, apply_changes: bool, backend: Any = None
    ) -> dict[str, Any]:
        ticket = self._get_ticket(ticket_id)
        if ticket is None:
            return {"status": "error", "reason": "ticket not found"}

        state = self._read_state(ticket_id)
        plan = state.get("plan") or {}
        route = str(plan.get("route_chosen", "gpu_gateway"))
        if route == "tier0_local":
            route_info = {
                "route": "tier0_local",
                "model_id": "deterministic",
                "endpoint": "",
            }
        elif route == "cpu_router":
            route_info = {
                "route": "cpu_router",
                "model_id": CPU_MODEL_ID,
                "endpoint": CPU_DEFAULT_ENDPOINT,
            }
        else:
            route_info = {
                "route": "gpu_gateway",
                "model_id": GPU_MODEL_ID,
                "endpoint": GPU_DEFAULT_ENDPOINT,
            }

        result = self.engine.run_ticket_optimized(
            ticket_id,
            route_info,
            apply_changes=apply_changes,
            backend=backend,
        )
        status = result.get("status")
        if status == "passed":
            return {"status": "built", "result": result}
        if status == "escalated":
            return {
                "status": "escalated",
                "reason": result.get("reason", "builder escalated"),
                "route": result.get("route", route),
                "result": result,
            }
        return {
            "status": "failed",
            "reason": result.get("reason", "builder failed"),
            "result": result,
        }

    def _reviewer_stage(self, ticket_id: str) -> dict[str, Any]:
        ticket = self._get_ticket(ticket_id)
        if ticket is None:
            return {"status": "error", "reason": "ticket not found"}

        state = self._read_state(ticket_id)
        builder_result = state.get("builder_result") or {}

        primary_rel = ticket.target_files[0] if ticket.target_files else ""
        if not primary_rel:
            return {"status": "blocked", "reason": "no target file for review"}

        if builder_result.get("status") != "built":
            return {
                "status": "changes_requested",
                "reason": "builder did not produce a passing result",
            }

        result = builder_result.get("result") or {}
        if result.get("status") != "passed":
            return {
                "status": "changes_requested",
                "reason": "builder result did not pass verification",
            }

        verify_cmd = str(ticket.verify_cmd or "").strip()
        if not verify_cmd:
            return {
                "status": "changes_requested",
                "reason": "no verify_cmd defined; cannot review",
            }

        if ticket.tier != "tier0_audit":
            protected = self.validate_builder_scope(ticket.target_files)
            if protected:
                return {
                    "status": "blocked",
                    "reason": f"protected paths in builder scope: {protected}",
                }

        return {
            "status": "passed",
            "reviewed_by": "reviewer",
            "route": result.get("route", ""),
            "attempts": result.get("attempts", 0),
            "target_files": list(ticket.target_files),
        }

    def _qa_stage(self, ticket_id: str) -> dict[str, Any]:
        ticket = self._get_ticket(ticket_id)
        if ticket is None:
            return {"status": "error", "reason": "ticket not found"}

        if not ticket.verify_cmd:
            return {"status": "failed", "reason": "no verify_cmd for QA"}

        try:
            ok, output = self.engine._run_verify(ticket.verify_cmd)
        except Exception as exc:  # noqa: BLE001
            return {
                "status": "failed",
                "reason": f"verify_cmd error: {exc}",
                "verify_cmd": ticket.verify_cmd,
            }
        if ok:
            return {
                "status": "passed",
                "qa_method": "tier0_deterministic",
                "verify_cmd": ticket.verify_cmd,
            }
        return {
            "status": "failed",
            "reason": output[:400],
            "verify_cmd": ticket.verify_cmd,
        }

    def _judge_auto_approve(self, ticket_id: str) -> dict[str, Any]:
        state = self._read_state(ticket_id)
        qa_result = state.get("qa_result", {})
        return {
            "status": "approved",
            "judge": "auto",
            "ticket_id": ticket_id,
            "qa_passed": qa_result.get("status") == "passed",
            "human_required": False,
        }

    @staticmethod
    def _valid_human_approver(approver: str) -> str:
        """Return a trimmed human approver name, rejecting empty/model identities."""
        name = str(approver or "").strip()
        if not name or name.lower() in {"auto", "model", "assistant", "ai", "system", "judge"}:
            return ""
        return name

    def judge_approve(self, ticket_id: str, approver: str, reason: str) -> dict[str, Any]:
        human = self._valid_human_approver(approver)
        if not human:
            return {
                "ticket_id": ticket_id,
                "status": "error",
                "reason": "named human approver required (no model self-approval)",
            }
        state = self._read_state(ticket_id)
        if state.get("stage") != "awaiting_human":
            return {
                "ticket_id": ticket_id,
                "status": "error",
                "reason": f"ticket not awaiting human approval (stage={state.get('stage')})",
            }
        state["stage"] = "merged"
        state["judge_result"] = {
            "status": "approved",
            "judge": "human",
            "approver": human,
            "reason": str(reason or "").strip(),
            "human_required": True,
        }
        self._write_state(ticket_id, state)
        self.release_all_locks(ticket_id)
        return {
            "ticket_id": ticket_id,
            "status": "merged",
            "judge": state["judge_result"],
        }

    def judge_reject(self, ticket_id: str, approver: str, reason: str) -> dict[str, Any]:
        human = self._valid_human_approver(approver)
        if not human:
            return {
                "ticket_id": ticket_id,
                "status": "error",
                "reason": "named human approver required (no model self-approval)",
            }
        state = self._read_state(ticket_id)
        if state.get("stage") != "awaiting_human":
            return {
                "ticket_id": ticket_id,
                "status": "error",
                "reason": f"ticket not awaiting human approval (stage={state.get('stage')})",
            }
        state["stage"] = "rejected"
        state["judge_result"] = {
            "status": "rejected",
            "judge": "human",
            "approver": human,
            "reason": str(reason or "").strip(),
            "human_required": True,
        }
        self._write_state(ticket_id, state)
        self.release_all_locks(ticket_id)
        return {
            "ticket_id": ticket_id,
            "status": "rejected",
            "judge": state["judge_result"],
        }

    def resume(self, ticket_id: str, **kwargs: Any) -> dict[str, Any]:
        return self.supervise_ticket(ticket_id, **kwargs)

    def list_supervision(self) -> list[dict[str, Any]]:
        states: list[dict[str, Any]] = []
        for sp in sorted(self.states_dir.glob("*.json")):
            ticket_id = sp.stem
            states.append(self.get_supervision_state(ticket_id))
        return states


# ── ADA-edit modes ──────────────────────────────────────────────────────────

ADAEDIT_TOKEN_THRESHOLD = 300


def choose_adaedit_mode(estimated_tokens: int) -> str:
    """Choose ADA-edit mode by estimated token count.

    Returns ``"full_rewrite`` when estimated_tokens < 300 (small enough to
    rewrite the whole file in one fenced block), otherwise
    ``"anchored_search_replace`` which uses ``<<<<<<< SEARCH`` /
    ``>>>>>>> REPLACE`` blocks for targeted anchored edits.
    """
    if estimated_tokens < ADAEDIT_TOKEN_THRESHOLD:
        return "full_rewrite"
    return "anchored_search_replace"


def apply_adaedit_payload(payload: str, original_text: str) -> str:
    """Apply an ADA-edit payload to original text with an ``ast.parse`` preflight.

    Supports two modes detected from the payload format:

    * ``full_rewrite`` — payload is the complete new file content (possibly
      wrapped in a fenced code block). The whole file is replaced.
    * ``anchored_search_replace`` — payload contains one or more
      ``<<<<<<< SEARCH`` / ``>>>>>>> REPLACE`` / ``=======`` anchored edit
      blocks. Each block replaces the SEARCH text with the REPLACE text.

    Before applying, the result is validated with ``ast.parse`` (when it looks
    like Python) to guarantee syntactic correctness. Returns the new text.
    Raises ``ValueError`` if the payload is malformed or the result fails
    preflight validation.
    """

    cleaned = payload.strip()

    # Extract content from a fenced code block if present
    fence_match = re.match(r"^```(?:\w+)?\n(.*?)\n```\s*$", cleaned, re.DOTALL)
    if fence_match:
        cleaned = fence_match.group(1)

    if "<<<<<<< SEARCH" in cleaned:
        # Anchored search/replace mode
        blocks = _parse_adaedit_blocks(cleaned)
        result = original_text
        for search_text, replace_text in blocks:
            if search_text not in result:
                raise ValueError(
                    f"ADA-edit SEARCH block not found in current file: "
                    f"{search_text[:80]!r}"
                )
            result = result.replace(search_text, replace_text, 1)
    else:
        # Full rewrite mode
        result = cleaned

    # Normalize line endings to LF
    result = result.replace("\r\n", "\n").replace("\r", "\n")
    if not result.endswith("\n"):
        result += "\n"

    # ast.parse preflight for Python files
    try:
        compile(result, "<adaedit>", "exec")
    except SyntaxError as exc:
        raise ValueError(f"ADA-edit result fails Python syntax preflight: {exc}") from exc

    return result


def _parse_adaedit_blocks(payload: str) -> list[tuple[str, str]]:
    """Parse ``<<<<<<< SEARCH`` / ``=======`` / ``>>>>>>> REPLACE`` blocks."""
    blocks: list[tuple[str, str]] = []
    lines = payload.splitlines(keepends=True)
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.strip() == "<<<<<<< SEARCH":
            i += 1
            search_lines: list[str] = []
            while i < len(lines) and lines[i].strip() not in ("=======", ">>>>>>> REPLACE"):
                search_lines.append(lines[i])
                i += 1
            if i >= len(lines) or lines[i].strip() != "=======":
                raise ValueError("Malformed ADA-edit block: missing ======= separator")
            i += 1  # skip =======
            replace_lines: list[str] = []
            while i < len(lines) and lines[i].strip() != ">>>>>>> REPLACE":
                replace_lines.append(lines[i])
                i += 1
            if i >= len(lines):
                raise ValueError("Malformed ADA-edit block: missing >>>>>>> REPLACE")
            i += 1  # skip >>>>>>> REPLACE
            blocks.append(("".join(search_lines), "".join(replace_lines)))
        else:
            i += 1
    if not blocks:
        raise ValueError("No valid <<<<<<< SEARCH / >>>>>>> REPLACE blocks found")
    return blocks


# ── Cargo JSON diagnostics slicing ──────────────────────────────────────────

def slice_cargo_json_diagnostics(json_text: str) -> list[dict[str, Any]]:
    """Extract clean, human-readable error slices from ``cargo check --message-format=json`` output.

    Parses each JSON message line and returns a list of diagnostics with:
    ``level`` (error/warning/note), ``message`` (rendered message), and
    ``spans`` (file, line, column, and the exact source line text).

    Only messages with ``reason`` in {``compiler-message``} and
    ``level`` in {``error``, ``warning``} are included. Returns an empty list
    if no parseable diagnostics are found.
    """
    diagnostics: list[dict[str, Any]] = []
    for line in json_text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(msg, dict):
            continue
        if msg.get("reason") != "compiler-message":
            continue
        level = str(msg.get("level", ""))
        if level not in ("error", "warning"):
            continue
        rendered = msg.get("rendered") or {}
        spans = rendered.get("spans") or []
        span_list: list[dict[str, Any]] = []
        for span in spans:
            span_list.append(
                {
                    "file": str(span.get("file_name", "")),
                    "line_start": int(span.get("line_start", 0)),
                    "line_end": int(span.get("line_end", 0)),
                    "col_start": int(span.get("col_start", 0)),
                    "col_end": int(span.get("col_end", 0)),
                    "label": str(span.get("label", "")),
                    "text": str(span.get("text", "")),
                }
            )
        diagnostics.append(
            {
                "level": level,
                "message": str(rendered.get("message", msg.get("message", ""))),
                "code": str(msg.get("code", {}).get("code", "") or ""),
                "spans": span_list,
            }
        )
    return diagnostics
