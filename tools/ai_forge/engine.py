"""Core ai-forge orchestration engine: policy -> plan -> generate -> verify -> rollback -> learn."""

from __future__ import annotations

import difflib
import pathlib
import subprocess
import time
from typing import Any
from urllib.parse import urlparse

from .backends import extract_file_content
from .escalation import build_escalation_pack
from .ledger import Ledger
from .policy import (
    DEFAULT_BASELINE_CLOUD_TOKENS,
    MAX_BATCH_SIZE,
    MAX_LOCAL_ATTEMPTS,
    estimate_tokens,
    normalize_rel_path,
    prompt_limit_for_tier,
    recommend_route_for_ticket,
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


def _call_backend_generate(
    backend: Any,
    prompt: str,
    current_file_content: str | None,
    *,
    temperature: float = 0.15,
    min_p: float = 0.05,
) -> Any:
    """Calls backend.generate with temperature/min_p when supported (backwards-compatible)."""
    try:
        return backend.generate(
            prompt,
            current_file_content=current_file_content,
            temperature=temperature,
            min_p=min_p,
        )
    except TypeError:
        return backend.generate(prompt, current_file_content=current_file_content)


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
        parts = [
            f"TASK: {ticket.id} — {ticket.title}",
            f"TARGET_FILE: {primary_rel}",
            f"GOAL: {ticket.goal}",
            f"CONSTRAINTS:\n{constraints}",
            f"VERIFY_CMD: {ticket.verify_cmd}",
        ]
        if llms_snippet:
            parts.append(f"INVARIANTS:\n{llms_snippet}")
        if current_content:
            parts.append(f"CURRENT_FILE:\n```\n{current_content}\n```")
        if previous_error.strip():
            err_tail = "\n".join(previous_error.strip().splitlines()[-30:])
            parts.append(f"PREVIOUS_FAILURE:\n```\n{err_tail}\n```")

        limit = prompt_limit_for_tier(ticket.tier)
        hint_line = ""
        if previous_error.strip():
            if "fenced code block" in previous_error.lower():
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
        return {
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

        healthy, health_msg = backend.health_check()
        if not healthy:
            return {
                "ticket_id": ticket.id,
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

        while ticket.attempts < max_tries:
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
                    ticket_id=ticket.id,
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
                self.ledger.update_latest_plan_status(ticket.id, "escalated", last_error)
                return {
                    "ticket_id": ticket.id,
                    "status": "escalated",
                    "reason": last_error,
                    "escalation_pack": str(esc_path),
                    "route": route,
                    "error_kind": "budget_exceeded",
                }

            use_oracle = ticket.attempts >= 2 and getattr(backend, "name", "") != "dry-run"
            candidate_temps: tuple[float, ...] = ORACLE_RETRY_TEMPS if use_oracle else (0.15,)
            oracle_candidates_tried = 0
            last_res_model = getattr(backend, "model", "unknown")
            last_res_p_tok = 0
            last_res_o_tok = 0
            passed_candidate = False
            hit_backend_error = False

            for cand_temp in candidate_temps:
                oracle_candidates_tried += 1
                res = _call_backend_generate(
                    backend,
                    prompt,
                    original_text if existed else None,
                    temperature=cand_temp,
                    min_p=0.05,
                )
                last_res_model = res.model
                last_res_p_tok += res.prompt_tokens
                last_res_o_tok += res.output_tokens
                if not res.ok:
                    last_error = res.error or "worker generation failed"
                    last_error_kind = "backend_error"
                    hit_backend_error = True
                    break

                new_content = extract_file_content(res.content)
                if new_content is None:
                    last_error = "worker output did not contain a valid fenced code block"
                    last_error_kind = "bad_output"
                    continue

                new_content = new_content.replace("\r\n", "\n").replace("\r", "\n")
                if not new_content.endswith("\n"):
                    new_content += "\n"

                if (
                    getattr(backend, "name", "") == "local-gateway"
                    and existed
                    and new_content == original_text
                ):
                    # Local models sometimes echo the current file back. Without this guard
                    # a weak verify_cmd can pass with zero real work and claim token savings.
                    last_error = "worker returned the existing file unchanged (no diff)"
                    last_error_kind = "bad_output"
                    continue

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
                    ticket_id=ticket.id,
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
                    ticket_id=ticket.id,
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
                    ticket.id, "passed", f"passed in {ticket.attempts} attempt(s)"
                )
                return {
                    "ticket_id": ticket.id,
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
                ticket_id=ticket.id,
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
            if hit_backend_error:
                continue

        # Max local attempts exhausted -> escalate cleanly with <= 1,500-token pack.
        ticket.status = "escalated"
        self.queue.update(ticket)
        esc_path = build_escalation_pack(
            self.repo_root,
            ticket,
            last_diff,
            last_error,
            self.escalations_dir,
            reason="max_local_attempts_exhausted",
        )
        self.ledger.record_run(
            ticket_id=ticket.id,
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
            ticket_id=ticket.id,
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
            ticket.id, "escalated", last_error or "max_local_attempts_exhausted"
        )
        return {
            "ticket_id": ticket.id,
            "status": "escalated",
            "attempts": ticket.attempts,
            "escalation_pack": str(esc_path),
            "reason": "max_local_attempts_exhausted",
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
