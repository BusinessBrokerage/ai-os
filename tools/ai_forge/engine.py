"""Core ai-forge orchestration engine: policy -> generate -> verify -> rollback -> escalate."""

from __future__ import annotations

import difflib
import pathlib
import subprocess
import time
from typing import Any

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
    validate_ticket_for_local,
)
from .queue import TaskQueue, TaskTicket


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
        parts.append("OUTPUT: Return ONLY the full updated target file inside one fenced code block.")
        prompt = "\n\n".join(parts)

        limit = prompt_limit_for_tier(ticket.tier)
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

    def run_ticket(
        self, ticket_id: str, backend: Any, apply_changes: bool = True
    ) -> dict[str, Any]:
        ticket = self.queue.get(ticket_id)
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
            return {
                "ticket_id": ticket.id,
                "status": "escalated",
                "reason": ticket.last_error,
                "escalation_pack": str(esc_path),
            }

        healthy, health_msg = backend.health_check()
        if not healthy:
            return {
                "ticket_id": ticket.id,
                "status": "backend_offline",
                "reason": health_msg,
            }

        primary_rel = ticket.target_files[0]
        primary_path = self._resolve_safe_path(primary_rel)
        existed = primary_path.exists()
        original_bytes = primary_path.read_bytes() if existed else None
        original_text = primary_path.read_text(encoding="utf-8") if existed else ""

        max_tries = min(max(1, ticket.max_attempts), MAX_LOCAL_ATTEMPTS)
        last_error = ticket.last_error
        last_diff = ""

        while ticket.attempts < max_tries:
            t0 = time.monotonic()
            ticket.attempts += 1
            try:
                prompt = self.build_prompt(ticket, previous_error=last_error)
            except ValueError as exc:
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
                return {
                    "ticket_id": ticket.id,
                    "status": "escalated",
                    "reason": last_error,
                    "escalation_pack": str(esc_path),
                }

            res = backend.generate(prompt, current_file_content=original_text if existed else None)
            if not res.ok:
                duration_ms = int((time.monotonic() - t0) * 1000)
                last_error = res.error or "worker generation failed"
                ticket.last_error = last_error
                self.queue.update(ticket)
                self.ledger.record_run(
                    ticket_id=ticket.id,
                    tier=ticket.tier,
                    backend=backend.name,
                    model=res.model,
                    attempt=ticket.attempts,
                    status="failed",
                    prompt_tokens=res.prompt_tokens,
                    output_tokens=res.output_tokens,
                    cloud_tokens_saved=0,
                    duration_ms=duration_ms,
                )
                continue

            new_content = extract_file_content(res.content)
            if new_content is None:
                duration_ms = int((time.monotonic() - t0) * 1000)
                last_error = "worker output did not contain a valid fenced code block"
                ticket.last_error = last_error
                self.queue.update(ticket)
                self.ledger.record_run(
                    ticket_id=ticket.id,
                    tier=ticket.tier,
                    backend=backend.name,
                    model=res.model,
                    attempt=ticket.attempts,
                    status="failed",
                    prompt_tokens=res.prompt_tokens,
                    output_tokens=res.output_tokens,
                    cloud_tokens_saved=0,
                    duration_ms=duration_ms,
                )
                continue

            if not new_content.endswith("\n"):
                new_content += "\n"

            diff_lines = difflib.unified_diff(
                original_text.splitlines(keepends=True),
                new_content.splitlines(keepends=True),
                fromfile=f"a/{primary_rel}",
                tofile=f"b/{primary_rel}",
            )
            last_diff = "".join(diff_lines)

            if apply_changes:
                primary_path.parent.mkdir(parents=True, exist_ok=True)
                primary_path.write_text(new_content, encoding="utf-8")

            try:
                ok, verify_out = self._run_verify(ticket.verify_cmd)
            except Exception as exc:  # pragma: no cover - defensive restore
                ok, verify_out = False, str(exc)

            duration_ms = int((time.monotonic() - t0) * 1000)
            if ok:
                ticket.status = "passed"
                ticket.last_error = ""
                self.queue.update(ticket)
                self.ledger.record_run(
                    ticket_id=ticket.id,
                    tier=ticket.tier,
                    backend=backend.name,
                    model=res.model,
                    attempt=ticket.attempts,
                    status="passed",
                    prompt_tokens=res.prompt_tokens,
                    output_tokens=res.output_tokens,
                    cloud_tokens_saved=DEFAULT_BASELINE_CLOUD_TOKENS,
                    duration_ms=duration_ms,
                )
                return {
                    "ticket_id": ticket.id,
                    "status": "passed",
                    "attempts": ticket.attempts,
                    "cloud_tokens_saved": DEFAULT_BASELINE_CLOUD_TOKENS,
                }

            # Roll back immediately on Tier 0 failure so broken code never stays on disk.
            if apply_changes:
                if existed and original_bytes is not None:
                    primary_path.write_bytes(original_bytes)
                elif not existed and primary_path.exists():
                    primary_path.unlink()

            last_error = verify_out or "verification command returned non-zero"
            ticket.last_error = last_error
            self.queue.update(ticket)
            self.ledger.record_run(
                ticket_id=ticket.id,
                tier=ticket.tier,
                backend=backend.name,
                model=res.model,
                attempt=ticket.attempts,
                status="failed",
                prompt_tokens=res.prompt_tokens,
                output_tokens=res.output_tokens,
                cloud_tokens_saved=0,
                duration_ms=duration_ms,
            )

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
        return {
            "ticket_id": ticket.id,
            "status": "escalated",
            "attempts": ticket.attempts,
            "escalation_pack": str(esc_path),
            "reason": "max_local_attempts_exhausted",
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
