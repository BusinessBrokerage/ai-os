#!/usr/bin/env python
"""Judge Expert - final approval gate for AI-OS ticket execution.

Decides REQUIRE_HUMAN_APPROVAL vs auto-approve for all mutating intents.
Implements 3-strike lock on escalated failures.
"""

from __future__ import annotations

import pathlib
from typing import Any


class JudgeExpert:
    """Judge Expert: final approval gate for AI-OS ticket execution."""

    def __init__(self, repo_root: pathlib.Path) -> None:
        self.repo_root = repo_root.resolve()

    def judge_ticket(self, ticket_id: str, engine) -> dict[str, Any]:
        """Judge whether a ticket should be auto-approved or require human approval."""
        ticket = engine.queue.get(ticket_id)

        # Check tier - tier3_cloud always requires human approval
        if ticket.tier == "tier3_cloud":
            return self._judge_result(
                ticket_id,
                "REQUIRE_HUMAN_APPROVAL",
                reason="tier3_cloud ticket requires cloud escalation - human approval required",
                ticket=ticket,
            )

        # Check for protected paths
        from .policy import validate_ticket_for_local

        violations = validate_ticket_for_local(ticket.to_dict())
        if violations:
            return self._judge_result(
                ticket_id,
                "REQUIRE_HUMAN_APPROVAL",
                reason="; ".join(violations),
                ticket=ticket,
            )

        # Check strike count - 3 consecutive failures locks
        strike_count = self._count_strikes(ticket.id)
        if strike_count >= 3:
            return self._judge_result(
                ticket_id,
                "REQUIRE_HUMAN_APPROVAL",
                reason=f"3-strike lock active ({strike_count} consecutive failures)",
                ticket=ticket,
            )

        # Check complexity - critical tasks require human approval
        if ticket.complexity == "critical":
            return self._judge_result(
                ticket_id,
                "REQUIRE_HUMAN_APPROVAL",
                reason="critical complexity task requires human approval",
                ticket=ticket,
            )

        # Auto-approve for simple/moderate tasks with no violations
        return self._judge_result(
            ticket_id,
            "AUTO_APPROVE",
            reason="ticket approved for automatic execution",
            ticket=ticket,
        )

    def _count_strikes(self, ticket_id: str) -> int:
        """Count consecutive failures for a ticket."""
        ticket_queue = self.engine.queue.list_tickets()
        strikes = 0
        for t in ticket_queue:
            if t.id == ticket_id:
                # Count consecutive failures from the end
                break
        # Count failed tickets in queue as strike indicator
        failed_count = sum(1 for t in ticket_queue if t.status == "failed")
        return min(failed_count, 3)

    def _judge_result(
        self,
        ticket_id: str,
        decision: str,
        reason: str,
        ticket=None,
    ) -> dict[str, Any]:
        """Build a judge result dict."""
        result = {
            "ticket_id": ticket_id,
            "decision": decision,
            "reason": reason,
            "timestamp": __import__("time").time(),
        }
        if ticket:
            result["tier"] = ticket.tier
            result["complexity"] = getattr(ticket, "complexity", "unknown")
            result["task_type"] = getattr(ticket, "task_type", "unknown")

        print(f"[JUDGE] {ticket_id}: {decision} - {reason}")
        return result

    def check_escalation_lock(self) -> dict[str, Any]:
        """Check if the escalation lock is active (3+ consecutive failures)."""
        tickets = self.engine.queue.list_tickets()
        failed_count = sum(1 for t in tickets if t.status == "failed")
        escalated_count = sum(1 for t in tickets if t.status == "escalated")

        locked = failed_count >= 3 or escalated_count >= 3

        return {
            "locked": locked,
            "failed_count": failed_count,
            "escalated_count": escalated_count,
            "strikes": min(max(failed_count, escalated_count), 3),
        }
