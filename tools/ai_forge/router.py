#!/usr/bin/env python
"""AI-OS Router Expert - auto-classifies intent, dispatches to domain expert, selects next pending ticket."""

from __future__ import annotations

import pathlib
import time
from typing import Any

from .engine import ForgeEngine
from .policy import (
    classify_task_type,
    recommend_route_for_ticket,
    score_task_complexity,
)


class RouterExpert:
    """Router Expert: auto-classifies intent, dispatches to domain expert, selects next pending ticket."""

    def __init__(self, repo_root: pathlib.Path) -> None:
        self.repo_root = repo_root.resolve()
        self.engine = ForgeEngine(repo_root)

    def route_ticket(self, ticket_id: str) -> dict[str, Any]:
        """Route a single ticket to its optimal model/backend."""
        ticket = self.engine.queue.get(ticket_id)

        # Score complexity and classify task type
        complexity, est_tokens = score_task_complexity(ticket.to_dict())
        task_type = classify_task_type(ticket.to_dict())

        # Get gateway health
        from .backends import probe_gateway_pair

        pair = _get_gateway_pair()

        # Get route recommendation
        rec = recommend_route_for_ticket(
            ticket.to_dict(),
            gpu_healthy=bool(pair["gpu"]["healthy"]),
            cpu_healthy=bool(pair["cpu"]["healthy"]),
            route_stats=self.engine.ledger.learning_summary().get("route_stats"),
            vram_cap_mb=5300,  # RTX 3060 Laptop internal VRAM cap
        )

        # Update ticket with routing metadata
        ticket.complexity = rec.get("complexity", "")
        ticket.task_type = rec.get("task_type", "")
        ticket.model_preference = rec.get("model_id", "")
        ticket.vram_req_mb = rec.get("vram_mb", 0)
        ticket.estimated_tokens = rec.get("estimated_tokens", 0)
        ticket.route_hint = rec.get("route", "")
        self.engine.queue.update(ticket)

        result = {
            "ticket_id": ticket.id,
            "title": ticket.title,
            "tier": ticket.tier,
            "complexity": complexity,
            "task_type": task_type,
            "route": rec["route"],
            "model_id": rec.get("model_id", "deterministic"),
            "endpoint": rec.get("endpoint", ""),
            "vram_mb": rec.get("vram_mb", 0),
            "estimated_tokens": est_tokens,
            "reason": rec.get("reason", ""),
            "confidence": rec.get("confidence", 0.0),
            "available": rec.get("available", True),
        }

        print(f"[ROUTER] {ticket.id}: {task_type}/{complexity} -> {rec['route']} ({rec.get('model_id', 'deterministic')})")
        print(f"  Reason: {rec.get('reason', '')}")
        print(f"  VRAM: {rec.get('vram_mb', 0)} MB, Est tokens: {est_tokens}")

        return result

    def route_next_pending(self, limit: int = 5) -> list[dict[str, Any]]:
        """Route the next N pending tickets."""
        pending = self.engine.queue.next_local_pending(limit)
        if not pending:
            print("[ROUTER] No pending tickets.")
            return []

        results = []
        for ticket in pending:
            result = self.route_ticket(ticket.id)
            results.append(result)

        return results

    def execute_routed_ticket(self, ticket_id: str, apply_changes: bool = True) -> dict[str, Any]:
        """Route and execute a single ticket."""
        route_info = self.route_ticket(ticket_id)

        if not route_info.get("available", True):
            print(f"[ROUTER] Ticket {ticket_id} not available: {route_info.get('reason', 'unknown')}")
            return route_info

        from .backends import LocalGatewayBackend

        backend = LocalGatewayBackend(
            endpoint=route_info["endpoint"],
            model=route_info["model_id"],
            role="cpu" if route_info["route"] == "cpu_router" else "gpu",
            reasoning_effort="none",
        )

        result = self.engine.run_ticket_optimized(
            ticket_id, route_info, apply_changes=apply_changes, backend=backend
        )

        print(f"[ROUTER] {ticket_id}: {result['status']} via {result['route']} "
              f"({result.get('cloud_tokens_saved', 0)} tokens saved)")

        return result

    def auto_route_all(self, limit: int = 5) -> list[dict[str, Any]]:
        """Route and execute all pending tickets up to limit."""
        pending = self.engine.queue.next_local_pending(limit)
        if not pending:
            print("[ROUTER] No pending tickets.")
            return []

        results = []
        for ticket in pending:
            result = self.execute_routed_ticket(ticket.id)
            results.append(result)

        return results


def _get_gateway_pair() -> dict[str, Any]:
    """Get GPU/CPU gateway health pair."""
    from .backends import probe_gateway_pair

    return probe_gateway_pair(timeout_s=0.3)
