#!/usr/bin/env python
"""AI-OS Router Expert - auto-classifies intent, dispatches to domain expert, selects next pending ticket."""

from __future__ import annotations

import pathlib
from typing import Any

from .engine import ForgeEngine
from .policy import (
    recommend_route_for_ticket,
    score_task_complexity,
)


class RouterExpert:
    """Router Expert: auto-classifies intent, dispatches to domain expert, selects next pending ticket."""

    # CPU fallback router model (never assume an always-resident GPU router model).
    DEFAULT_CPU_FALLBACK_MODEL = "qwen3.5-0.8b-q8_0"
    ALLOWED_LOCAL_ROUTES = frozenset({"tier0_local", "cpu_router", "gpu_gateway"})
    INTERNAL_VRAM_CAP_MB = 5300
    EXTERNAL_VRAM_CAP_MB = 4800
    DOMAIN_EXPERTS: tuple[dict[str, Any], ...] = (
        {"id": "hardware_expert", "intent_keywords": ("hardware", "pci", "bios", "bootloader")},
        {"id": "memory_expert", "intent_keywords": ("memory", "ram", "dram", "cache")},
        {"id": "taint_expert", "intent_keywords": ("taint", "privilege", "security", "kernel_taint")},
        {"id": "hud_expert", "intent_keywords": ("hud", "overlay", "ui", "display")},
        {"id": "ops_expert", "intent_keywords": ("ops", "operation", "process", "daemon")},
        {"id": "research_expert", "intent_keywords": ("research", "paper", "analysis", "report")},
        {"id": "upgrade_expert", "intent_keywords": ("upgrade", "version", "kernel_update", "firmware")},
        {"id": "heal_expert", "intent_keywords": ("heal", "fix", "repair", "recover")},
    )

    def __init__(self, repo_root: pathlib.Path) -> None:
        self.repo_root = repo_root.resolve()
        self.engine = ForgeEngine(repo_root)
        self.expert_cache: dict[str, Any] = {}

    @classmethod
    def _resolve_vram_cap_mb(
        cls,
        vram_cap_mb: int | None = None,
        external_monitor: bool = False,
    ) -> int:
        if vram_cap_mb is None:
            return cls.EXTERNAL_VRAM_CAP_MB if external_monitor else cls.INTERNAL_VRAM_CAP_MB
        if not isinstance(vram_cap_mb, int) or isinstance(vram_cap_mb, bool):
            raise TypeError("vram_cap_mb must be a positive integer")
        if vram_cap_mb <= 0:
            raise ValueError(f"vram_cap_mb must be positive, got {vram_cap_mb}")
        return vram_cap_mb

    def classify_intent(self, ticket_data: dict[str, Any]) -> str:
        """Auto-classify intent based on keywords in the ticket content."""
        content = ticket_data.get("content")
        body = "" if content is None else "".join(content)
        text = f"{ticket_data.get('title', '')} {body}".lower()

        for expert in self.DOMAIN_EXPERTS:
            for keyword in expert["intent_keywords"]:
                if keyword in text:
                    return expert["id"]
        
        # Default fallback if no specific intent matched
        return "ops_expert" 

    def route_ticket(
        self,
        ticket_id: str,
        *,
        vram_cap_mb: int | None = None,
        external_monitor: bool = False,
    ) -> dict[str, Any]:
        """Route a single ticket to its optimal model/backend using display-aware caps."""
        ticket = self.engine.queue.get(ticket_id)
        effective_cap_mb = self._resolve_vram_cap_mb(
            vram_cap_mb=vram_cap_mb,
            external_monitor=external_monitor,
        )

        # Score complexity and classify intent deterministically (0 GPU VRAM).
        complexity, est_tokens = score_task_complexity(ticket.to_dict())
        classified_intent = self.classify_intent(ticket.to_dict())
        pair = _get_gateway_pair()

        rec = recommend_route_for_ticket(
            ticket.to_dict(),
            gpu_healthy=bool(pair["gpu"]["healthy"]),
            cpu_healthy=bool(pair["cpu"]["healthy"]),
            route_stats=self.engine.ledger.learning_summary().get("route_stats"),
            vram_cap_mb=effective_cap_mb,
        )

        ticket.complexity = rec.get("complexity", "")
        ticket.task_type = rec.get("task_type", "")
        ticket.model_preference = rec.get("model_id", "")
        ticket.vram_req_mb = rec.get("vram_mb", 0)
        ticket.estimated_tokens = rec.get("estimated_tokens", 0)
        ticket.route_hint = rec.get("route", "")
        ticket.classified_intent = classified_intent
        self.engine.queue.update(ticket)

        task_type = rec.get("task_type", "")
        result = {
            "ticket_id": ticket.id,
            "title": ticket.title,
            "tier": ticket.tier,
            "complexity": complexity,
            "task_type": task_type,
            "route": rec["route"],
            "model_id": rec.get("model_id", self.DEFAULT_CPU_FALLBACK_MODEL),
            "endpoint": rec.get("endpoint", ""),
            "vram_mb": rec.get("vram_mb", 0),
            "vram_cap_mb": effective_cap_mb,
            "estimated_tokens": est_tokens,
            "reason": rec.get("reason", ""),
            "confidence": rec.get("confidence", 0.0),
            "available": rec.get("available", True),
        }

        print(f"[ROUTER] {ticket.id}: Intent={classified_intent}/{task_type} -> {rec['route']} ({result['model_id']})")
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

    def execute_routed_ticket(
        self,
        ticket_id: str,
        apply_changes: bool = True,
        *,
        vram_cap_mb: int | None = None,
        external_monitor: bool = False,
    ) -> dict[str, Any]:
        """Route and execute a single ticket, failing closed on unrecognized routes."""
        route_info = self.route_ticket(
            ticket_id,
            vram_cap_mb=vram_cap_mb,
            external_monitor=external_monitor,
        )
        route = route_info.get("route", "")
        if route not in self.ALLOWED_LOCAL_ROUTES:
            return {
                "ticket_id": ticket_id,
                "status": "route_rejected",
                "route": route,
                "reason": f"Unrecognized or non-local route: {route!r}",
            }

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
