"""Offline two-lane hosted candidate simulation, never a worktree creator or dispatcher."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from scripts.eaa_task_manifest import inspect_manifest
from tools.ai_forge.provider_advice import RequestRequirements, plan_free_first


@dataclass(frozen=True)
class LaneBudget:
    ticket_id: str
    input_upper_bound: int  # includes capsule, framing, tools and harness
    output_upper_bound: int  # includes hidden reasoning, if any


def simulate_lanes(cto, manifest, budgets, *, catalog, observed_at, now, free, windows):
    """Use pinned scopes, then the existing shared-window simulator in one batch.

    Worktree slots are proposed identifiers, not actual filesystem isolation.
    No source is sent to a provider. All inputs are caller-supplied/unverified.
    At most two independent tasks, no paid or local fallback in hosted lanes.
    Dependency-bearing tasks wait for a fresh manifest after integration.
    """
    inspected = inspect_manifest(cto, manifest)
    by_ticket = {row["ticket_id"]: row for row in inspected["tasks"]}
    if (not isinstance(budgets, tuple) or len(budgets) != len(by_ticket)
            or not all(isinstance(b, LaneBudget) and isinstance(b.ticket_id, str)
                       for b in budgets)):
        raise ValueError("one explicit budget per pinned task required")
    budget_map = {b.ticket_id: b for b in budgets}
    if set(budget_map) != set(by_ticket):
        raise ValueError("duplicate or unknown budget ticket")

    result = {"scope": "offline_hosted_lane_simulation", "revision": inspected["revision"],
              "decision": "HOLD", "dispatch_allowed": False, "worktrees_created": False,
              "credentials_isolated": False, "quota_reserved": False,
              "integrator_required": True, "release_evidence": False,
              "lanes": []}
    ready = []
    requests = []
    for key in inspected["task_order"]:
        task = by_ticket[key]
        budget = budget_map[key]
        row = {"ticket_id": key, "allowed_files": task["allowed_files"],
               "capsule_sha256": task["capsule_sha256"], "verify_cmd": task["verify_cmd"],
               "status": "HOLD", "provider": None, "model": None, "worktree_slot": None,
               "dispatch_allowed": False}
        result["lanes"].append(row)
        if task["depends_on"]:
            row["reason"] = "dependency_requires_new_integrated_revision"
            continue
        if task["status"] != "SHADOW_CANDIDATE":
            row["reason"] = "bounded_context_not_established"
            continue
        if (type(budget.input_upper_bound) is not int or type(budget.output_upper_bound) is not int
                or budget.input_upper_bound < task["compact_estimated_tokens"] + task["harness_reserve"]
                or budget.output_upper_bound < task["completion_reserve"]
                or budget.input_upper_bound + budget.output_upper_bound > task["context_limit"]):
            row["reason"] = "missing_or_invalid_explicit_budget"
            continue
        if len(ready) == 2:
            row["reason"] = "two_lane_limit"
            continue
        row.update(input_upper_bound=budget.input_upper_bound, output_upper_bound=budget.output_upper_bound)
        ready.append(row)
        requests.append(RequestRequirements(budget.input_upper_bound, budget.output_upper_bound, tools=True))

    if ready:
        proposals = plan_free_first(catalog, observed_at=observed_at, now=now,
                                    free=free, local=(), windows=windows, requests=tuple(requests))
        if len(proposals) != len(ready):
            for row in ready:
                row["reason"] = "invalid_batch_proposal"
            return result
        for row, proposal in zip(ready, proposals):
            if proposal.kind != "free":
                row["reason"] = proposal.reason
                continue
            # This stable slot label is useful for deterministic fixtures only.
            # Actual creation must establish unique roots, branches, OS ACLs,
            # credential scopes, and a controller-owned launch/cleanup boundary.
            digest = hashlib.sha256((inspected["revision"] + ":" + row["ticket_id"]).encode()).hexdigest()
            row.update(status="SHADOW_CANDIDATE", reason=proposal.reason,
                       provider=proposal.provider, model=proposal.model, worktree_slot="lane-" + digest)
    return result
