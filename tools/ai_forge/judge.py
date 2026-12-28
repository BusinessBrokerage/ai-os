#!/usr/bin/env python
"""Judge Expert — final approval gate for AI-OS Studio.

Tier 3 security gate. Independent human review required. No model self-approval.

Responsibilities:
- RequireHumanApproval vs auto-approve decisions
- 3-strike lock on escalated failures (3 consecutive -> lock until human reset)
- Gate all mutating intents with TAINTED_EXTERNAL -> RequireHumanApproval
"""

from __future__ import annotations

import json
import pathlib
import time
from typing import Any

from .backends import state_dir

FORBIDDEN_APPROVERS = frozenset({"auto", "bot", "model", "assistant", "judge", "ai", "agent", "llm"})


def _validate_human_approver(approved_by: str, actor: str = "") -> str:
    if not isinstance(approved_by, str):
        raise TypeError("approved_by must be a string")
    cleaned = approved_by.strip()
    lowered = cleaned.lower()
    if not cleaned:
        raise ValueError("Explicit human approver is required to reset JudgeExpert strikes")
    if lowered in FORBIDDEN_APPROVERS or lowered.endswith(("[bot]", "-bot", "_bot")):
        raise ValueError(f"Non-human approver rejected: {cleaned!r}")
    if actor and lowered == actor.strip().lower():
        raise ValueError(f"Self-approval rejected: actor and approver match ({cleaned!r})")
    return cleaned


class JudgeExpert:
    """Judge Expert: final approval gate for mutating intents."""

    # Configuration Constants
    THREE_STRIKE_LIMIT = 3
    TAINTED_EXTERNAL = "TAINTED_EXTERNAL"
    REQUIRE_HUMAN_APPROVAL = "RequireHumanApproval"
    AUTO_APPROVE = "AutoApprove"

    def __init__(self, repo_root: pathlib.Path) -> None:
        self.repo_root = repo_root.resolve()
        self.state_dir = state_dir().resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.strike_file = self.state_dir / "judge_strikes.json"

    def _load_strikes(self) -> dict[str, Any]:
        """Load strike counts per ticket/intent."""
        if not self.strike_file.exists():
            return {"strikes": {}, "locked": False, "locked_until": 0}
        try:
            data = json.loads(self.strike_file.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return {"strikes": {}, "locked": False, "locked_until": 0}
        if not isinstance(data, dict):
            return {"strikes": {}, "locked": False, "locked_until": 0}
        return data

    def _save_strikes(self, data: dict[str, Any]) -> None:
        """Atomically write strike data."""
        tmp = self.strike_file.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
        tmp.replace(self.strike_file)

    def is_locked(self) -> bool:
        """Check if the judge is currently in permanent 3-strike lock."""
        data = self._load_strikes()
        if data.get("locked") is True:
            return True
        locked_until = float(data.get("locked_until", 0) or 0)
        return locked_until > time.time()

    def record_strike(self, ticket_id: str) -> dict[str, Any]:
        """Record a failed strike for a ticket. Locks permanently at 3 strikes until human reset."""
        data = self._load_strikes()
        strikes = data.get("strikes", {})
        current = int(strikes.get(ticket_id, 0)) + 1
        strikes[ticket_id] = current
        data["strikes"] = strikes

        locked = bool(data.get("locked", False))
        if current >= self.THREE_STRIKE_LIMIT:
            data["locked"] = True
            data["locked_until"] = 0
            locked = True

        self._save_strikes(data)
        return {
            "ticket_id": ticket_id,
            "strikes": current,
            "locked": locked,
            "lock_until": None,
        }

    def reset_strikes(
        self,
        ticket_id: str | None = None,
        *,
        approved_by: str = "",
        actor: str = "",
    ) -> dict[str, Any]:
        """Reset strikes (independent human approval required)."""
        approver = _validate_human_approver(approved_by, actor=actor)
        data = self._load_strikes()
        if ticket_id:
            strikes = data.get("strikes", {})
            strikes.pop(ticket_id, None)
            data["strikes"] = strikes
        else:
            data["strikes"] = {}
        data["locked"] = False
        data["locked_until"] = 0
        data["last_reset_by"] = approver
        self._save_strikes(data)
        return {"ok": True, "reset_for": ticket_id or "all", "approved_by": approver}

    def evaluate_intent(
        self,
        ticket_id: str,
        intent_verb: str,
        taint_mask: int,
        is_mutating: bool = False,
        human_approved: bool = False,
    ) -> dict[str, Any]:
        """Evaluate an intent against the Judge Expert gate.

        Returns dict with: decision (RequireHumanApproval|AutoApprove|Denied),
        reason, strikes, locked.
        """
        if self.is_locked():
            return {
                "decision": "Denied",
                "reason": "Judge Expert in 3-strike lock — human reset required",
                "ticket_id": ticket_id,
                "strikes": self._load_strikes().get("strikes", {}).get(ticket_id, 0),
                "locked": True,
            }

        # TAINTED_EXTERNAL + mutating -> RequireHumanApproval (Tier 3 security rule)
        if taint_mask != 0 and is_mutating:
            return {
                "decision": self.REQUIRE_HUMAN_APPROVAL,
                "reason": "TAINTED_EXTERNAL mutating intent requires human approval",
                "ticket_id": ticket_id,
                "strikes": self._load_strikes().get("strikes", {}).get(ticket_id, 0),
                "locked": False,
            }

        # RequireHumanApproval intent verb -> human approval needed
        if intent_verb == self.REQUIRE_HUMAN_APPROVAL and not human_approved:
            return {
                "decision": self.REQUIRE_HUMAN_APPROVAL,
                "reason": "Intent requires human approval — not yet approved",
                "ticket_id": ticket_id,
                "strikes": self._load_strikes().get("strikes", {}).get(ticket_id, 0),
                "locked": False,
            }

        # Auto-approve for safe, non-mutating, untainted intents
        if not is_mutating and taint_mask == 0:
            return {
                "decision": self.AUTO_APPROVE,
                "reason": "Safe non-mutating intent — auto-approved",
                "ticket_id": ticket_id,
                "strikes": self._load_strikes().get("strikes", {}).get(ticket_id, 0),
                "locked": False,
            }

        # Default: require human approval for anything uncertain
        return {
            "decision": self.REQUIRE_HUMAN_APPROVAL,
            "reason": "Intent not clearly safe — human approval required",
            "ticket_id": ticket_id,
            "strikes": self._load_strikes().get("strikes", {}).get(ticket_id, 0),
            "locked": False,
        }

    def record_failure(self, ticket_id: str) -> dict[str, Any]:
        """Record a failed verification for a ticket. May trigger strike lock."""
        return self.record_strike(ticket_id)


def cli_judge(args: Any) -> int:
    """CLI entry point for judge commands."""
    import sys

    repo_root = pathlib.Path(__file__).resolve().parents[2]
    judge = JudgeExpert(repo_root)

    if not hasattr(args, "judge_cmd") or args.judge_cmd == "status":
        data = judge._load_strikes()
        locked = judge.is_locked()
        print(json.dumps({
            "locked": locked,
            "lock_until": data.get("locked_until", 0),
            "strikes": data.get("strikes", {}),
            "strike_limit": judge.THREE_STRIKE_LIMIT,
        }, indent=2))
        return 1 if locked else 0

    if args.judge_cmd == "evaluate":
        result = judge.evaluate_intent(
            ticket_id=args.ticket_id,
            intent_verb=args.intent_verb,
            taint_mask=int(args.taint_mask),
            is_mutating=args.mutating,
            human_approved=args.human_approved,
        )
        print(json.dumps(result, indent=2))
        return 1 if result["decision"] == "Denied" else 0

    if args.judge_cmd == "strike":
        result = judge.record_failure(args.ticket_id)
        print(json.dumps(result, indent=2))
        return 1 if result.get("locked") else 0

    if args.judge_cmd == "reset":
        ticket_id = getattr(args, "ticket_id", None) or None
        approved_by = getattr(args, "approved_by", "")
        actor = getattr(args, "actor", "")
        try:
            result = judge.reset_strikes(ticket_id, approved_by=approved_by, actor=actor)
        except (TypeError, ValueError) as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2), file=sys.stderr)
            return 1
        print(json.dumps(result, indent=2))
        return 0

    print("Unknown judge command. Use: status | evaluate | strike | reset", file=sys.stderr)
    return 2


def add_judge_subcommand(sub: Any) -> None:
    """Add the judge subcommand to the CLI argument parser."""
    p_judge = sub.add_parser("judge", help="Judge Expert approval gate (Tier 3 security)")
    p_judge.add_argument("judge_cmd", choices=("status", "evaluate", "strike", "reset"))
    p_judge.add_argument("--ticket-id", default="", help="Ticket ID for evaluation/strike/reset")
    p_judge.add_argument("--intent-verb", default="", help="Intent verb for evaluation")
    p_judge.add_argument("--taint-mask", type=int, default=0, help="Taint mask (0 = clean)")
    p_judge.add_argument("--mutating", action="store_true", help="Intent is mutating")
    p_judge.add_argument("--human-approved", action="store_true", help="Human has approved")
    p_judge.add_argument("--approved-by", default="", help="Independent human approver for reset")
    p_judge.add_argument("--actor", default="", help="Requesting actor login (blocked from self-approval)")
