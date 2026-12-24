#!/usr/bin/env python
"""AI-OS Upgrade Engine - handles task execution, local CI gating, and systemd-sysext hot-reload."""

from __future__ import annotations

import json
import pathlib
import subprocess
import time
from typing import Any

from .engine import ForgeEngine


class UpgradeEngine:
    """Manages the upgrade pipeline: ticket execution, local CI gating, sysext hot-reload."""

    def __init__(self, repo_root: pathlib.Path) -> None:
        self.repo_root = repo_root.resolve()
        self.engine = ForgeEngine(repo_root)

    def run_upgrade(self, ticket_id: str, apply_changes: bool = True) -> dict[str, Any]:
        """Run a single ticket through the upgrade pipeline."""
        ticket = self.engine.queue.get(ticket_id)

        print(f"[UPGRADE] Starting ticket {ticket.id}: {ticket.title}")

        # Step 1: Run the ticket
        route_info = {
            "route": ticket.route_hint or "gpu_gateway",
            "model_id": ticket.model_preference or "qwen3.5-4b-mtp@q4_k_m",
            "endpoint": "",
            "vram_mb": ticket.vram_req_mb or 4400,
        }

        result = self.engine.run_ticket_optimized(
            ticket_id, route_info, apply_changes=apply_changes
        )

        if result["status"] != "passed":
            print(f"[UPGRADE] Ticket {ticket.id} failed: {result.get('reason', 'unknown')}")
            return result

        print(f"[UPGRADE] Ticket {ticket.id} passed")

        # Step 2: Run local CI gate (tier0/tier2 verification)
        ci_ok = self._run_local_ci()
        if not ci_ok:
            print("[UPGRADE] Local CI gate failed - rolling back changes")
            self._rollback_ticket(ticket)
            return {
                "ticket_id": ticket.id,
                "status": "failed",
                "reason": "local CI gate failed",
                "route": result["route"],
            }

        print("[UPGRADE] Local CI gate passed")

        # Step 3: Stage to sysext for hot-reload + vm-sync
        sysext_ok = self._stage_sysext()
        if not sysext_ok:
            print("[UPGRADE] sysext staging failed - rolling back changes")
            self._rollback_ticket(ticket)
            return {
                "ticket_id": ticket.id,
                "status": "failed",
                "reason": "sysext staging failed",
                "route": result["route"],
            }

        print("[UPGRADE] sysext staged successfully")

        # Step 4: Run vm-sync for hot-reload consistency (~20-30s)
        sync_ok = self._run_vm_sync()
        if not sync_ok:
            print("[UPGRADE] vm-sync failed - rolling back changes")
            self._rollback_ticket(ticket)
            return {
                "ticket_id": ticket.id,
                "status": "failed",
                "reason": "vm-sync failed",
                "route": result["route"],
            }

        print("[UPGRADE] vm-sync completed successfully")

        return {
            "ticket_id": ticket.id,
            "status": "passed",
            "route": result["route"],
            "cloud_tokens_saved": result.get("cloud_tokens_saved", 0),
        }

    def _run_local_ci(self) -> bool:
        """Run local CI gate (tier0/tier2 verification via unittest)."""
        try:
            proc = subprocess.run(
                ["python", "-m", "unittest", "discover", "-s", "tools/ai_forge/tests"],
                cwd=self.repo_root,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            return proc.returncode == 0
        except (subprocess.TimeoutExpired, OSError):
            return False

    def _stage_sysext(self) -> bool:
        """Stage changes to systemd-sysext tree for hot-reload."""
        sysext_dir = self.repo_root / "target" / "sysext" / "ai-os"
        try:
            sysext_dir.mkdir(parents=True, exist_ok=True)
            bin_dir = sysext_dir / "usr" / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)

            # Copy built binaries
            for binary in ["ai-osd", "ai-hw-probe", "ai-ctl"]:
                src = self.repo_root / "target" / "release" / binary
                if src.exists():
                    import shutil
                    shutil.copy2(src, bin_dir / binary)

            # Write extension release marker
            etc_dir = sysext_dir / "usr" / "lib" / "extension-release.d"
            etc_dir.mkdir(parents=True, exist_ok=True)
            (etc_dir / "extension-release.ai-os").write_text(
                "ID=_any\nEXTENSION_RELOAD_MANAGER=1\n"
            )

            return True
        except (OSError, KeyError):
            return False

    def _run_vm_sync(self) -> bool:
        """Run vm-sync for hot-reload consistency."""
        try:
            proc = subprocess.run(
                ["python", "-m", "just", "vm-sync"],
                cwd=self.repo_root,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            return proc.returncode == 0
        except (subprocess.TimeoutExpired, OSError):
            return False

    def _rollback_ticket(self, ticket) -> None:
        """Rollback changes made by a failed ticket using git stash pop."""
        # Attempt to restore state via git stash pop if available
        try:
            subprocess.run(
                ["git", "stash", "pop"],
                cwd=self.repo_root,
                capture_output=True,
                timeout=30,
                check=False,
            )
        except Exception:
            pass  # Ignore errors during rollback attempt

        ticket.status = "rolled_back"
        ticket.last_error = f"rollback: {ticket.last_error or 'unknown'}"
        self.engine.queue.update(ticket)
