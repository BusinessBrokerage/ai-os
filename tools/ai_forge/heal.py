#!/usr/bin/env python
"""AI-OS Heal Engine - VRAM watchdog, taint guard, ticket retry, and service restart."""

from __future__ import annotations

import json
import os
import pathlib
import threading
import time
import urllib.request
from typing import Any

from .backends import state_dir
from .engine import ForgeEngine

_HEAL_LOG_LOCK = threading.Lock()
_HEAL_LOG_NAME = "heal.log"
_DEFAULT_VRAM_CAP_MB = 5300
_DEFAULT_HARDWARE_JSON = "/run/ai-os/hardware.json"
_GPU_UNLOAD_URL = "http://127.0.0.1:8080/models/unload"


class HealEngine:
    """Monitors and heals AI-OS system health issues."""

    def __init__(self, repo_root: pathlib.Path) -> None:
        self.repo_root = repo_root.resolve()
        self.engine = ForgeEngine(repo_root)

    def heal_log_path(self) -> pathlib.Path:
        """Path of the append-only heal watchdog JSONL log."""
        return state_dir() / _HEAL_LOG_NAME

    def _log_cycle(self, result: dict[str, Any]) -> None:
        """Append one watchdog cycle record (checks passed / actions / errors)."""
        record = {
            "ts": result["timestamp"],
            "actions": result["actions"],
            "checks": result["checks"],
            "errors": result["errors"],
        }
        line = json.dumps(record, separators=(",", ":"))
        path = self.heal_log_path()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with _HEAL_LOG_LOCK:
                with open(path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
        except OSError:
            # Logging must never break healing itself.
            pass

    def heal_cycle(self) -> dict[str, Any]:
        """Run one healing cycle.

        Every check is isolated so a failing sensor/platform probe is recorded as
        an explicit error (and logged) while the remaining checks still run.
        """
        actions: list[dict[str, str]] = []
        checks: dict[str, dict[str, Any]] = {}
        errors: list[dict[str, str]] = []

        ordered_checks = (
            ("vram", self._check_vram),
            ("taint", self._check_taint),
            ("failed_tickets", self._check_failed_tickets),
            ("services", self._check_services),
        )
        for name, check in ordered_checks:
            try:
                action = check()
            except Exception as exc:  # noqa: BLE001
                detail = str(exc) or exc.__class__.__name__
                errors.append({"check": name, "error": detail})
                checks[name] = {"status": "error", "error": detail}
                continue
            if action:
                actions.append(action)
                checks[name] = {
                    "status": "action",
                    "action": action.get("action", ""),
                    "detail": action.get("detail", ""),
                }
            else:
                checks[name] = {"status": "ok"}

        result: dict[str, Any] = {
            "actions": actions,
            "checks": checks,
            "errors": errors,
            "timestamp": time.time(),
        }
        self._log_cycle(result)
        return result

    def _vram_cap_mb(self) -> int:
        """Resolve the VRAM cap from hardware.json (external 4,800 / internal 5,300 default)."""
        hw_path = pathlib.Path(
            os.environ.get("AIOS_HARDWARE_JSON", _DEFAULT_HARDWARE_JSON)
        )
        try:
            if hw_path.exists():
                data = json.loads(hw_path.read_text(encoding="utf-8"))
                cap = int(data.get("vram_cap_mb", 0))
                if cap > 0:
                    return cap
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            pass
        return _DEFAULT_VRAM_CAP_MB

    def _read_vram_used_mb(self) -> int:
        """Measure current GPU VRAM usage via nvidia-smi; fail closed if unavailable."""
        import shutil
        import subprocess

        nvsmi = shutil.which("nvidia-smi")
        if not nvsmi:
            raise RuntimeError(
                "nvidia-smi not found; VRAM usage cannot be measured on this host"
            )
        try:
            proc = subprocess.run(
                [
                    nvsmi,
                    "--query-gpu=memory.used",
                    "--format=csv,noheader,nounits",
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise RuntimeError(f"nvidia-smi VRAM probe failed: {exc}") from exc
        if proc.returncode != 0:
            msg = (proc.stderr or proc.stdout).strip().splitlines()
            detail = msg[0] if msg else "no stderr"
            raise RuntimeError(f"nvidia-smi exit {proc.returncode}: {detail}")
        values: list[int] = []
        for line in proc.stdout.splitlines():
            token = line.strip().split(",")[0].strip()
            if not token:
                continue
            try:
                values.append(int(float(token)))
            except ValueError as exc:
                raise RuntimeError(
                    f"unparseable nvidia-smi memory.used output: {line.strip()!r}"
                ) from exc
        if not values:
            raise RuntimeError("nvidia-smi returned no GPUs")
        return max(values)

    def _post_models_unload(self) -> tuple[bool, str]:
        """POST /models/unload to the GPU router with the 500 ms safe-yield budget."""
        url = os.environ.get("AIOS_GPU_UNLOAD_URL", _GPU_UNLOAD_URL)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(url, data=b"", method="POST")
        try:
            with opener.open(req, timeout=0.5) as resp:
                if 200 <= resp.status < 300:
                    return True, f"POST {url} -> HTTP {resp.status}"
                return False, f"POST {url} -> HTTP {resp.status}"
        except Exception as exc:  # noqa: BLE001
            return False, f"POST {url} failed: {exc}"

    def _yield_vram(self, used_mb: int, cap_mb: int) -> dict[str, str]:
        """Unload GPU models over the VRAM cap; fall back to stopping the GPU router."""
        import subprocess

        unloaded, unload_detail = self._post_models_unload()
        if unloaded:
            return {
                "action": "vram_yield",
                "detail": (
                    f"VRAM {used_mb}MB exceeds {cap_mb}MB cap - {unload_detail}"
                ),
            }
        try:
            proc = subprocess.run(
                ["systemctl", "stop", "ai-gpu-router.service"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if proc.returncode == 0:
                return {
                    "action": "vram_yield",
                    "detail": (
                        f"VRAM {used_mb}MB exceeds {cap_mb}MB cap - {unload_detail}; "
                        "systemctl stop ai-gpu-router.service succeeded"
                    ),
                }
            sys_detail = (proc.stderr or proc.stdout).strip() or f"exit {proc.returncode}"
        except FileNotFoundError:
            sys_detail = "systemctl unavailable"
        except (subprocess.TimeoutExpired, OSError) as exc:
            sys_detail = str(exc)
        raise RuntimeError(
            f"VRAM {used_mb}MB exceeds {cap_mb}MB cap and yield failed: "
            f"{unload_detail}; systemctl stop ai-gpu-router.service: {sys_detail}"
        )

    def _check_vram(self) -> dict[str, str] | None:
        """Check VRAM usage against the hardware cap and yield if exceeded."""
        used_mb = self._read_vram_used_mb()
        cap_mb = self._vram_cap_mb()
        if used_mb > cap_mb:
            return self._yield_vram(used_mb, cap_mb)
        return None

    def _check_taint(self) -> dict[str, str] | None:
        """Check taint gate - if 3 strikes, require human reset.

        The Rust daemon owns the authoritative taint mask (IntentGate); Python
        surfaces repeated escalated tickets from the ledger as the local proxy.
        """
        ledger = self.engine.ledger
        summary = ledger.summary()

        if summary.get("escalated", 0) >= 3:
            return {
                "action": "taint_strike_lock",
                "detail": f"{summary['escalated']} escalated tickets - 3-strike lock active, human reset required",
            }
        return None

    def _check_failed_tickets(self) -> dict[str, str] | None:
        """Check for failed tickets and retry or lock."""
        tickets = self.engine.queue.list_tickets()
        failed = [t for t in tickets if t.status == "failed"]

        if failed:
            for ticket in failed:
                if ticket.attempts >= ticket.max_attempts:
                    ticket.status = "escalated"
                    ticket.last_error = "max attempts exceeded - locked"
                    self.engine.queue.update(ticket)
                else:
                    ticket.status = "pending"
                    ticket.attempts += 1
                    self.engine.queue.update(ticket)
                    return {
                        "action": "ticket_retry",
                        "detail": f"Retrying {ticket.id} (attempt {ticket.attempts}/{ticket.max_attempts})",
                    }
        return None

    def _check_services(self) -> dict[str, str] | None:
        """Check service health - restart crashed daemons."""
        import subprocess

        # Invariant: Service crash -> auto-restart ai-osd, ai-gpu-router, ai-voice
        services = ["ai-osd", "ai-gpu-router", "ai-voice"]
        
        # Also include ai-hw-probe as per original logic for completeness if needed
        services.extend(["ai-hw-probe"])

        last_probe_error = ""
        for svc in services:
            try:
                result = subprocess.run(
                    ["systemctl", "is-active", svc],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if result.returncode != 0:
                    # Try to restart
                    restart_result = subprocess.run(
                        ["systemctl", "restart", svc],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                    )
                    if restart_result.returncode == 0:
                        return {
                            "action": "service_restart",
                            "detail": f"Restarted {svc} service successfully",
                        }
                    return {
                        "action": "service_failed",
                        "detail": f"Failed to restart {svc}: {restart_result.stderr.strip()}",
                    }
            except FileNotFoundError as exc:
                raise RuntimeError(f"systemctl unavailable: {exc}") from exc
            except (subprocess.TimeoutExpired, OSError) as exc:
                last_probe_error = str(exc)
                continue

        if last_probe_error:
            raise RuntimeError(f"service probe failed: {last_probe_error}")

        return None
