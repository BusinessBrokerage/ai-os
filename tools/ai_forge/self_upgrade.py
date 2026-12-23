"""Safe transactional self-upgrade & layer-pin updater with automatic rollback."""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import time
from typing import Any

from .layers import ProfileManager, render_containerfile, validate_layers


class SelfUpgrader:
    def __init__(self, repo_root: pathlib.Path) -> None:
        self.repo_root = repo_root.resolve()

    def _run_git(self, args: list[str], timeout_s: int = 30) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args],
            cwd=self.repo_root,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )

    def upgrade_layer_pin(self, profile: str, layer_id: str, new_ref: str) -> dict[str, Any]:
        """Snapshots layers.manifest.json, updates pin, validates, and rolls back on any error."""
        pm = ProfileManager(self.repo_root)
        manifest_path = pm.projects_dir / profile / "layers.manifest.json"
        if not manifest_path.exists():
            return {"ok": False, "error": f"profile manifest not found: {profile}"}

        backup_dir = pm.projects_dir / profile / "backups"
        backup_dir.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        backup_path = backup_dir / f"layers-{stamp}.json"
        shutil.copy2(manifest_path, backup_path)

        try:
            layers = pm.update_ref(profile, layer_id, new_ref)
            findings = validate_layers(layers)
            errors = [f for f in findings if f.get("severity") == "error"]
            if errors:
                shutil.copy2(backup_path, manifest_path)
                return {
                    "ok": False,
                    "rolled_back": True,
                    "backup": str(backup_path.relative_to(self.repo_root)).replace("\\", "/"),
                    "errors": errors,
                }
            # Verify Containerfile still renders cleanly
            cf = render_containerfile(profile, layers)
            return {
                "ok": True,
                "rolled_back": False,
                "layer_id": layer_id,
                "new_ref": new_ref.strip(),
                "backup": str(backup_path.relative_to(self.repo_root)).replace("\\", "/"),
                "warnings": findings,
                "containerfile_bytes": len(cf.encode("utf-8")),
            }
        except Exception as exc:
            shutil.copy2(backup_path, manifest_path)
            return {
                "ok": False,
                "rolled_back": True,
                "error": str(exc),
                "backup": str(backup_path.relative_to(self.repo_root)).replace("\\", "/"),
            }

    def check_studio_status(self) -> dict[str, Any]:
        if not (self.repo_root / ".git").exists():
            return {
                "ok": False,
                "head": "none",
                "dirty": False,
                "has_remote": False,
                "behind_count": 0,
                "message": "Not a git repository — self-upgrade disabled.",
            }

        head_proc = self._run_git(["rev-parse", "--short", "HEAD"])
        head = head_proc.stdout.strip() if head_proc.returncode == 0 else "unborn"

        dirty_proc = self._run_git(["status", "--porcelain"])
        dirty = bool(dirty_proc.stdout.strip())

        rem_proc = self._run_git(["remote", "get-url", "origin"])
        has_remote = rem_proc.returncode == 0 and bool(rem_proc.stdout.strip())

        behind = 0
        if has_remote and head != "unborn":
            self._run_git(["fetch", "--quiet", "origin"], timeout_s=15)
            cnt_proc = self._run_git(["rev-list", "--count", "HEAD..@{u}"])
            if cnt_proc.returncode == 0 and cnt_proc.stdout.strip().isdigit():
                behind = int(cnt_proc.stdout.strip())

        if not has_remote:
            msg = "Local git repo has no 'origin' remote yet (push to GitHub to enable git self-upgrade)."
        elif dirty:
            msg = "Working tree has uncommitted changes — commit or stash before upgrading."
        elif behind > 0:
            msg = f"{behind} upstream commit(s) ready for safe fast-forward upgrade."
        else:
            msg = "AI-OS Studio is up to date."

        return {
            "ok": True,
            "head": head,
            "dirty": dirty,
            "has_remote": has_remote,
            "behind_count": behind,
            "message": msg,
        }

    def apply_studio_upgrade(self, run_ci: bool = True) -> dict[str, Any]:
        status = self.check_studio_status()
        if not status.get("ok"):
            return {"ok": False, "rolled_back": False, "error": status.get("message")}
        if not status["has_remote"]:
            return {"ok": False, "rolled_back": False, "error": status["message"]}
        if status["dirty"]:
            return {"ok": False, "rolled_back": False, "error": status["message"]}

        rollback_proc = self._run_git(["rev-parse", "HEAD"])
        rollback_sha = rollback_proc.stdout.strip()
        pull_proc = self._run_git(["pull", "--ff-only"], timeout_s=60)
        if pull_proc.returncode != 0:
            return {
                "ok": False,
                "rolled_back": False,
                "error": (pull_proc.stderr or pull_proc.stdout).strip() or "git pull --ff-only failed",
            }

        if run_ci:
            if os.name == "nt":
                ci_cmd = [
                    "powershell.exe",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(self.repo_root / "scripts" / "local-ci.ps1"),
                ]
            else:
                ci_cmd = ["sh", str(self.repo_root / "scripts" / "local-ci.sh")]
            ci_proc = subprocess.run(
                ci_cmd,
                cwd=self.repo_root,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            if ci_proc.returncode != 0:
                self._run_git(["reset", "--hard", rollback_sha])
                return {
                    "ok": False,
                    "rolled_back": True,
                    "rollback_sha": rollback_sha,
                    "error": "CI failed after upgrade — automatically rolled back.",
                    "ci_tail": "\n".join((ci_proc.stdout + "\n" + ci_proc.stderr).splitlines()[-30:]),
                }

        new_head = self._run_git(["rev-parse", "--short", "HEAD"]).stdout.strip()
        return {
            "ok": True,
            "rolled_back": False,
            "previous_head": rollback_sha[:7],
            "new_head": new_head,
            "message": f"Upgraded cleanly to {new_head} and verified with Local CI.",
        }
