"""Append-only local checkpoints and scoped staleness checks."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
from typing import Any

from ..backends import state_dir
from .core import CTO, CTOError, ProjectState, utc_now

MAX_NOTE_BYTES = 256 * 1024
COMPARISON_FIELDS = (
    "repo_root", "branch", "commit", "working_tree_clean", "worktree_fingerprint", "policy_hashes",
)


class CheckpointManager:
    """Keep local snapshots without treating notes as approvals or verified facts."""

    def __init__(self, cto: CTO) -> None:
        self.cto = cto
        root_key = os.path.normcase(str(cto.repo_root))
        project_id = hashlib.sha256(os.fsencode(root_key)).hexdigest()[:24]
        self.db_path = state_dir().resolve() / "cto" / project_id / "checkpoints.sqlite3"

    @staticmethod
    def _decode(payload: str) -> dict[str, Any]:
        try:
            data = json.loads(payload)
        except (TypeError, json.JSONDecodeError) as exc:
            raise CTOError("Checkpoint is not valid JSON") from exc
        if not isinstance(data, dict) or data.get("version") != 2:
            raise CTOError("Unsupported checkpoint format")
        project = data.get("project")
        if not isinstance(project, dict) or any(key not in project for key in COMPARISON_FIELDS):
            raise CTOError("Checkpoint is missing project evidence")
        handoff = data.get("handoff")
        if handoff is not None and (
            not isinstance(handoff, dict)
            or not isinstance(handoff.get("text"), str)
            or not isinstance(handoff.get("basis"), dict)
        ):
            raise CTOError("Checkpoint handoff is invalid")
        return data

    def _read_latest(self) -> dict[str, Any] | None:
        if not self.db_path.exists():
            return None
        if self.db_path.is_symlink():
            raise CTOError("Checkpoint database must not be a symlink")
        try:
            with contextlib.closing(
                sqlite3.connect(f"{self.db_path.as_uri()}?mode=ro", uri=True, timeout=5)
            ) as conn:
                row = conn.execute(
                    "SELECT id, payload FROM checkpoints ORDER BY id DESC LIMIT 1"
                ).fetchone()
        except sqlite3.Error as exc:
            raise CTOError("Cannot read checkpoint database") from exc
        if row is None:
            return None
        data = self._decode(row[1])
        data["id"] = row[0]
        return data

    def create_from_state(self, note: str | None = None) -> dict[str, Any]:
        """Append a snapshot; carry earlier notes forward without revalidating them."""
        if note is not None and len(note.encode("utf-8")) > MAX_NOTE_BYTES:
            raise CTOError("Checkpoint note exceeds 256 KiB")
        project = self.cto.bootstrap().as_dict()
        self.db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.db_path.is_symlink():
            raise CTOError("Checkpoint database must not be a symlink")
        try:
            fd = os.open(self.db_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        try:
            conn = sqlite3.connect(self.db_path, timeout=10)
            with contextlib.closing(conn), conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS checkpoints "
                    "(id INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL)"
                )
                previous = conn.execute(
                    "SELECT payload FROM checkpoints ORDER BY id DESC LIMIT 1"
                ).fetchone()
                handoff = self._decode(previous[0]).get("handoff") if previous else None
                if note is not None:
                    handoff = {
                        "text": note,
                        "trust": "USER_SUPPLIED_UNVERIFIED",
                        "recorded_at": utc_now(),
                        "basis": {key: project[key] for key in COMPARISON_FIELDS},
                    }
                snapshot = {"version": 2, "project": project, "handoff": handoff}
                cursor = conn.execute(
                    "INSERT INTO checkpoints (payload) VALUES (?)",
                    (json.dumps(snapshot, ensure_ascii=False, sort_keys=True),),
                )
                checkpoint_id = cursor.lastrowid
        except sqlite3.Error as exc:
            raise CTOError("Cannot save checkpoint database") from exc
        return {
            "id": checkpoint_id,
            "commit": project["commit"],
            "branch": project["branch"],
            "observed_at": project["observed_at"],
            "handoff_present": handoff is not None,
        }

    def verify(
        self, *, show_note: bool = False, state: ProjectState | None = None
    ) -> dict[str, Any]:
        """Compare Git and policy evidence only; never certify CI or approvals."""
        stored = self._read_latest()
        if stored is None:
            return {
                "status": "MISSING",
                "scope": "No checkpoint has been created.",
                "ci_status": "UNKNOWN",
                "approval_status": "UNKNOWN",
            }
        live = (state or self.cto.bootstrap()).as_dict()
        old = stored["project"]
        stale = [field for field in COMPARISON_FIELDS if old[field] != live[field]]
        result: dict[str, Any] = {
            "status": "STALE" if stale else "CURRENT",
            "checkpoint_id": stored["id"],
            "stale_fields": stale,
            "stored_branch": old["branch"],
            "stored_commit": old["commit"],
            "live_branch": live["branch"],
            "live_commit": live["commit"],
            "observed_at": live["observed_at"],
            "ci_status": "UNKNOWN",
            "approval_status": "UNKNOWN",
            "scope": "Local Git and policy comparison only; CI, runtime and approvals are not verified.",
        }
        note = stored.get("handoff")
        if note is not None:
            note_stale = any(note["basis"].get(key) != live[key] for key in COMPARISON_FIELDS)
            result["handoff"] = {
                "trust": "USER_SUPPLIED_UNVERIFIED",
                "context": "CHANGED_SINCE_IMPORT" if note_stale else "UNCHANGED_SINCE_IMPORT",
                "recorded_at": note.get("recorded_at"),
            }
            if show_note:
                result["handoff"]["text"] = note["text"]
        else:
            result["handoff"] = None
        return result

    def history(self, *, limit: int = 20, show_note: bool = False) -> dict[str, Any]:
        """List retained append-only checkpoint records; notes require explicit opt-in."""
        if not isinstance(limit, int) or isinstance(limit, bool):
            raise TypeError("history limit must be an integer")
        if limit < 1 or limit > 500:
            raise CTOError("history limit must be between 1 and 500")
        scope = "Local SQLite checkpoint history only; CI, runtime and approvals are not verified."
        if not self.db_path.exists():
            return {
                "status": "MISSING",
                "total_checkpoints": 0,
                "checkpoints": [],
                "ci_status": "UNKNOWN",
                "approval_status": "UNKNOWN",
                "scope": scope,
            }
        if self.db_path.is_symlink():
            raise CTOError("Checkpoint database must not be a symlink")
        try:
            with contextlib.closing(
                sqlite3.connect(f"{self.db_path.as_uri()}?mode=ro", uri=True, timeout=5)
            ) as conn:
                total = int(conn.execute("SELECT COUNT(*) FROM checkpoints").fetchone()[0])
                rows = conn.execute(
                    "SELECT id, payload FROM checkpoints ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        except sqlite3.Error as exc:
            raise CTOError("Cannot read checkpoint database") from exc
        items = [self._summarize_row(row_id, payload, show_note=show_note) for row_id, payload in rows]
        return {
            "status": "PRESENT" if items else "MISSING",
            "total_checkpoints": total,
            "checkpoints": items,
            "ci_status": "UNKNOWN",
            "approval_status": "UNKNOWN",
            "scope": scope,
        }

    def _summarize_row(self, row_id: int, payload: str, *, show_note: bool) -> dict[str, Any]:
        data = self._decode(payload)
        project = data["project"]
        handoff = data.get("handoff")
        summary: dict[str, Any] = {
            "id": row_id,
            "branch": project["branch"],
            "commit": project["commit"],
            "working_tree_clean": project["working_tree_clean"],
            "observed_at": project.get("observed_at"),
            "handoff_present": handoff is not None,
            "handoff_trust": "USER_SUPPLIED_UNVERIFIED" if handoff is not None else None,
            "handoff_recorded_at": handoff.get("recorded_at") if handoff is not None else None,
        }
        if show_note and handoff is not None:
            summary["handoff_text"] = handoff["text"]
        return summary

    def export(self, *, include_note: bool = False) -> dict[str, Any]:
        """Return a reviewable package; arbitrary note text requires explicit opt-in."""
        report = self.verify(show_note=include_note)
        if report["status"] == "MISSING":
            raise CTOError("No checkpoint to export")
        return {
            "format": "aios-cto-handoff-v1",
            "warning": "Review for sensitive data before sharing; content is not automatically redacted.",
            "checkpoint": report,
        }
