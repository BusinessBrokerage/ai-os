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
MAX_TASK_BYTES = 512
VALID_TIERS = ("tier0", "tier1", "tier2", "tier3")
COMPARISON_FIELDS = (
    "repo_root", "branch", "commit", "working_tree_clean", "worktree_fingerprint", "policy_hashes",
)


def _require_non_negative_int(value: Any, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{name} must be an integer")
    if value < 0:
        raise CTOError(f"{name} must be non-negative")
    return value


def _empty_metrics(status: str, scope: str) -> dict[str, Any]:
    return {
        "status": status,
        "total_entries": 0,
        "totals": {
            "input_tokens": 0,
            "output_tokens": 0,
            "cache_read_tokens": 0,
            "retries": 0,
            "verified_entries": 0,
        },
        "by_tier": {},
        "recent": [],
        "ci_status": "UNKNOWN",
        "approval_status": "UNKNOWN",
        "scope": scope,
    }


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
                has_table = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'checkpoints'"
                ).fetchone()
                if has_table is None:
                    return None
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

    def _prepare_db_file(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.db_path.is_symlink():
            raise CTOError("Checkpoint database must not be a symlink")
        try:
            fd = os.open(self.db_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)

    def create_from_state(self, note: str | None = None) -> dict[str, Any]:
        """Append a snapshot; carry earlier notes forward without revalidating them."""
        if note is not None and len(note.encode("utf-8")) > MAX_NOTE_BYTES:
            raise CTOError("Checkpoint note exceeds 256 KiB")
        project = self.cto.bootstrap().as_dict()
        self._prepare_db_file()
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
                has_table = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'checkpoints'"
                ).fetchone()
                if has_table is None:
                    return {
                        "status": "MISSING",
                        "total_checkpoints": 0,
                        "checkpoints": [],
                        "ci_status": "UNKNOWN",
                        "approval_status": "UNKNOWN",
                        "scope": scope,
                    }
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

    def record_metric(
        self,
        *,
        task: str,
        tier: str,
        input_tokens: int,
        output_tokens: int,
        cache_read_tokens: int = 0,
        retries: int = 0,
        verified: bool = False,
    ) -> dict[str, Any]:
        """Append one local token-budget accounting row into checkpoints.sqlite3."""
        if not isinstance(task, str):
            raise TypeError("task must be a string")
        cleaned_task = task.strip()
        if not cleaned_task:
            raise CTOError("task must not be empty")
        if len(cleaned_task.encode("utf-8")) > MAX_TASK_BYTES:
            raise CTOError("task exceeds 512 bytes")
        if not isinstance(tier, str):
            raise TypeError("tier must be a string")
        if tier not in VALID_TIERS:
            raise CTOError(f"tier must be one of {', '.join(VALID_TIERS)}")
        in_tok = _require_non_negative_int(input_tokens, "input_tokens")
        out_tok = _require_non_negative_int(output_tokens, "output_tokens")
        cache_tok = _require_non_negative_int(cache_read_tokens, "cache_read_tokens")
        retry_count = _require_non_negative_int(retries, "retries")
        if not isinstance(verified, bool):
            raise TypeError("verified must be a boolean")

        recorded_at = utc_now()
        self._prepare_db_file()
        try:
            conn = sqlite3.connect(self.db_path, timeout=10)
            with contextlib.closing(conn), conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS metrics ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    "recorded_at TEXT NOT NULL, "
                    "task TEXT NOT NULL, "
                    "tier TEXT NOT NULL, "
                    "input_tokens INTEGER NOT NULL, "
                    "output_tokens INTEGER NOT NULL, "
                    "cache_read_tokens INTEGER NOT NULL, "
                    "retries INTEGER NOT NULL, "
                    "verified INTEGER NOT NULL"
                    ")"
                )
                cursor = conn.execute(
                    "INSERT INTO metrics "
                    "(recorded_at, task, tier, input_tokens, output_tokens, cache_read_tokens, retries, verified) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (recorded_at, cleaned_task, tier, in_tok, out_tok, cache_tok, retry_count, int(verified)),
                )
                row_id = cursor.lastrowid
        except sqlite3.Error as exc:
            raise CTOError("Cannot save metrics database") from exc
        return {
            "id": row_id,
            "recorded_at": recorded_at,
            "task": cleaned_task,
            "tier": tier,
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "cache_read_tokens": cache_tok,
            "retries": retry_count,
            "verified": verified,
        }

    def metrics_summary(self, *, limit: int = 50) -> dict[str, Any]:
        """Summarize append-only local token-budget rows read-only."""
        if not isinstance(limit, int) or isinstance(limit, bool):
            raise TypeError("metrics limit must be an integer")
        if limit < 1 or limit > 500:
            raise CTOError("metrics limit must be between 1 and 500")
        scope = "Local SQLite token-budget metrics only; CI, runtime and approvals are not verified."
        if not self.db_path.exists():
            return _empty_metrics("MISSING", scope)
        if self.db_path.is_symlink():
            raise CTOError("Checkpoint database must not be a symlink")
        try:
            with contextlib.closing(
                sqlite3.connect(f"{self.db_path.as_uri()}?mode=ro", uri=True, timeout=5)
            ) as conn:
                has_table = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'metrics'"
                ).fetchone()
                if has_table is None:
                    return _empty_metrics("MISSING", scope)
                totals_row = conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0), "
                    "COALESCE(SUM(cache_read_tokens), 0), COALESCE(SUM(retries), 0), "
                    "COALESCE(SUM(verified), 0) FROM metrics"
                ).fetchone()
                total_entries = int(totals_row[0])
                if total_entries == 0:
                    return _empty_metrics("MISSING", scope)
                tier_rows = conn.execute(
                    "SELECT tier, COUNT(*), SUM(input_tokens), SUM(output_tokens), "
                    "SUM(cache_read_tokens), SUM(retries), SUM(verified) "
                    "FROM metrics GROUP BY tier ORDER BY tier"
                ).fetchall()
                recent_rows = conn.execute(
                    "SELECT id, recorded_at, task, tier, input_tokens, output_tokens, "
                    "cache_read_tokens, retries, verified "
                    "FROM metrics ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        except sqlite3.Error as exc:
            raise CTOError("Cannot read metrics database") from exc
        by_tier = {
            row[0]: {
                "entries": int(row[1]),
                "input_tokens": int(row[2]),
                "output_tokens": int(row[3]),
                "cache_read_tokens": int(row[4]),
                "retries": int(row[5]),
                "verified_entries": int(row[6]),
            }
            for row in tier_rows
        }
        recent = [
            {
                "id": int(row[0]),
                "recorded_at": row[1],
                "task": row[2],
                "tier": row[3],
                "input_tokens": int(row[4]),
                "output_tokens": int(row[5]),
                "cache_read_tokens": int(row[6]),
                "retries": int(row[7]),
                "verified": bool(row[8]),
            }
            for row in recent_rows
        ]
        return {
            "status": "PRESENT",
            "total_entries": total_entries,
            "totals": {
                "input_tokens": int(totals_row[1]),
                "output_tokens": int(totals_row[2]),
                "cache_read_tokens": int(totals_row[3]),
                "retries": int(totals_row[4]),
                "verified_entries": int(totals_row[5]),
            },
            "by_tier": by_tier,
            "recent": recent,
            "ci_status": "UNKNOWN",
            "approval_status": "UNKNOWN",
            "scope": scope,
        }

    def cached_brief(
        self,
        objective: str,
        *,
        show_note: bool = False,
        state: ProjectState | None = None,
    ) -> dict[str, Any]:
        """Return a task briefing backed by a fingerprinted local SQLite evidence cache."""
        if not isinstance(objective, str):
            raise TypeError("objective must be a string")
        cleaned = objective.strip()
        if not cleaned:
            raise CTOError("objective must not be empty")
        if len(cleaned.encode("utf-8")) > MAX_TASK_BYTES:
            raise CTOError("objective exceeds 512 bytes")

        live = state or self.cto.bootstrap()
        project = live.as_dict()
        policy_digest = hashlib.sha256(
            json.dumps(project["policy_hashes"], sort_keys=True).encode("utf-8")
        ).hexdigest()
        objective_hash = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()
        key = (
            project["repo_root"],
            project["branch"],
            project["commit"],
            project["worktree_fingerprint"],
            policy_digest,
            objective_hash,
        )

        cached = self._read_evidence_index(key)
        if cached is not None:
            cached["cache_hit"] = True
            cached["checkpoint"] = self.verify(show_note=show_note, state=live)
            return cached

        brief = self.cto.task_briefing(cleaned, state=live)
        self._write_evidence_index(key, brief)
        brief["cache_hit"] = False
        brief["checkpoint"] = self.verify(show_note=show_note, state=live)
        return brief

    def _read_evidence_index(self, key: tuple[str, ...]) -> dict[str, Any] | None:
        if not self.db_path.exists():
            return None
        if self.db_path.is_symlink():
            raise CTOError("Checkpoint database must not be a symlink")
        try:
            with contextlib.closing(
                sqlite3.connect(f"{self.db_path.as_uri()}?mode=ro", uri=True, timeout=5)
            ) as conn:
                has_table = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'evidence_index'"
                ).fetchone()
                if has_table is None:
                    return None
                row = conn.execute(
                    "SELECT payload FROM evidence_index WHERE "
                    "repo_root = ? AND branch = ? AND commit_sha = ? AND "
                    "worktree_fingerprint = ? AND policy_digest = ? AND objective_hash = ?",
                    key,
                ).fetchone()
        except sqlite3.Error as exc:
            raise CTOError("Cannot read evidence index") from exc
        if row is None:
            return None
        try:
            data = json.loads(row[0])
        except (TypeError, json.JSONDecodeError) as exc:
            raise CTOError("Evidence index entry is not valid JSON") from exc
        return data if isinstance(data, dict) else None

    def _write_evidence_index(self, key: tuple[str, ...], brief: dict[str, Any]) -> None:
        self._prepare_db_file()
        payload = json.dumps(brief, ensure_ascii=False, sort_keys=True)
        try:
            conn = sqlite3.connect(self.db_path, timeout=10)
            with contextlib.closing(conn), conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS evidence_index ("
                    "repo_root TEXT NOT NULL, "
                    "branch TEXT NOT NULL, "
                    "commit_sha TEXT NOT NULL, "
                    "worktree_fingerprint TEXT NOT NULL, "
                    "policy_digest TEXT NOT NULL, "
                    "objective_hash TEXT NOT NULL, "
                    "recorded_at TEXT NOT NULL, "
                    "payload TEXT NOT NULL, "
                    "PRIMARY KEY (repo_root, branch, commit_sha, worktree_fingerprint, policy_digest, objective_hash)"
                    ")"
                )
                conn.execute(
                    "INSERT OR REPLACE INTO evidence_index "
                    "(repo_root, branch, commit_sha, worktree_fingerprint, policy_digest, objective_hash, recorded_at, payload) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (*key, utc_now(), payload),
                )
        except sqlite3.Error as exc:
            raise CTOError("Cannot write evidence index") from exc
