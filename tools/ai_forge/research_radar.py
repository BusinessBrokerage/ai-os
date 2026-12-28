"""Recurring upstream research & update radar (0-token metadata scan + on-demand local AI distill)."""

from __future__ import annotations

import contextlib
import json
import pathlib
import sqlite3
import time
import urllib.error
import urllib.request
from typing import Any

from .egress import ContextProvider, NoRedirect, query_daemon, require_discovery_consent
from .layers import LayerSpec
from .policy import TIER1_MAX_PROMPT_TOKENS


class ResearchRadar:
    def __init__(
        self,
        repo_root: pathlib.Path,
        db_path: pathlib.Path | None = None,
        api_base: str = "https://api.github.com",
        *,
        context_provider: ContextProvider = query_daemon,
    ) -> None:
        self.repo_root = repo_root.resolve()
        self.db_path = db_path or (self.repo_root / "tools" / "ai_forge" / "state" / "research.db")
        self.api_base = api_base.rstrip("/")
        self.research_dir = self.repo_root / "docs" / "research"
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._context_provider = context_provider
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        self._init_schema()

    def _connect(self):
        return contextlib.closing(sqlite3.connect(self.db_path))

    def _init_schema(self) -> None:
        with self._connect() as conn:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS radar_state (
                        layer_id TEXT PRIMARY KEY,
                        upstream_repo TEXT NOT NULL,
                        pinned_ref TEXT NOT NULL,
                        latest_ref TEXT NOT NULL,
                        latest_notes TEXT NOT NULL,
                        etag TEXT NOT NULL,
                        status TEXT NOT NULL,
                        checked_at REAL NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS radar_meta (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    "INSERT OR IGNORE INTO radar_meta(key, value) VALUES ('interval_hours', '24')"
                )

    def get_meta(self) -> dict[str, Any]:
        with self._connect() as conn:
            rows = dict(conn.execute("SELECT key, value FROM radar_meta").fetchall())
        last_scan = float(rows.get("last_scan_ts", "0") or 0.0)
        interval_hours = float(rows.get("interval_hours", "24") or 24.0)
        due = (time.time() - last_scan) >= interval_hours * 3600.0 if last_scan > 0 else True
        return {
            "last_scan_ts": last_scan,
            "interval_hours": interval_hours,
            "scan_due": due,
        }

    def list_state(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT layer_id, upstream_repo, pinned_ref, latest_ref, latest_notes, etag, status, checked_at
                FROM radar_state ORDER BY layer_id
                """
            ).fetchall()
        return [
            {
                "layer_id": r[0],
                "upstream_repo": r[1],
                "pinned_ref": r[2],
                "latest_ref": r[3],
                "latest_notes": r[4],
                "etag": r[5],
                "status": r[6],
                "checked_at": r[7],
            }
            for r in rows
        ]

    def _fetch_json(
        self, url: str, etag: str = "", timeout_s: int = 8
    ) -> tuple[int, Any, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "AI-OS-Studio/1.0",
        }
        if etag:
            headers["If-None-Match"] = etag
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            require_discovery_consent(self._context_provider)
            with self._opener.open(req, timeout=timeout_s) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return resp.status, data, resp.headers.get("ETag", "")
        except urllib.error.HTTPError as exc:
            exc.close()
            if exc.code == 304:
                return 304, None, etag
            return exc.code, None, ""
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
            return 0, None, ""

    def scan_layers(self, layers: list[LayerSpec], timeout_s: int = 8) -> list[dict[str, Any]]:
        """Polls upstream GitHub release/commit metadata using ETag caching (0 AI tokens)."""
        existing = {row["layer_id"]: row for row in self.list_state()}
        now = time.time()
        results: list[dict[str, Any]] = []

        with self._connect() as conn:
            with conn:
                for layer in layers:
                    if not layer.upstream_repo or "/" not in layer.upstream_repo:
                        continue
                    prev = existing.get(layer.id, {})
                    prev_etag = prev.get("etag", "")
                    rel_url = f"{self.api_base}/repos/{layer.upstream_repo}/releases/latest"
                    code, data, new_etag = self._fetch_json(rel_url, etag=prev_etag, timeout_s=timeout_s)

                    latest_ref = prev.get("latest_ref", "")
                    latest_notes = prev.get("latest_notes", "")
                    status = "UNREACHABLE"

                    if code == 304 and prev:
                        latest_ref = prev.get("latest_ref", "")
                        latest_notes = prev.get("latest_notes", "")
                        status = "UP_TO_DATE" if latest_ref == layer.ref else "UPDATE_AVAILABLE"
                        new_etag = prev_etag
                    elif code == 200 and isinstance(data, dict):
                        latest_ref = str(data.get("tag_name") or data.get("name") or "").strip()
                        latest_notes = str(data.get("body") or "")[:2000]
                        status = "UP_TO_DATE" if latest_ref == layer.ref else "UPDATE_AVAILABLE"
                    else:
                        # Fallback to latest commit metadata
                        com_url = f"{self.api_base}/repos/{layer.upstream_repo}/commits?per_page=1"
                        c_code, c_data, c_etag = self._fetch_json(com_url, timeout_s=timeout_s)
                        if c_code == 200 and isinstance(c_data, list) and c_data:
                            head = c_data[0]
                            sha = str(head.get("sha", ""))[:10]
                            msg = str((head.get("commit") or {}).get("message", ""))[:1200]
                            latest_ref = sha
                            latest_notes = msg
                            new_etag = c_etag
                            status = "UP_TO_DATE" if sha and layer.ref.startswith(sha) else "UPDATE_AVAILABLE"
                        else:
                            status = "UNREACHABLE"

                    conn.execute(
                        """
                        INSERT INTO radar_state (
                            layer_id, upstream_repo, pinned_ref, latest_ref, latest_notes,
                            etag, status, checked_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(layer_id) DO UPDATE SET
                            upstream_repo=excluded.upstream_repo,
                            pinned_ref=excluded.pinned_ref,
                            latest_ref=excluded.latest_ref,
                            latest_notes=excluded.latest_notes,
                            etag=excluded.etag,
                            status=excluded.status,
                            checked_at=excluded.checked_at
                        """,
                        (
                            layer.id,
                            layer.upstream_repo,
                            layer.ref,
                            latest_ref,
                            latest_notes,
                            new_etag,
                            status,
                            now,
                        ),
                    )
                    results.append(
                        {
                            "layer_id": layer.id,
                            "upstream_repo": layer.upstream_repo,
                            "pinned_ref": layer.ref,
                            "latest_ref": latest_ref,
                            "status": status,
                            "checked_at": now,
                        }
                    )

                conn.execute(
                    "INSERT OR REPLACE INTO radar_meta(key, value) VALUES ('last_scan_ts', ?)",
                    (str(now),),
                )
        return results

    def prioritize_updates(self, layers: list[LayerSpec]) -> list[dict[str, Any]]:
        """Ranks UPDATE_AVAILABLE layers by production vs lab_warning risk for planning visibility."""
        state_by_id = {row["layer_id"]: row for row in self.list_state()}
        candidates: list[tuple[tuple[int, int, str], dict[str, Any]]] = []
        for layer in layers:
            st = state_by_id.get(layer.id)
            if not st or st.get("status") != "UPDATE_AVAILABLE":
                continue
            haystack = f"{layer.id} {layer.name} {layer.repo_url}".lower()
            is_lab = layer.risk_level == "lab_warning" or any(
                tok in haystack for tok in ("cache_ext", "gpu_ext")
            )
            if is_lab:
                risk_group = 2
                priority_tier = "lab_hold"
                recommended_action = "HOLD_LAB_ONLY"
            elif layer.enabled:
                risk_group = 0
                priority_tier = "high"
                recommended_action = "DISTILL_AND_REVIEW"
            else:
                risk_group = 1
                priority_tier = "medium"
                recommended_action = "DISTILL_OPTIONAL"

            sort_key = (risk_group, 0 if layer.enabled else 1, layer.id)
            entry = {
                "layer_id": layer.id,
                "name": layer.name,
                "category": layer.category,
                "risk_level": "lab_warning" if is_lab else layer.risk_level,
                "enabled": layer.enabled,
                "pinned_ref": layer.ref,
                "latest_ref": st.get("latest_ref", ""),
                "priority_tier": priority_tier,
                "recommended_action": recommended_action,
                "checked_at": st.get("checked_at", 0.0),
            }
            candidates.append((sort_key, entry))

        candidates.sort(key=lambda pair: pair[0])
        ranked: list[dict[str, Any]] = []
        for rank, (_, entry) in enumerate(candidates, start=1):
            entry["priority_rank"] = rank
            ranked.append(entry)
        return ranked

    def list_packets(self) -> list[dict[str, Any]]:
        if not self.research_dir.exists():
            return []
        packets = []
        for path in sorted(self.research_dir.glob("*.md"), reverse=True):
            if path.name == "source-packet-template.md":
                continue
            packets.append(
                {
                    "name": path.name,
                    "path": str(path.relative_to(self.repo_root)).replace("\\", "/"),
                    "size_bytes": path.stat().st_size,
                    "preview": path.read_text(encoding="utf-8")[:600],
                }
            )
        return packets

    def distill_update(
        self,
        layer: LayerSpec,
        latest_ref: str,
        release_notes: str,
        backend: Any,
    ) -> dict[str, Any]:
        """On-demand local AI distillation writing a 5-point Source Packet to docs/research/."""
        healthy, detail = backend.health_check()
        if not healthy:
            return {"ok": False, "status": "backend_offline", "error": detail}

        max_notes_chars = TIER1_MAX_PROMPT_TOKENS * 2
        trimmed_notes = (release_notes or "(no release notes provided)")[:max_notes_chars]
        prompt = (
            f"Distill this upstream update for AI-OS layer `{layer.id}` into a concise "
            f"5-point Source Packet (Markdown):\n"
            f"- Upstream Repo: {layer.upstream_repo}\n"
            f"- Pinned Ref: {layer.ref}\n"
            f"- Candidate Latest Ref: {latest_ref}\n\n"
            f"Release Notes / Commit Summary:\n```\n{trimmed_notes}\n```\n\n"
            "Required headings: Upstream Status, Maintenance Pulse, Physics Budget Impact, "
            "Failure Mode & Rollback, Verdict (ADOPT / LAB_ONLY / HOLD)."
        )
        res = backend.generate(prompt)
        if not res.ok:
            return {"ok": False, "status": "failed", "error": res.error}

        date_str = time.strftime("%Y-%m-%d", time.gmtime())
        out_path = self.research_dir / f"{date_str}-{layer.id}.md"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        packet = (
            f"# Research Packet — {layer.id} ({latest_ref})\n\n"
            f"- **Upstream:** `{layer.upstream_repo}`\n"
            f"- **Pinned Ref:** `{layer.ref}` → **Latest:** `{latest_ref}`\n"
            f"- **Distilled By Local Model:** `{res.model}`\n"
            f"- **Generated (UTC):** {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n\n"
            f"{res.content.strip()}\n"
        )
        out_path.write_text(packet, encoding="utf-8")
        return {
            "ok": True,
            "status": "distilled",
            "packet_path": str(out_path.relative_to(self.repo_root)).replace("\\", "/"),
            "model": res.model,
        }

    def render_scheduler_script(self, platform_name: str = "windows") -> str:
        repo = str(self.repo_root)
        if platform_name == "linux":
            return (
                "# Optional Linux systemd daily timer (silent 0-token upstream scan)\n"
                "[Unit]\nDescription=AI-OS Studio Upstream Research Scan\n\n"
                "[Service]\nType=oneshot\n"
                f"WorkingDirectory={repo}\n"
                "ExecStart=/usr/bin/python3 tools/ai-forge.py health\n\n"
                "# Save matching .timer with OnCalendar=daily and Persistent=true.\n"
            )
        return (
            "# Optional Windows Scheduled Task (silent daily 0-token check)\n"
            f"$action = New-ScheduledTaskAction -Execute 'python' -Argument '\"{repo}\\tools\\ai-forge.py\" list' -WorkingDirectory '{repo}'\n"
            "$trigger = New-ScheduledTaskTrigger -Daily -At 9am\n"
            "Register-ScheduledTask -TaskName 'AI-OS Studio Research Check' -Action $action -Trigger $trigger -Description 'Daily 0-token AI-OS check'\n"
        )
