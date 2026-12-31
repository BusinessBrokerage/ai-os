"""Unit and loopback integration tests for tools/studio_mcp.py."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sys
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

import studio_mcp  # noqa: E402


class _MockStudioHandler(BaseHTTPRequestHandler):
    oversize_status = False

    def log_message(self, fmt, *args):
        _ = (self.address_string(), fmt % args)

    def _send_json(self, code: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/api/mcp/status":
            if self.oversize_status:
                self._send_json(200, {"model": "x" * (studio_mcp.MAX_NAVIGATION_BYTES + 1)})
                return
            self._send_json(200, {"schema_version": 1, "dispatch_authorized": False,
                "model": "qwen3.5-4b", "health": {"healthy": True, "detail": "ok", "private": "do-not-return"},
                "counts": {"passed": 1, "pending": 1}, "sprint": {"running": False, "stage": "idle", "summary": "ready",
                    "current_ticket_id": None, "completed_count": 1, "total_count": 2, "private": "do-not-return"},
                "secret_token": "do-not-return"})
            return
        if self.path == "/api/state":
            self._send_json(
                200,
                {
                    "model": "qwen3.5-4b",
                    "health": {"healthy": True, "detail": "ok"},
                    "tickets": [
                        {"id": "T-1", "title": "Passed task", "tier": "T1", "status": "passed", "attempts": 1},
                        {
                            "id": "T-2",
                            "title": "Open task",
                            "tier": "T2",
                            "status": "pending",
                            "attempts": 0,
                            "goal": "verify mcp",
                        },
                    ],
                },
            )
            return
        if self.path == "/api/sprint/live":
            self._send_json(
                200,
                {
                    "running": False,
                    "stage": "idle",
                    "summary": "ready",
                    "current_ticket_id": None,
                    "completed_count": 1,
                    "total_count": 2,
                },
            )
            return
        if self.path == "/api/git/status":
            self._send_json(
                200,
                {
                    "branch": "feat/unify-ai-os-v3",
                    "dirty": False,
                    "ahead": 0,
                    "behind": 0,
                    "head": "93bd4ed",
                    "last_commit": "fix(build)",
                    "secret_token": "should-never-leak",
                },
            )
            return
        if self.path == "/api/performance-registry":
            self._send_json(200, {"schema_version": 1, "mode": "READ_ONLY_SHADOW",
                "dispatch_authorized": False, "release_evidence": False,
                "coverage": {"registered": 1}, "domains": {"model": ["model.ttft"]},
                "historical_ids": [], "secret_token": "never-return"})
            return
        if self.path.startswith("/api/performance-registry?operation="):
            self._send_json(200, {"schema_version": 1, "mode": "READ_ONLY_SHADOW",
                "dispatch_authorized": False, "release_evidence": False,
                "operation": {"id": "model.ttft", "observation": None}})
            return
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/nope")
            self.end_headers()
            return
        if self.path == "/oversize":
            body = b'{"x":"' + (b"a" * (studio_mcp.MAX_RESPONSE_BYTES + 16)) + b'"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


class StudioMcpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _MockStudioHandler)
        cls.port = cls.httpd.server_address[1]
        cls.base_url = studio_mcp.resolve_studio_url(
            f"http://127.0.0.1:{cls.port}",
            allow_any_loopback_port=True,
        )
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def test_default_url_targets_canonical_studio_3000(self) -> None:
        self.assertEqual(studio_mcp.DEFAULT_STUDIO_PORT, 3000)
        self.assertEqual(studio_mcp.resolve_studio_url(""), "http://127.0.0.1:3000")
        self.assertEqual(studio_mcp.resolve_studio_url("http://localhost:3000"), "http://127.0.0.1:3000")
        self.assertEqual(studio_mcp.resolve_studio_url("http://127.0.0.1:8795/"), "http://127.0.0.1:8795")

    def test_resolve_studio_url_rejects_unsafe_targets(self) -> None:
        bad_urls = [
            "http://example.com:3000",
            "https://127.0.0.1:3000",
            "http://user:pass@127.0.0.1:3000",
            "http://127.0.0.1:9999",
            "http://127.0.0.1:3000/api",
            "http://127.0.0.1:3000?x=1",
            "file:///etc/passwd",
        ]
        for raw in bad_urls:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                studio_mcp.resolve_studio_url(raw)

    def test_get_json_rejects_non_allowlisted_url(self) -> None:
        with self.assertRaises(ValueError):
            studio_mcp.get_json("https://example.com/data.json")
        with self.assertRaises(ValueError):
            studio_mcp.get_json("https://api.github.com/repos/other/repo/pulls")

    def test_loopback_status_tasks_and_git_filtering(self) -> None:
        status = studio_mcp._studio_status(self.base_url)
        self.assertEqual(status["studio_url"], self.base_url)
        self.assertEqual(status["model"], "qwen3.5-4b")
        self.assertEqual(status["counts"], {"passed": 1, "pending": 1})
        self.assertEqual(status["sprint"]["completed_count"], 1)

        open_tasks = studio_mcp._studio_tasks("open", base_url=self.base_url)
        self.assertEqual(open_tasks["count"], 1)
        self.assertEqual(open_tasks["tickets"][0]["id"], "T-2")

        exact = studio_mcp._studio_tasks("all", ticket_id="T-1", base_url=self.base_url)
        self.assertEqual(exact["count"], 1)
        self.assertEqual(exact["tickets"][0]["status"], "passed")

        with self.assertRaises(ValueError):
            studio_mcp._studio_tasks("bogus", base_url=self.base_url)

        git_info = studio_mcp._studio_git(self.base_url)
        self.assertEqual(git_info["branch"], "feat/unify-ai-os-v3")
        self.assertNotIn("secret_token", git_info)

    def test_canonical_status_uses_one_bounded_request_no_fallback(self) -> None:
        with patch.object(studio_mcp, "get_json", wraps=studio_mcp.get_json) as get:
            status = studio_mcp._studio_status(self.base_url)
        get.assert_called_once_with(self.base_url + "/api/mcp/status", max_bytes=studio_mcp.MAX_NAVIGATION_BYTES)
        self.assertEqual(status, {"studio_url": self.base_url, "model": "qwen3.5-4b",
            "health": {"healthy": True, "detail": "ok"}, "counts": {"passed": 1, "pending": 1},
            "sprint": {"running": False, "stage": "idle", "summary": "ready", "current_ticket_id": None,
                       "completed_count": 1, "total_count": 2}})
        self.assertNotIn("do-not-return", json.dumps(status))
        with patch.object(studio_mcp, "get_json", side_effect=ValueError("unavailable")) as get:
            with self.assertRaisesRegex(ValueError, "unavailable"):
                studio_mcp._studio_status(self.base_url)
            self.assertEqual(get.call_count, 1)
        for bad in ({}, {"schema_version": 1, "dispatch_authorized": True},
                    {"schema_version": 1, "dispatch_authorized": False, "model": "ok", "health": {"healthy": True},
                     "counts": {"pending": -1}, "sprint": {"running": False}}):
            with patch.object(studio_mcp, "get_json", return_value=bad):
                with self.assertRaises(ValueError):
                    studio_mcp._studio_status(self.base_url)

    def test_canonical_status_rejects_actual_oversize_body_without_fallback(self) -> None:
        with patch.object(_MockStudioHandler, "oversize_status", True), \
                patch.object(studio_mcp, "get_json", wraps=studio_mcp.get_json) as get:
            with self.assertRaisesRegex(ValueError, "response exceeded size limit"):
                studio_mcp._studio_status(self.base_url)
            get.assert_called_once_with(self.base_url + "/api/mcp/status", max_bytes=studio_mcp.MAX_NAVIGATION_BYTES)

    def test_explicit_legacy_status_preserves_two_calls(self) -> None:
        legacy = "http://127.0.0.1:8795"
        state = {"model": "legacy", "health": {"healthy": False}, "tickets": [{"status": "pending"}]}
        with patch.object(studio_mcp, "get_json", side_effect=[state, {"running": False}]) as get:
            status = studio_mcp._studio_status(legacy)
        self.assertEqual([call.args[0] for call in get.call_args_list], [legacy + "/api/state", legacy + "/api/sprint/live"])
        self.assertEqual(status["model"], "legacy")
        self.assertEqual(status["counts"], {"pending": 1})

    def test_compact_performance_navigation(self) -> None:
        overview = studio_mcp._studio_performance(base_url=self.base_url)
        self.assertEqual(overview["domains"], {"model": ["model.ttft"]})
        self.assertNotIn("secret_token", overview)
        self.assertFalse(overview["dispatch_authorized"])
        row = studio_mcp._studio_performance("model.ttft", self.base_url)
        self.assertIsNone(row["operation"]["observation"])
        with self.assertRaisesRegex(ValueError, "mismatch"):
            studio_mcp._studio_performance("host.ram", self.base_url)
        with self.assertRaisesRegex(ValueError, "invalid operation"):
            studio_mcp._studio_performance("../AGENTS.md", self.base_url)
        with self.assertRaisesRegex(ValueError, "exceeded size limit"):
            studio_mcp.get_json(self.base_url + "/api/performance-registry", max_bytes=8)

    def test_redirect_and_oversize_fail_closed(self) -> None:
        with self.assertRaises(HTTPError):
            studio_mcp.get_json(self.base_url + "/redirect")
        with self.assertRaisesRegex(ValueError, "exceeded size limit"):
            studio_mcp.get_json(self.base_url + "/oversize")

    def test_github_candidate_ci_rejects_non_positive_run_id(self) -> None:
        with self.assertRaises(ValueError):
            studio_mcp.github_candidate_ci(0)
        with self.assertRaises(ValueError):
            studio_mcp.github_candidate_ci(-5)


if __name__ == "__main__":
    unittest.main()
