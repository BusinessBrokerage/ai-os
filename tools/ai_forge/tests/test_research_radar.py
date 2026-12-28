import json
import pathlib
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from ai_forge.backends import DryRunBackend  # noqa: E402
from ai_forge.layers import LayerSpec  # noqa: E402
from ai_forge.research_radar import ResearchRadar  # noqa: E402
from ai_forge.tests.test_egress import discovery_context  # noqa: E402


class TestResearchRadar(unittest.TestCase):
    def test_scan_layers_etag_caching_and_local_distill(self) -> None:
        calls = {"count": 0}

        class MockGitHub(BaseHTTPRequestHandler):
            def log_message(self, *args):  # noqa: A002
                pass

            def do_GET(self):  # noqa: N802
                calls["count"] += 1
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "/different")
                    self.end_headers()
                    return
                if self.headers.get("If-None-Match") == '"etag-v1"':
                    self.send_response(304)
                    self.end_headers()
                    return
                body = json.dumps(
                    {"tag_name": "v2.0.0", "body": "Improved performance and fixed bug."}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("ETag", '"etag-v1"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), MockGitHub)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                radar = ResearchRadar(
                    repo_root=root,
                    db_path=root / "state" / "research.db",
                    api_base=f"http://127.0.0.1:{port}",
                    context_provider=discovery_context,
                )
                layer = LayerSpec(
                    id="demo-layer",
                    name="Demo",
                    category="custom_repo",
                    repo_url="https://github.com/org/demo.git",
                    upstream_repo="org/demo",
                    ref="v1.0.0",
                )
                r1 = radar.scan_layers([layer])
                self.assertEqual(r1[0]["status"], "UPDATE_AVAILABLE")
                self.assertEqual(r1[0]["latest_ref"], "v2.0.0")

                # Second scan sends ETag and receives 304 without losing cached state
                r2 = radar.scan_layers([layer])
                self.assertEqual(r2[0]["latest_ref"], "v2.0.0")
                self.assertFalse(radar.get_meta()["scan_due"])
                self.assertEqual(calls["count"], 2)

                self.assertEqual(radar._fetch_json(f"http://127.0.0.1:{port}/redirect"), (302, None, ""))
                self.assertEqual(calls["count"], 3, "The redirect target must not be fetched")

                dist = radar.distill_update(
                    layer,
                    "v2.0.0",
                    "Improved performance.",
                    DryRunBackend("pass", replacement_text="## Verdict\nADOPT\n"),
                )
                self.assertTrue(dist["ok"])
                self.assertEqual(len(radar.list_packets()), 1)
                self.assertIn("Register-ScheduledTask", radar.render_scheduler_script("windows"))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_prioritize_updates_ranks_production_over_lab(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            radar = ResearchRadar(root, db_path=root / "state" / "research.db")
            layers = [
                LayerSpec(
                    id="lab-gpu-ext",
                    name="Lab gpu_ext",
                    category="kernel",
                    repo_url="https://github.com/eunomia-bpf/gpu_ext.git",
                    upstream_repo="eunomia-bpf/gpu_ext",
                    ref="v0.1.0",
                    enabled=False,
                    risk_level="lab_warning",
                ),
                LayerSpec(
                    id="opt-disabled",
                    name="Optional Disabled",
                    category="inference",
                    repo_url="https://github.com/org/opt.git",
                    upstream_repo="org/opt",
                    ref="v1.0.0",
                    enabled=False,
                    risk_level="safe",
                ),
                LayerSpec(
                    id="prod-enabled",
                    name="Prod Enabled",
                    category="inference",
                    repo_url="https://github.com/org/prod.git",
                    upstream_repo="org/prod",
                    ref="v1.0.0",
                    enabled=True,
                    risk_level="safe",
                ),
                LayerSpec(
                    id="up-to-date",
                    name="Up To Date",
                    category="hud",
                    repo_url="https://github.com/org/utd.git",
                    upstream_repo="org/utd",
                    ref="v2.0.0",
                    enabled=True,
                    risk_level="safe",
                ),
            ]
            with radar._connect() as conn:
                with conn:
                    for lid, status, latest in (
                        ("lab-gpu-ext", "UPDATE_AVAILABLE", "v0.2.0"),
                        ("opt-disabled", "UPDATE_AVAILABLE", "v1.1.0"),
                        ("prod-enabled", "UPDATE_AVAILABLE", "v1.2.0"),
                        ("up-to-date", "UP_TO_DATE", "v2.0.0"),
                    ):
                        conn.execute(
                            """
                            INSERT INTO radar_state (
                                layer_id, upstream_repo, pinned_ref, latest_ref, latest_notes,
                                etag, status, checked_at
                            ) VALUES (?, ?, ?, ?, '', '', ?, 100.0)
                            """,
                            (lid, f"org/{lid}", "v1.0.0", latest, status),
                        )

            ranked = radar.prioritize_updates(layers)
            self.assertEqual([r["layer_id"] for r in ranked], ["prod-enabled", "opt-disabled", "lab-gpu-ext"])
            self.assertEqual([r["priority_rank"] for r in ranked], [1, 2, 3])
            self.assertEqual(ranked[0]["priority_tier"], "high")
            self.assertEqual(ranked[0]["recommended_action"], "DISTILL_AND_REVIEW")
            self.assertEqual(ranked[1]["priority_tier"], "medium")
            self.assertEqual(ranked[1]["recommended_action"], "DISTILL_OPTIONAL")
            self.assertEqual(ranked[2]["priority_tier"], "lab_hold")
            self.assertEqual(ranked[2]["recommended_action"], "HOLD_LAB_ONLY")


if __name__ == "__main__":
    unittest.main()
