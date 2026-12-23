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


class TestResearchRadar(unittest.TestCase):
    def test_scan_layers_etag_caching_and_local_distill(self) -> None:
        calls = {"count": 0}

        class MockGitHub(BaseHTTPRequestHandler):
            def log_message(self, *args):  # noqa: A002
                pass

            def do_GET(self):  # noqa: N802
                calls["count"] += 1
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


if __name__ == "__main__":
    unittest.main()
