import json
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from ai_forge.backends import DryRunBackend  # noqa: E402
from ai_forge.discovery import RepoDiscovery  # noqa: E402
from ai_forge.layers import ProfileManager  # noqa: E402
from ai_forge.self_upgrade import SelfUpgrader  # noqa: E402
from ai_forge.tests.test_egress import discovery_context  # noqa: E402


class TestDiscoveryAndUpgrade(unittest.TestCase):
    def test_github_and_crates_discovery_and_local_recommend(self) -> None:
        calls = []

        class MockDiscovery(BaseHTTPRequestHandler):
            def log_message(self, *args):  # noqa: A002
                pass

            def do_GET(self):  # noqa: N802
                calls.append(self.path)
                if self.path.startswith("/redirect/"):
                    self.send_response(302)
                    self.send_header("Location", "/crates")
                    self.end_headers()
                    return
                if self.path.startswith("/search/repositories"):
                    body = json.dumps(
                        {
                            "items": [
                                {
                                    "full_name": "eunomia-bpf/gpu_ext",
                                    "clone_url": "https://github.com/eunomia-bpf/gpu_ext.git",
                                    "description": "eBPF GPU kernel extension",
                                    "stargazers_count": 900,
                                    "language": "C",
                                    "default_branch": "main",
                                    "updated_at": "2026-12-20T00:00:00Z",
                                    "license": {"spdx_id": "GPL-2.0"},
                                }
                            ]
                        }
                    ).encode("utf-8")
                else:
                    body = json.dumps(
                        {
                            "crates": [
                                {
                                    "name": "landlock",
                                    "max_stable_version": "0.4.1",
                                    "downloads": 120000,
                                    "description": "Rust Landlock LSM bindings",
                                    "repository": "https://github.com/landlock-lsm/rust-landlock",
                                    "updated_at": "2026-12-01T00:00:00Z",
                                }
                            ]
                        }
                    ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), MockDiscovery)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            disc = RepoDiscovery(github_api_base=base, crates_api_base=base, context_provider=discovery_context)
            gh = disc.search_github("gpu_ext")
            self.assertEqual(len(gh), 1)
            self.assertEqual(gh[0]["risk_level"], "lab_warning")

            cr = disc.search_crates("landlock")
            self.assertEqual(len(cr), 1)
            self.assertEqual(cr[0]["language"], "Rust")
            self.assertEqual(cr[0]["default_branch"], "v0.4.1")

            rec = disc.recommend_with_local_ai(
                "sandboxing", cr, DryRunBackend("pass", replacement_text="Pick landlock!")
            )
            self.assertTrue(rec["ok"])
            self.assertIn("landlock", rec["text"])

            redirected = RepoDiscovery(crates_api_base=f"{base}/redirect", context_provider=discovery_context)
            with self.assertRaisesRegex(RuntimeError, "302"):
                redirected.search_crates("landlock")
            self.assertEqual(len(calls), 3, "The redirect target must not be fetched")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_upgrade_layer_pin_creates_backup(self) -> None:
        real_pm = ProfileManager(pathlib.Path(__file__).resolve().parents[3])
        base_layers = real_pm.load_layers("default")

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            pm = ProfileManager(root)
            pm.save_layers("default", base_layers)
            up = SelfUpgrader(root)
            res = up.upgrade_layer_pin("default", "base-bazzite", "45.20261221")
            self.assertTrue(res["ok"])
            self.assertFalse(res["rolled_back"])
            self.assertTrue((root / res["backup"]).exists())
            updated = next(l for l in pm.load_layers("default") if l.id == "base-bazzite")
            self.assertEqual(updated.ref, "45.20261221")

    def test_studio_self_upgrade_refuses_dirty_tree(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            subprocess.run(["git", "init"], cwd=root, capture_output=True, check=True)
            (root / "hello.txt").write_text("hi\n", encoding="utf-8")
            up = SelfUpgrader(root)
            st = up.check_studio_status()
            self.assertTrue(st["dirty"])
            self.assertFalse(st["has_remote"])
            res = up.apply_studio_upgrade(run_ci=False)
            self.assertFalse(res["ok"])
            self.assertFalse(res["rolled_back"])


if __name__ == "__main__":
    unittest.main()
