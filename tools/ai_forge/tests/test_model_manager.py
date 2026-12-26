import hashlib
import pathlib
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from ai_forge.model_manager import ModelManager, classify_fit, is_pinned_sha256  # noqa: E402


class TestModelManager(unittest.TestCase):
    def test_classify_fit_respects_v24_caps_and_ram_gate(self) -> None:
        self.assertEqual(
            classify_fit({"device": "gpu", "min_host_ram_mb": 16384, "max_vram_internal_mb": 5200}, 6144, 16384, False),
            "FITS_INTERNAL",
        )
        self.assertEqual(
            classify_fit({"device": "gpu", "min_host_ram_mb": 16384, "max_vram_external_mb": 5000}, 6144, 16384, True),
            "OVER_VRAM_CAP",
        )
        self.assertEqual(
            classify_fit({"device": "hybrid", "min_host_ram_mb": 24576}, 6144, 16384, False),
            "GATED_RAM",
        )
        self.assertEqual(
            classify_fit({"device": "cpu", "min_host_ram_mb": 8192}, 6144, 16384, False),
            "FITS_CPU_ONLY",
        )

    def test_resumable_download_and_sha256_verification(self) -> None:
        payload = b"AI-OS-TEST-GGUF-PAYLOAD-" * 1024
        good_sha = hashlib.sha256(payload).hexdigest()

        class FileHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # noqa: A002
                pass

            def do_GET(self):  # noqa: N802
                rng = self.headers.get("Range")
                if rng and rng.startswith("bytes="):
                    start = int(rng.replace("bytes=", "").split("-")[0])
                    chunk = payload[start:]
                    self.send_response(206)
                    self.send_header("Content-Range", f"bytes {start}-{len(payload)-1}/{len(payload)}")
                    self.send_header("Content-Length", str(len(chunk)))
                    self.end_headers()
                    self.wfile.write(chunk)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), FileHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/demo.gguf"
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                mm = ModelManager(root, models_dir=root / "models")
                # Pre-seed partial file to test HTTP Range resume
                mm.models_dir.mkdir(parents=True, exist_ok=True)
                (mm.models_dir / "demo.gguf.part").write_bytes(payload[:100])

                res = mm.download_model(url, "demo.gguf", expected_sha256=good_sha)
                self.assertTrue(res["ok"])
                self.assertEqual(res["status"], "VERIFIED")
                self.assertEqual((mm.models_dir / "demo.gguf").read_bytes(), payload)

                bad = mm.download_model(url, "bad.gguf", expected_sha256="0" * 64)
                self.assertFalse(bad["ok"])
                self.assertEqual(bad["status"], "SHA256_MISMATCH")
                self.assertFalse((mm.models_dir / "bad.gguf.part").exists())
        finally:
            srv.shutdown()
            srv.server_close()

    def test_recommend_upgrades_vram_ram_and_no_autodownload(self) -> None:
        import json
        import urllib.request
        from ai_forge.webapp import create_server

        repo_root = pathlib.Path(__file__).resolve().parents[3]
        with tempfile.TemporaryDirectory() as td:
            models_dir = pathlib.Path(td) / "models"
            mm = ModelManager(repo_root, models_dir=models_dir)

            internal_recs = mm.recommend_upgrades(
                vram_mb=6144, ram_mb=16384, cpu_threads=16, external_monitor=False
            )
            by_id = {r["id"]: r for r in internal_recs}
            self.assertIn("upgrade-gpu-daily-flow", by_id)
            self.assertIn("upgrade-gpu-deep-architect", by_id)
            self.assertIn("upgrade-gpu-vision-copilot", by_id)
            self.assertIn("upgrade-hybrid-moe-research", by_id)
            self.assertIn("upgrade-cpu-battery-fallback", by_id)

            self.assertEqual(by_id["upgrade-gpu-daily-flow"]["fit"], "FITS_INTERNAL")
            self.assertEqual(by_id["upgrade-gpu-deep-architect"]["fit"], "FITS_INTERNAL")
            self.assertEqual(
                by_id["upgrade-gpu-vision-copilot"]["companion_file"],
                "mmproj-F16.gguf",
            )
            self.assertEqual(by_id["upgrade-hybrid-moe-research"]["fit"], "GATED_RAM")
            self.assertEqual(by_id["upgrade-cpu-battery-fallback"]["fit"], "FITS_CPU_ONLY")
            self.assertEqual(by_id["upgrade-cpu-battery-fallback"]["est_vram_mb"], 0)

            for rec in internal_recs:
                self.assertIs(rec["auto_download"], False)
                self.assertTrue(rec["download_url"].startswith("https://"))
                self.assertTrue(rec["hf_repo"])
                self.assertTrue(rec["sha256_status"])
                self.assertIn("sha256_pinned", rec)
                self.assertTrue(rec["sha256_pinned"], rec["id"])
                self.assertTrue(is_pinned_sha256(rec["sha256_status"]), rec["id"])

            catalog = mm.list_catalog(vram_mb=6144, ram_mb=16384)
            self.assertTrue(catalog)
            for item in catalog:
                self.assertIn("sha256_pinned", item)
                self.assertTrue(item["sha256_pinned"], item["id"])
                self.assertTrue(is_pinned_sha256(item["expected_sha256"]), item["id"])

            # External dGPU monitor (4,800 MB cap) pushes 9B-UD-IQ3_XXS over cap while 4B Q8_0 still fits
            external_recs = mm.recommend_upgrades(
                vram_mb=6144, ram_mb=16384, cpu_threads=16, external_monitor=True
            )
            ext_by_id = {r["id"]: r for r in external_recs}
            self.assertEqual(ext_by_id["upgrade-gpu-deep-architect"]["fit"], "OVER_VRAM_CAP")
            self.assertEqual(ext_by_id["upgrade-gpu-external-architect"]["fit"], "FITS_EXTERNAL")

            # Verify zero files were written to models_dir
            self.assertFalse(models_dir.exists())

            # Verify HTTP exposure on /api/models and /api/models/recommendations
            srv_root = pathlib.Path(td) / "srv_root"
            (srv_root / "tasks").mkdir(parents=True, exist_ok=True)
            (srv_root / "tasks" / "queue.json").write_text(
                json.dumps({"schema_version": "1.0", "tickets": []}), encoding="utf-8"
            )
            srv = create_server(srv_root, "127.0.0.1", 0)
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                port = srv.server_address[1]
                with opener.open(f"http://127.0.0.1:{port}/api/models", timeout=3) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(resp.status, 200)
                    self.assertIsInstance(data["models"], list)
                    self.assertIsInstance(data["recommendations"], list)
                    self.assertGreaterEqual(len(data["recommendations"]), 8)
                    self.assertIs(data["auto_download"], False)
                with opener.open(
                    f"http://127.0.0.1:{port}/api/models/recommendations?external=1", timeout=3
                ) as resp:
                    rec_data = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(resp.status, 200)
                    self.assertIs(rec_data["auto_download"], False)
                    self.assertGreaterEqual(len(rec_data["recommendations"]), 8)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_sha256_pinned_flag_detects_real_manifest_pins(self) -> None:
        import json

        self.assertFalse(is_pinned_sha256(""))
        self.assertFalse(is_pinned_sha256("PENDING_STAGE0_PIN"))
        self.assertFalse(is_pinned_sha256("not-a-sha"))
        self.assertTrue(is_pinned_sha256("a" * 64))
        self.assertTrue(is_pinned_sha256("0123456789ABCDEF" * 4))

        repo_root = pathlib.Path(__file__).resolve().parents[3]
        manifest = json.loads(
            (repo_root / "benchmarks" / "models.manifest.json").read_text(encoding="utf-8")
        )
        # Every shipped manifest model and auxiliary entry must carry a real 64-hex SHA256 pin.
        for item in manifest.get("scenarios", []) + manifest.get("auxiliary_models", []):
            self.assertTrue(is_pinned_sha256(item.get("sha256")), item.get("id"))
            self.assertNotEqual(item.get("sha256"), "PENDING_STAGE0_PIN")

        manifest["scenarios"][0]["sha256"] = "b" * 64
        shared_model = manifest["scenarios"][0]["model_file"]
        shared_scenarios = [s for s in manifest["scenarios"] if s["model_file"] == shared_model]
        self.assertGreaterEqual(len(shared_scenarios), 2)
        for shared in shared_scenarios[1:]:
            shared["sha256"] = "PENDING_STAGE0_PIN"
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "benchmarks").mkdir(parents=True)
            (root / "benchmarks" / "models.manifest.json").write_text(
                json.dumps(manifest), encoding="utf-8"
            )
            mm = ModelManager(root, models_dir=root / "models")
            catalog = mm.list_catalog(vram_mb=6144, ram_mb=16384)
            pinned = [i for i in catalog if i["id"] == manifest["scenarios"][0]["id"]]
            shared = [i for i in catalog if i["model_file"] == shared_model]
            self.assertEqual(len(pinned), 1)
            self.assertTrue(pinned[0]["sha256_pinned"])
            self.assertEqual(pinned[0]["expected_sha256"], "b" * 64)
            # Shared model files keep independent catalog status until every entry is pinned.
            others = [i for i in shared if i["id"] != pinned[0]["id"]]
            self.assertTrue(others)
            self.assertTrue(all(not i["sha256_pinned"] for i in others))

    def test_16gb_usable_ram_carveout_does_not_gate_16gb_models(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[3]
        with tempfile.TemporaryDirectory() as td:
            mm = ModelManager(repo_root, models_dir=pathlib.Path(td) / "models")
            recs = mm.recommend_upgrades(
                vram_mb=6144, ram_mb=16021, cpu_threads=16, external_monitor=False
            )
            by_id = {r["id"]: r for r in recs}
            for model_id in (
                "upgrade-gpu-daily-flow",
                "upgrade-gpu-external-architect",
                "upgrade-gpu-deep-architect",
                "upgrade-gpu-vision-copilot",
            ):
                self.assertEqual(by_id[model_id]["fit"], "FITS_INTERNAL", model_id)
            self.assertEqual(by_id["upgrade-hybrid-moe-research"]["fit"], "GATED_RAM")
            self.assertEqual(by_id["upgrade-cpu-battery-fallback"]["fit"], "FITS_CPU_ONLY")


if __name__ == "__main__":
    unittest.main()
