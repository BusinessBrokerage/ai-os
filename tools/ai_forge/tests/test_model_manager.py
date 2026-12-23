import hashlib
import pathlib
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from ai_forge.model_manager import ModelManager, classify_fit  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
