import json
import pathlib
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from ai_forge.backends import DryRunBackend, LocalGatewayBackend, extract_file_content  # noqa: E402
from ai_forge.engine import ForgeEngine  # noqa: E402
from ai_forge.policy import (  # noqa: E402
    ESCALATION_MAX_CHARS,
    validate_endpoint,
    validate_ticket_for_local,
)
from ai_forge.queue import TaskTicket  # noqa: E402
from ai_forge.webapp import create_server  # noqa: E402


class TestAiForge(unittest.TestCase):
    def _make_engine(self, tmpdir: pathlib.Path) -> ForgeEngine:
        (tmpdir / "llms.txt").write_text("# test invariants\nVRAM_CAP=5300\n", encoding="utf-8")
        return ForgeEngine(
            repo_root=tmpdir,
            queue_path=tmpdir / "tasks" / "queue.json",
            ledger_path=tmpdir / "state" / "ledger.db",
            escalations_dir=tmpdir / "escalations",
        )

    def test_rejects_direct_1234_and_non_loopback_endpoints(self) -> None:
        with self.assertRaises(ValueError):
            validate_endpoint("http://127.0.0.1:1234/v1/chat/completions")
        with self.assertRaises(ValueError):
            validate_endpoint("https://example.com/v1/chat/completions")
        validate_endpoint("http://127.0.0.1:12349/v1/chat/completions")
        validate_endpoint("http://127.0.0.1:8080/v1/chat/completions")

    def test_blocks_protected_path_and_creates_escalation_pack(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            engine = self._make_engine(root)
            t = TaskTicket(
                id="T-SEC",
                title="Modify intent gate",
                tier="tier2_builder",
                target_files=["crates/ai-osd-core/src/intent.rs"],
                goal="Change security policy",
                verify_cmd="python -c \"exit(0)\"",
            )
            self.assertTrue(validate_ticket_for_local(t.to_dict()))
            engine.queue.add(t)
            result = engine.run_ticket("T-SEC", DryRunBackend("pass"))
            self.assertEqual(result["status"], "escalated")
            esc_path = pathlib.Path(result["escalation_pack"])
            self.assertTrue(esc_path.exists())
            self.assertLessEqual(len(esc_path.read_text(encoding="utf-8")), ESCALATION_MAX_CHARS)

    def test_prompt_token_budget_overflow_escalates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            target = root / "big.txt"
            target.write_text("x" * 30_000, encoding="utf-8")
            engine = self._make_engine(root)
            engine.queue.add(
                TaskTicket(
                    id="T-BIG",
                    title="Huge file",
                    tier="tier2_builder",
                    target_files=["big.txt"],
                    goal="Edit huge file",
                    verify_cmd="python -c \"exit(0)\"",
                )
            )
            result = engine.run_ticket("T-BIG", DryRunBackend("pass"))
            self.assertEqual(result["status"], "escalated")
            self.assertIn("budget exceeded", result["reason"])

    def test_dry_run_pass_updates_queue_and_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            target = root / "hello.txt"
            target.write_text("original\n", encoding="utf-8")
            engine = self._make_engine(root)
            engine.queue.add(
                TaskTicket(
                    id="T-OK",
                    title="Pass test",
                    tier="tier2_builder",
                    target_files=["hello.txt"],
                    goal="Update hello.txt",
                    verify_cmd="python -c \"assert 'updated' in open('hello.txt').read()\"",
                )
            )
            result = engine.run_ticket("T-OK", DryRunBackend("pass", replacement_text="updated\n"))
            self.assertEqual(result["status"], "passed")
            self.assertEqual(target.read_text(encoding="utf-8"), "updated\n")
            summary = engine.ledger.summary()
            self.assertEqual(summary["passed"], 1)
            self.assertGreater(summary["total_cloud_tokens_saved"], 0)

    def test_failed_verify_rolls_back_file_and_escalates_after_two_strikes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            target = root / "safe.txt"
            original = "EXACT_ORIGINAL_CONTENT\n"
            target.write_text(original, encoding="utf-8")
            engine = self._make_engine(root)
            engine.queue.add(
                TaskTicket(
                    id="T-FAIL",
                    title="Fail & rollback",
                    tier="tier2_builder",
                    target_files=["safe.txt"],
                    goal="Attempt broken edit",
                    verify_cmd="python -c \"import sys; sys.exit(1)\"",
                )
            )
            result = engine.run_ticket("T-FAIL", DryRunBackend("fail_verify"))
            self.assertEqual(result["status"], "escalated")
            self.assertEqual(result["attempts"], 2)
            # Critical invariant: exact original content preserved on disk!
            self.assertEqual(target.read_text(encoding="utf-8"), original)
            esc_path = pathlib.Path(result["escalation_pack"])
            self.assertTrue(esc_path.exists())
            esc_text = esc_path.read_text(encoding="utf-8")
            self.assertLessEqual(len(esc_text), ESCALATION_MAX_CHARS)
            self.assertEqual(engine.queue.get("T-FAIL").status, "escalated")

    def test_batch_cap_enforced_and_fence_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            engine = self._make_engine(root)
            with self.assertRaises(ValueError):
                engine.run_batch(9, DryRunBackend("pass"))
        self.assertEqual(extract_file_content("hi\n```rust\nfn main() {}\n```\n"), "fn main() {}")
        self.assertIsNone(extract_file_content("no code fence here"))

    def test_gateway_health_and_http_409_error_decoding(self) -> None:
        def make_server(health_ok: bool, models_ok: bool):
            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *args):  # noqa: A002
                    pass

                def do_GET(self):  # noqa: N802
                    if self.path == "/health" and health_ok:
                        body = json.dumps({"service": "GameDevAI", "version": 3}).encode()
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    if self.path == "/v1/models" and models_ok:
                        body = json.dumps({"data": []}).encode()
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    self.send_error(404)

                def do_POST(self):  # noqa: N802
                    n = int(self.headers.get("Content-Length", 0))
                    self.rfile.read(n)
                    body = json.dumps(
                        {
                            "error": {
                                "type": "local_model_not_resident",
                                "message": "Load one resident model first.",
                            }
                        }
                    ).encode()
                    self.send_response(409)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            return srv

        # GameDevAI :12349 style: /health -> 200, /v1/models -> 404
        srv1 = make_server(health_ok=True, models_ok=False)
        try:
            port1 = srv1.server_address[1]
            gw1 = LocalGatewayBackend(endpoint=f"http://127.0.0.1:{port1}/v1/chat/completions")
            ok, msg = gw1.health_check()
            self.assertTrue(ok)
            self.assertIn("/health", msg)
            res = gw1.generate("hello")
            self.assertFalse(res.ok)
            self.assertIn("409", res.error)
            self.assertIn("local_model_not_resident", res.error)
        finally:
            srv1.shutdown()
            srv1.server_close()

        # llama-server style: /health -> 404, /v1/models -> 200
        srv2 = make_server(health_ok=False, models_ok=True)
        try:
            port2 = srv2.server_address[1]
            gw2 = LocalGatewayBackend(endpoint=f"http://127.0.0.1:{port2}/v1/chat/completions")
            ok, msg = gw2.health_check()
            self.assertTrue(ok)
            self.assertIn("/v1/models", msg)
        finally:
            srv2.shutdown()
            srv2.server_close()

    def test_webapp_serves_ui_and_state_api(self) -> None:
        import urllib.request

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "tasks").mkdir(parents=True, exist_ok=True)
            (root / "tasks" / "queue.json").write_text(
                json.dumps({"schema_version": "1.0", "tickets": []}), encoding="utf-8"
            )
            srv = create_server(root, "127.0.0.1", 0)
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                port = srv.server_address[1]
                with opener.open(f"http://127.0.0.1:{port}/", timeout=3) as resp:
                    html = resp.read().decode("utf-8")
                    self.assertEqual(resp.status, 200)
                    self.assertIn("AI-OS Studio", html)
                    self.assertNotIn("http://", html)
                    self.assertNotIn("https://", html)
                for asset in ("/styles.css", "/app.js"):
                    with opener.open(f"http://127.0.0.1:{port}{asset}", timeout=3) as resp:
                        body = resp.read().decode("utf-8")
                        self.assertEqual(resp.status, 200)
                        self.assertNotIn("http://", body)
                        self.assertNotIn("https://", body)
                with opener.open(f"http://127.0.0.1:{port}/api/state", timeout=3) as resp:
                    state = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(resp.status, 200)
                    self.assertIn("tickets", state)
                    self.assertIn("ledger", state)
                with opener.open(f"http://127.0.0.1:{port}/api/studio-id", timeout=3) as resp:
                    sid = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(sid["service"], "ai-os-studio")
                set_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/settings",
                    data=json.dumps(
                        {
                            "endpoint": "127.0.0.1:8080/v1/chat/completions",
                            "model": "daily-flow",
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with opener.open(set_req, timeout=3) as resp:
                    set_res = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(resp.status, 200)
                    self.assertTrue(set_res["ok"])
                    self.assertEqual(set_res["model"], "daily-flow")
                with opener.open(f"http://127.0.0.1:{port}/api/overview", timeout=3) as resp:
                    ov = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(resp.status, 200)
                    self.assertIn("host", ov)
                    self.assertIn("profiles", ov)
                # Cross-origin request must be blocked with 403
                import urllib.error

                bad_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/state",
                    headers={"Origin": "https://evil.example"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    opener.open(bad_req, timeout=3)
                self.assertEqual(ctx.exception.code, 403)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
