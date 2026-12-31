import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from ai_forge.backends import (
    DryRunBackend,
    LocalGatewayBackend,
    WorkerResult,
    extract_file_content,
    is_gpu_lease_active,
    probe_gateway_pair,
)
from ai_forge.engine import ForgeEngine
from ai_forge.ledger import Ledger
from ai_forge.policy import (
    CPU_DEFAULT_ENDPOINT,
    CPU_MODEL_ID,
    ESCALATION_MAX_CHARS,
    GPU_DEFAULT_ENDPOINT,
    GPU_MODEL_ID,
    MODEL_CAPABILITIES,
    recommend_route_for_ticket,
    validate_endpoint,
    validate_ticket_for_local,
)
from ai_forge.queue import TaskTicket
from ai_forge.webapp import _local_backend, create_server

_TEST_STATE_DIR: tempfile.TemporaryDirectory | None = None
_OLD_STATE_DIR: str | None = None


def setUpModule() -> None:
    """Isolate runtime JSONL logs written by gateway/heal tests."""
    global _TEST_STATE_DIR, _OLD_STATE_DIR
    _OLD_STATE_DIR = os.environ.get("AIOS_STATE_DIR")
    _TEST_STATE_DIR = tempfile.TemporaryDirectory(prefix="aios-test-state-")
    os.environ["AIOS_STATE_DIR"] = _TEST_STATE_DIR.name


def tearDownModule() -> None:
    global _TEST_STATE_DIR
    if _OLD_STATE_DIR is None:
        os.environ.pop("AIOS_STATE_DIR", None)
    else:
        os.environ["AIOS_STATE_DIR"] = _OLD_STATE_DIR
    if _TEST_STATE_DIR is not None:
        _TEST_STATE_DIR.cleanup()
    _TEST_STATE_DIR = None


class TestAiForge(unittest.TestCase):
    def test_api_dispatch_keeps_servers_isolated_and_validates_requests(self) -> None:
        def listen(directory):
            directory.mkdir()
            server = create_server(
                directory, port=0, endpoint="http://127.0.0.1:8080", cpu_endpoint="http://127.0.0.1:8081",
            )
            self.addCleanup(server.server_close)
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(server.shutdown)
            return server.server_port

        work = self.enterContext(tempfile.TemporaryDirectory())
        root = pathlib.Path(work)
        first = listen(root / "first")
        second = listen(root / "second")

        def request(port, method, path, status, body=None, origin="http://localhost:3000"):
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request(method, path, body=body, headers={"Origin": origin})
                response = conn.getresponse()
                self.assertEqual(response.status, status)
                return json.loads(response.read())
            finally:
                conn.close()

        route = "/api/sprint/create"
        body = json.dumps({"file": "hud/test.qml", "title": "Sample", "goal": "Test"})
        request(first, "POST", route, 403, body, origin="https://example.com")
        request(first, "POST", route, 400, "{")
        request(first, "GET", route, 404)
        request(first, "POST", "/api/ticket-stats", 404, "{}")
        request(first, "GET", "/api/task-summary/missing", 404)
        ticket = request(first, "POST", route, 200, body)["created"][0]
        summary = request(first, "GET", f"/api/task-summary/{ticket['id']}", 200)
        self.assertEqual(summary["project"], "ai-studio")
        filtered = request(first, "GET", "/api/tasks-by-project?project=ai-studio&status=pending", 200)
        self.assertEqual([t["target_file"] for t in filtered["tickets"]], ["hud/test.qml"])
        self.assertEqual(request(first, "GET", "/api/tasks-by-project?project=other", 200)["count"], 0)
        self.assertEqual(request(first, "GET", "/api/tasks-by-project?status=passed", 200)["count"], 0)
        self.assertEqual(request(first, "GET", "/api/ticket-stats", 200)["pending"], 1)
        self.assertEqual(request(second, "GET", "/api/ticket-stats", 200)["total"], 0)

    def test_rejected_post_returns_403_without_parsing_body(self) -> None:
        root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        server = self.enterContext(create_server(root, port=0))
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(server.shutdown)
        with patch("ai_forge.webapp._StudioHandler._read_json", side_effect=AssertionError("rejected body parsed")):
            for _ in range(24):
                conn = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                try:
                    conn.request("POST", "/api/sprint/create", body="{" + "x" * 32768,
                                 headers={"Origin": "https://example.com"})
                    response = conn.getresponse()
                    self.assertEqual(response.status, 403)
                    self.assertFalse(json.loads(response.read())["ok"])
                finally:
                    conn.close()
            # A client that never sends its declared body still gets denied promptly.
            conn = HTTPConnection("127.0.0.1", server.server_port, timeout=2)
            try:
                conn.putrequest("POST", "/api/sprint/create")
                conn.putheader("Origin", "https://example.com")
                conn.putheader("Content-Length", "100")
                conn.endheaders()
                response = conn.getresponse()
                self.assertEqual(response.status, 403)
                self.assertFalse(json.loads(response.read())["ok"])
            finally:
                conn.close()
        conn = HTTPConnection("127.0.0.1", server.server_port, timeout=2)
        try:
            conn.request("GET", "/api/ticket-stats")
            self.assertEqual(json.loads(conn.getresponse().read())["total"], 0)
        finally:
            conn.close()

    def test_prompt_uses_current_source_ticket_and_policy_on_each_call(self) -> None:
        root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        target = root / "example.py"
        target.write_text("value = 1\n", encoding="utf-8")
        (root / "llms.txt").write_text("policy alpha\n", encoding="utf-8")
        engine = ForgeEngine(root)
        ticket = TaskTicket("P-1", "Original title", "tier2_builder", ["example.py"],
                            "Original goal", ["original constraint"], "original verify")
        original = engine.build_prompt(ticket)
        self.assertIn("value = 1", original)
        target.write_text("value = 2\n", encoding="utf-8")
        (root / "llms.txt").write_text("policy beta\n", encoding="utf-8")
        ticket.goal = "Revised goal"
        ticket.constraints = ["revised constraint"]
        ticket.verify_cmd = "revised verify"
        updated = engine.build_prompt(ticket)
        for required in ("value = 2", "policy beta", "Revised goal", "revised constraint", "revised verify"):
            self.assertIn(required, updated)
        for stale in ("value = 1", "policy alpha", "Original goal", "original constraint", "original verify"):
            self.assertNotIn(stale, updated)

    def test_gateway_cache_is_per_listener(self) -> None:
        root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        first = self.enterContext(create_server(root, port=0, endpoint="http://127.0.0.1:12349"))
        second = self.enterContext(create_server(root, port=0, endpoint="http://127.0.0.1:8080"))
        online = {"gpu": {"healthy": True}, "cpu": {"healthy": False}}
        offline = {"gpu": {"healthy": False}, "cpu": {"healthy": False}}
        with patch("ai_forge.webapp.probe_gateway_pair", side_effect=[online, offline, offline]) as probe:
            self.assertTrue(first.get_gateway_pair()["gpu"]["healthy"])
            self.assertFalse(second.get_gateway_pair()["gpu"]["healthy"])
            self.assertTrue(first.get_gateway_pair()["gpu"]["healthy"])
            first.invalidate_health_cache()
            self.assertFalse(first.get_gateway_pair()["gpu"]["healthy"])
            self.assertEqual(probe.call_count, 3)

    def _passed_sprint(self):
        root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        server = self.enterContext(create_server(root, port=0, endpoint="http://127.0.0.1:8080"))
        engine = self.enterContext(patch("ai_forge.webapp._get_engine"))
        engine.return_value.queue.next_local_pending.return_value = [TaskTicket(
            id="L-01", title="Test", tier="tier2_builder", target_files=["a.txt"],
            goal="Test", verify_cmd="python -V",
        )]
        self.enterContext(patch.object(server, "generate_auto_sprint", return_value={}))
        batch = ([{"status": "passed", "ticket_id": "L-01"}], {})
        self.enterContext(patch.object(server, "execute_sprint_batch", return_value=batch))
        return server

    def test_failed_ci_blocks_draft_and_ends_sprint(self) -> None:
        server = self._passed_sprint()
        failed = subprocess.CompletedProcess(["local-ci"], 1, stdout="", stderr="fixture failure")
        with patch("ai_forge.webapp._run_local_ci_cmd", return_value=failed), \
                patch("ai_forge.webapp.subprocess.run") as run:
            result = server.run_sprint_autopilot("dry-run", "pass", 1, auto_pr=True, skip_ci=False)
            run.assert_not_called()
        self.assertFalse(result["ok"])
        self.assertIs(result["ci_ok"], False)
        self.assertEqual(result["ci_detail"], "fixture failure")
        self.assertIsNone(result["pr_preview"])
        self.assertFalse(result["live"]["running"])
        self.assertEqual(result["live"]["stage"], "escalation")

    def test_publication_stops_at_failed_commit(self) -> None:
        server = self._passed_sprint()
        passed = subprocess.CompletedProcess(["local-ci"], 0, stdout="", stderr="")
        with patch("ai_forge.webapp._run_local_ci_cmd", return_value=passed), \
                patch("ai_forge.webapp._read_git_status", return_value={"branch": "sprint/test"}), \
                patch("ai_forge.webapp._find_gh_bin", return_value="gh"), \
                patch("ai_forge.webapp.subprocess.run") as run:
            run.side_effect = [
                subprocess.CompletedProcess(["git", "add"], 0),
                subprocess.CompletedProcess(["git", "commit"], 1, stderr="commit failed"),
            ]
            result = server.run_sprint_autopilot("dry-run", "pass", 1, auto_pr=True, skip_ci=False)
            self.assertEqual(result["pr_url"], "")
            self.assertEqual([call.args[0][1] for call in run.call_args_list], ["add", "commit"])
            self.assertEqual(run.call_args_list[0].args[0][2:], ["--", "a.txt"])

    def test_publication_from_protected_branch_requires_new_branch(self) -> None:
        server = self._passed_sprint()
        passed = subprocess.CompletedProcess(["local-ci"], 0, stdout="", stderr="")
        with patch("ai_forge.webapp._run_local_ci_cmd", return_value=passed), \
                patch("ai_forge.webapp._read_git_status", return_value={"branch": "master"}), \
                patch("ai_forge.webapp._find_gh_bin", return_value="gh"), \
                patch("ai_forge.webapp.subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess(["git", "checkout"], 1, stderr="branch exists")
            result = server.run_sprint_autopilot("dry-run", "pass", 1, auto_pr=True, skip_ci=False)
            branch = result["pr_preview"]["branch"]
            self.assertTrue(branch.startswith("sprint/"))
            self.assertEqual(result["pr_url"], "")
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0][1:], ["checkout", "-b", branch])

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

    def test_no_apply_builder_cannot_verify_old_file_or_advance_supervisor(self) -> None:
        from ai_forge.engine import SupervisionEngine
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            target = root / "hello.txt"
            target.write_bytes(b"valid baseline\n")
            engine = self._make_engine(root)
            engine.queue.add(TaskTicket(id="T-PREVIEW", title="Unapplied review", tier="tier2_builder",
                target_files=["hello.txt"], goal="Propose a change",
                verify_cmd="python -c \"assert 'valid baseline' in open('hello.txt').read()\""))
            backend = DryRunBackend("pass", replacement_text="invalid candidate\n")
            sup = SupervisionEngine(engine)
            before = engine.queue.get("T-PREVIEW").to_dict()
            ledger_before = engine.ledger.summary()
            learning_before = engine.ledger.learning_summary()
            with (patch.object(backend, "health_check") as health,
                  patch.object(backend, "generate") as generate,
                  patch.object(engine, "_run_verify", return_value=(True, "old baseline passed")) as verify,
                  patch.object(engine, "plan_ticket") as plan,
                  patch("ai_forge.engine.LocalGatewayBackend") as factory,
                  patch("ai_forge.engine.ThreadPoolExecutor") as pool):
                results = [engine.run_ticket("T-PREVIEW", backend, apply_changes=False),
                           engine.run_ticket_optimized("T-PREVIEW", {"route": "gpu_gateway"}, apply_changes=False),
                           sup.supervise_ticket("T-PREVIEW", apply_changes=False, backend=backend),
                           *engine.run_batch(1, backend, apply_changes=False),
                           *engine.run_batch_optimized(1, True, True, apply_changes=False)]
                sup._write_state("T-PREVIEW", {"stage": "reviewing"})
                saved = sup._state_path("T-PREVIEW").read_bytes()
                results.append(sup.supervise_ticket("T-PREVIEW", apply_changes=False, backend=backend))
                self.assertEqual(sup._state_path("T-PREVIEW").read_bytes(), saved)
                health.assert_not_called(); generate.assert_not_called(); verify.assert_not_called()
                plan.assert_not_called(); factory.assert_not_called(); pool.assert_not_called()
            self.assertEqual(len(results), 6)
            for result in results:
                self.assertEqual(result["status"], "review_only_unverified", result)
                self.assertFalse(result["candidate_applied"])
                self.assertFalse(result["candidate_verified"])
                self.assertFalse(result["dispatch_allowed"])
                self.assertEqual(result["cloud_tokens_saved"], 0)
            self.assertEqual(target.read_bytes(), b"valid baseline\n")
            self.assertEqual(engine.queue.get("T-PREVIEW").to_dict(), before)
            self.assertEqual(engine.ledger.summary(), ledger_before)
            self.assertEqual(engine.ledger.learning_summary(), learning_before)
            self.assertEqual(sup.get_supervision_state("T-PREVIEW")["held_locks"], [])

    def test_supervision_cli_no_apply_skips_backend_construction(self) -> None:
        import contextlib
        import io
        from ai_forge.cli import main as cli_main

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            target = root / "hello.txt"
            target.write_bytes(b"baseline\n")
            engine = self._make_engine(root)
            engine.queue.add(TaskTicket(id="T-BUILDER", title="Review only", tier="tier2_builder",
                target_files=["hello.txt"], goal="Change it", verify_cmd="echo verify"))
            engine.queue.add(TaskTicket(id="T-AUDIT", title="Audit", tier="tier0_audit",
                target_files=["hello.txt"], goal="Audit", verify_cmd="echo audit"))
            before = engine.queue.get("T-BUILDER").to_dict()
            with (patch("ai_forge.cli.ForgeEngine", return_value=engine),
                  patch("ai_forge.cli._build_backend", side_effect=ValueError("unused configuration")) as local,
                  patch("ai_forge.cli.DryRunBackend", side_effect=AssertionError("unused simulation")) as dry,
                  patch.object(engine, "_run_verify", return_value=(True, "audit")) as qa,
                  patch("ai_forge.engine.subprocess.run",
                        return_value=subprocess.CompletedProcess("echo audit", 0, "audit", "")) as verify):
                for mode in ("local", "dry-run"):
                    for ticket, expected in (("T-BUILDER", "review_only_unverified"), ("T-MISSING", "not_found")):
                        with self.subTest(mode=mode, ticket=ticket), contextlib.redirect_stdout(io.StringIO()) as out:
                            rc = cli_main(["supervision", "run", ticket, "--backend", mode, "--no-apply"])
                            self.assertEqual(rc, 1)
                            result = json.loads(out.getvalue())
                            self.assertEqual(result["status"], expected)
                            if ticket == "T-BUILDER":
                                self.assertFalse(result["dispatch_allowed"])
                local.assert_not_called(); dry.assert_not_called()
                qa.assert_not_called(); verify.assert_not_called()
                self.assertEqual(engine.queue.get("T-BUILDER").to_dict(), before)
                # Explicit tier0 remains deterministic rather than becoming a
                # HOLD or requiring irrelevant model configuration.
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    rc = cli_main(["supervision", "run", "T-AUDIT", "--no-apply"])
                    self.assertEqual(rc, 0)
                    self.assertEqual(json.loads(out.getvalue())["status"], "merged")
                local.assert_not_called(); dry.assert_not_called()
                self.assertGreaterEqual(verify.call_count, 1)
                qa.assert_called_once()
                # Applied CLI retains policy errors from backend construction.
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(cli_main(["supervision", "run", "T-BUILDER"]), 2)
                    self.assertIn("unused configuration", err.getvalue())
                local.assert_called_once()
            self.assertEqual(target.read_bytes(), b"baseline\n")

    def test_no_apply_preserves_explicit_read_only_tier0_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            target = root / "audit.txt"
            target.write_bytes(b"audit baseline\n")
            engine = self._make_engine(root)
            for ticket_id in ("T-AUDIT-DIRECT", "T-AUDIT-OPTIMIZED"):
                engine.queue.add(TaskTicket(id=ticket_id, title="Read-only audit", tier="tier0_audit",
                    target_files=["audit.txt"], goal="Audit current source", verify_cmd="echo audit"))
            backend = DryRunBackend("pass")
            with (patch.object(backend, "health_check") as health,
                  patch.object(backend, "generate") as generate,
                  patch("ai_forge.engine.subprocess.run", return_value=subprocess.CompletedProcess("echo audit", 0, "audit", "")) as verify):
                direct = engine.run_ticket("T-AUDIT-DIRECT", backend, apply_changes=False)
                optimized = engine.run_ticket_optimized("T-AUDIT-OPTIMIZED", {"route": "tier0_local"}, apply_changes=False)
                self.assertEqual(verify.call_count, 2)
                health.assert_not_called(); generate.assert_not_called()
            self.assertEqual(direct["status"], "passed")
            self.assertEqual(optimized["status"], "passed")
            self.assertEqual(target.read_bytes(), b"audit baseline\n")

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
        nested = "```markdown\n# Title\n```bash\necho hi\n```\ntail\n```"
        self.assertEqual(extract_file_content(nested), "# Title\n```bash\necho hi\n```\ntail")

    def test_gateway_health_and_http_409_error_decoding(self) -> None:
        def make_server(health_ok: bool, models_ok: bool):
            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def do_GET(self):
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

                def do_POST(self):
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
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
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
            thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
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

    def test_optimization_catalog_structure_and_dimensions(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[3]
        catalog = repo_root / "docs" / "OPTIMIZATION_CATALOG.md"
        self.assertTrue(catalog.exists(), "docs/OPTIMIZATION_CATALOG.md must exist")
        text = catalog.read_text(encoding="utf-8")

        required_headers = (
            "ID",
            "Category",
            "Target Component",
            "Optimization",
            "Expected Impact",
            "Dimension",
            "Priority / Risk",
            "Implementation evidence",
        )
        header_lines = [ln for ln in text.splitlines() if ln.strip().startswith("| ID |")]
        self.assertTrue(header_lines, "Optimization tables must include required header")
        for header in header_lines:
            for col in required_headers:
                self.assertIn(col, header)

        opt_ids: list[str] = []
        dims: set[str] = set()
        historical = {f"OPT-{i:03d}" for i in (21, 22, 23, 24, 25, 26, 28, 29, 97)}
        for ln in text.splitlines():
            m = re.match(r"^\|\s*`(OPT-\d{3})`\s*\|", ln.strip())
            if not m:
                continue
            opt_ids.append(m.group(1))
            cells = [
                c.strip().strip("`")
                for c in re.split(r"(?<!\\)\|", ln.strip().strip("|"))
            ]
            self.assertEqual(len(cells), 8, f"Malformed catalog row: {ln}")
            dims.add(cells[5])
            expected = (
                "HISTORICAL_DETERMINISTIC" if m.group(1) in historical
                else "PLANNED_WIRING_NOT_FOUND" if m.group(1) == "OPT-050"
                else "UNVERIFIED"
            )
            self.assertEqual(cells[7], expected, f"Unsupported evidence claim: {m.group(1)}")

        self.assertEqual(set(opt_ids), {f"OPT-{i:03d}" for i in range(1, 109)})
        self.assertEqual(len(opt_ids), len(set(opt_ids)), "OPT-### IDs must be unique")
        self.assertEqual(
            dims,
            {"production", "capability-showcase", "exploratory", "planned"},
            f"Unexpected dimensions in OPTIMIZATION_CATALOG.md: {sorted(dims)}",
        )

    def test_optimization_catalog_voice_planned(self) -> None:
        """Only the voice-related OPT tickets (059, 065, 066, 067, 072) may use 'planned'.
        All other OPT IDs must remain production/capability-showcase/exploratory."""
        repo_root = pathlib.Path(__file__).resolve().parents[3]
        catalog = repo_root / "docs" / "OPTIMIZATION_CATALOG.md"
        self.assertTrue(catalog.exists(), "docs/OPTIMIZATION_CATALOG.md must exist")
        text = catalog.read_text(encoding="utf-8")

        voice_ticket_ids = {"059", "065", "066", "067", "072"}
        voice_dims: dict[str, str] = {}
        all_dims: dict[str, str] = {}

        for ln in text.splitlines():
            m = re.match(r"^\|\s*`(OPT-\d{3})`\s*\|", ln.strip())
            if not m:
                continue
            opt_id = m.group(1)[len("OPT-"):]
            cells = [c.strip().strip("`") for c in re.split(r"(?<!\\)\|", ln.strip().strip("|"))]
            if len(cells) < 6:
                continue
            dim = cells[5]
            all_dims[opt_id] = dim
            if opt_id in voice_ticket_ids:
                voice_ticket_ids.remove(opt_id)
                voice_dims[opt_id] = dim

        # All voice OPT IDs must be present
        self.assertFalse(
            voice_ticket_ids,
            f"Missing voice tickets from catalog: {sorted(voice_ticket_ids)}",
        )

        # Only voice OPTs may use 'planned'
        planned_opt_ids = [oid for oid, d in all_dims.items() if d == "planned"]
        self.assertEqual(
            set(planned_opt_ids),
            {"059", "065", "066", "067", "072"},
            f"Only voice OPT IDs may use 'planned', but found: {sorted(planned_opt_ids)}",
        )

        # Each voice OPT must have 'planned' dimension
        for oid in ("059", "065", "066", "067", "072"):
            self.assertEqual(
                voice_dims[oid],
                "planned",
                f"Voice ticket {oid} must have dimension 'planned', got {voice_dims[oid]!r}",
            )

    def test_containerfile_systemd_unit_parity(self) -> None:
        """ai-hw-probe.service must be in Containerfile COPY list (it's referenced in
        systemctl enable); ai-voice.service must NOT (no /usr/bin/ai-voice binary)."""
        repo_root = pathlib.Path(__file__).resolve().parents[3]
        containerfile = repo_root / "os" / "Containerfile"
        self.assertTrue(containerfile.exists(), "os/Containerfile must exist")
        text = containerfile.read_text(encoding="utf-8")

        # Find COPY lines that reference systemd service files
        copy_lines = [
            ln for ln in text.splitlines()
            if ln.strip().startswith("COPY") and ".service" in ln
        ]
        self.assertTrue(copy_lines, "Containerfile must have COPY lines for .service files")

        all_service_names = set()
        for ln in copy_lines:
            for part in ln.split():
                part = part.strip()
                if part.endswith(".service"):
                    all_service_names.add(part.split("/")[-1])

        # ai-hw-probe.service must be present (referenced in systemctl enable)
        self.assertIn(
            "ai-hw-probe.service",
            all_service_names,
            "ai-hw-probe.service must be in Containerfile COPY list (referenced in systemctl enable)",
        )

        # ai-voice.service must NOT be present (no /usr/bin/ai-voice binary exists yet)
        self.assertNotIn(
            "ai-voice.service",
            all_service_names,
            "ai-voice.service must NOT be in Containerfile COPY list (no /usr/bin/ai-voice binary)",
        )

    def test_offline_ui_elements_and_neural_telemetry_transitions(self) -> None:
        import urllib.error
        import urllib.request

        repo_root = pathlib.Path(__file__).resolve().parents[3]
        ui_dir = repo_root / "studio" / "public"
        for fname in ("index.html", "styles.css", "app.js"):
            content = (ui_dir / fname).read_text(encoding="utf-8")
            self.assertNotIn("http://", content, f"{fname} must not contain http://")
            self.assertNotIn("https://", content, f"{fname} must not contain https://")
        self.assertFalse(
            (repo_root / "tools" / "ai_forge" / "ui").exists(),
            "retired tools/ai_forge/ui must not exist after Studio convergence",
        )
        index_html = (ui_dir / "index.html").read_text(encoding="utf-8")
        self.assertIn("AI-OS Studio", index_html)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "hello.txt").write_text("hi\n", encoding="utf-8")
            (root / "tasks").mkdir(parents=True, exist_ok=True)
            (root / "tasks" / "queue.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "tickets": [
                            {
                                "id": "T-UI",
                                "title": "UI pulse test",
                                "tier": "tier2_builder",
                                "target_files": ["hello.txt"],
                                "goal": "Keep hello.txt valid",
                                "verify_cmd": "python -c \"import sys; sys.exit(0)\"",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            srv = create_server(
                root,
                "127.0.0.1",
                0,
                endpoint="http://127.0.0.1:12349/v1/chat/completions",
                model="qwen3.5-4b-mtp@q4_k_m",
                cpu_endpoint="http://127.0.0.1:8081/v1/chat/completions",
                cpu_model="LFM3-1.7B-Q4_K_M",
            )
            thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            thread.start()
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                port = srv.server_address[1]
                for asset in ("/", "/styles.css", "/app.js"):
                    with opener.open(f"http://127.0.0.1:{port}{asset}", timeout=3) as resp:
                        text = resp.read().decode("utf-8")
                        self.assertEqual(resp.status, 200)
                        self.assertNotIn("http://", text)
                        self.assertNotIn("https://", text)

                with opener.open(f"http://127.0.0.1:{port}/api/state", timeout=3) as resp:
                    idle_state = json.loads(resp.read().decode("utf-8"))
                self.assertIn("cpu_endpoint", idle_state)
                self.assertIn("cpu_model", idle_state)
                self.assertIn("active_jobs", idle_state)
                self.assertIn("learning", idle_state)
                tel = idle_state["telemetry"]
                self.assertEqual(tel["mode"], "ambient")
                self.assertIsInstance(tel["activity_level"], (int, float))
                self.assertEqual({n["layer"] for n in tel["nodes"]}, {0, 1, 2, 3})
                self.assertGreater(len(tel["edges"]), 0)
                rt = idle_state["models_runtime"]
                self.assertEqual(rt["gpu"]["resident_max"], 1)
                self.assertIn("busy", rt["gpu"])
                self.assertEqual(rt["cpu"]["vram_mb"], 0)

                # Plan error cases (400 empty, 404 unknown)
                for bad_payload, expected_code in (({}, 400), ({"ticket_id": "NOPE"}, 404)):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/learning/plan",
                        data=json.dumps(bad_payload).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        opener.open(req, timeout=3)
                    self.assertEqual(ctx.exception.code, expected_code)

                # Valid plan transitions telemetry.mode to "active"
                plan_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/learning/plan",
                    data=json.dumps({"ticket_id": "T-UI"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with opener.open(plan_req, timeout=3) as resp:
                    plan_res = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(resp.status, 200)
                    self.assertTrue(plan_res["ok"])
                    self.assertEqual(len(plan_res["plan"]["steps"]), 5)

                with opener.open(f"http://127.0.0.1:{port}/api/state", timeout=3) as resp:
                    active_state = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(active_state["telemetry"]["mode"], "active")
            finally:
                srv.shutdown()
                srv.server_close()

    def test_learning_planning_signals_and_api(self) -> None:
        import urllib.request

        class RetryPassBackend:
            name = "gpu-retry-mock"
            role = "gpu"
            model = "qwen3.5-4b-mtp@q4_k_m"
            endpoint = "http://127.0.0.1:12349/v1/chat/completions"

            def __init__(self) -> None:
                self.calls = 0

            def health_check(self) -> tuple[bool, str]:
                return True, "ok"

            def generate(self, prompt: str, current_file_content: str | None = None) -> WorkerResult:
                self.calls += 1
                if self.calls == 1:
                    return WorkerResult(True, "no fenced block here", self.model, 20, 5)
                return WorkerResult(True, "```text\nretry_ok\n```", self.model, 25, 10)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "llms.txt").write_text("# test invariants\nVRAM_CAP=5300\n", encoding="utf-8")
            engine = ForgeEngine(repo_root=root)

            # WAL mode & zero-signal summary
            with engine.ledger._connect() as conn:
                mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
                self.assertEqual(str(mode).lower(), "wal")
            empty_sum = engine.ledger.learning_summary()
            self.assertEqual(empty_sum["total_signals"], 0)
            self.assertEqual(empty_sum["first_pass_rate"], 0.0)
            self.assertEqual(empty_sum["ema_reward"], 0.0)

            # plan_ticket guards empty target_files without IndexError
            engine.queue.add(
                TaskTicket(
                    id="T-EMPTY",
                    title="Empty targets",
                    tier="tier2_builder",
                    target_files=[],
                    goal="Should block safely",
                    verify_cmd="python -c \"exit(0)\"",
                )
            )
            empty_plan = engine.plan_ticket("T-EMPTY")
            self.assertEqual(empty_plan["policy_status"], "ESCALATE_CLOUD")
            self.assertEqual(len(empty_plan["steps"]), 5)

            # Multiple 'planned' episodes: only latest gets updated on run_ticket
            (root / "a.txt").write_text("init\n", encoding="utf-8")
            (root / "b.txt").write_text("init\n", encoding="utf-8")
            (root / "c.txt").write_text("init\n", encoding="utf-8")
            (root / "big.txt").write_text("x" * 30_000, encoding="utf-8")
            engine.queue.add(
                TaskTicket(
                    id="T-P1",
                    title="Pass attempt 1",
                    tier="tier2_builder",
                    target_files=["a.txt"],
                    goal="Update a",
                    verify_cmd="python -c \"exit(0)\"",
                )
            )
            engine.queue.add(
                TaskTicket(
                    id="T-P2",
                    title="Pass attempt 2",
                    tier="tier2_builder",
                    target_files=["b.txt"],
                    goal="Update b",
                    verify_cmd="python -c \"assert 'retry_ok' in open('b.txt').read()\"",
                )
            )
            engine.queue.add(
                TaskTicket(
                    id="T-VF",
                    title="Verify fail",
                    tier="tier2_builder",
                    target_files=["c.txt"],
                    goal="Fail verify",
                    verify_cmd="python -c \"import sys; sys.exit(1)\"",
                )
            )
            engine.queue.add(
                TaskTicket(
                    id="T-BG",
                    title="Budget fail",
                    tier="tier2_builder",
                    target_files=["big.txt"],
                    goal="Overflow",
                    verify_cmd="python -c \"exit(0)\"",
                )
            )
            engine.queue.add(
                TaskTicket(
                    id="T-POL",
                    title="Protected path",
                    tier="tier2_builder",
                    target_files=["crates/ai-osd-core/src/intent.rs"],
                    goal="Blocked",
                    verify_cmd="python -c \"exit(0)\"",
                )
            )

            engine.plan_ticket("T-P1", gpu_healthy=True, cpu_healthy=True)
            engine.plan_ticket("T-P1", gpu_healthy=True, cpu_healthy=True)

            r1 = engine.run_ticket("T-P1", DryRunBackend("pass", "ok\n"))
            r2 = engine.run_ticket("T-P2", RetryPassBackend())
            r3 = engine.run_ticket("T-VF", DryRunBackend("fail_verify"))
            r4 = engine.run_ticket("T-BG", DryRunBackend("pass"))
            r5 = engine.run_ticket("T-POL", DryRunBackend("pass"))

            self.assertEqual(r1["reward"], 1.0)
            self.assertEqual(r2["reward"], 0.6)
            self.assertEqual(r3["reward"], -0.4)
            self.assertEqual(r3["error_kind"], "verify_failed")
            self.assertEqual(r4["error_kind"], "budget_exceeded")
            self.assertEqual(r5["error_kind"], "policy_blocked")

            # Verify exactly 1 learning_signals row per run_ticket outcome (5 runs -> 5 rows)
            with engine.ledger._connect() as conn:
                sig_cnt = conn.execute("SELECT COUNT(*) FROM learning_signals").fetchone()[0]
                p1_statuses = [
                    row[0]
                    for row in conn.execute(
                        "SELECT status FROM plan_episodes WHERE ticket_id = 'T-P1' ORDER BY id ASC"
                    ).fetchall()
                ]
            self.assertEqual(sig_cnt, 5)
            self.assertEqual(p1_statuses, ["planned", "passed"])

            ls = engine.get_learning_state()
            self.assertEqual(ls["total_signals"], 5)
            self.assertAlmostEqual(ls["first_pass_rate"], 0.2, places=4)
            self.assertEqual(ls["failure_taxonomy"].get("verify_failed"), 1)
            self.assertEqual(ls["failure_taxonomy"].get("budget_exceeded"), 1)
            self.assertEqual(ls["failure_taxonomy"].get("policy_blocked"), 1)
            self.assertIn("gpu_gateway", ls["route_stats"])
            self.assertIn("dry_run", ls["route_stats"])
            # EMA over [1.0, 0.6, -0.4, -0.8, -0.8] with alpha=0.3
            expected_ema = 1.0
            for val in (0.6, -0.4, -0.8, -0.8):
                expected_ema = 0.3 * val + 0.7 * expected_ema
            self.assertAlmostEqual(ls["ema_reward"], round(expected_ema, 4), places=4)

            srv = create_server(root, "127.0.0.1", 0)
            thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            thread.start()
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                port = srv.server_address[1]
                with opener.open(f"http://127.0.0.1:{port}/api/learning", timeout=3) as resp:
                    api_ls = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(api_ls["total_signals"], 5)
                    self.assertEqual(api_ls["failure_taxonomy"]["budget_exceeded"], 1)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_gpu_cpu_routing_lease_and_settings(self) -> None:
        import urllib.error
        import urllib.request

        # role="cpu" must reject GPU ports :12349 and :8080
        with self.assertRaises(ValueError):
            LocalGatewayBackend(endpoint="http://127.0.0.1:12349/v1/chat/completions", role="cpu")
        with self.assertRaises(ValueError):
            LocalGatewayBackend(endpoint="http://127.0.0.1:8080/v1/chat/completions", role="cpu")

        # Offline route recommendations must stay local with available=False (never tier3_cloud)
        t1 = {"tier": "tier1_scout", "target_files": ["a.txt"], "verify_cmd": "echo ok"}
        t2 = {"tier": "tier2_builder", "target_files": ["a.txt"], "verify_cmd": "echo ok"}
        off1 = recommend_route_for_ticket(t1, gpu_healthy=False, cpu_healthy=False)
        off2 = recommend_route_for_ticket(t2, gpu_healthy=False, cpu_healthy=False)
        self.assertEqual((off1["route"], off1["available"]), ("cpu_router", False))
        self.assertEqual((off2["route"], off2["available"]), ("gpu_gateway", False))
        self.assertEqual(recommend_route_for_ticket(t1, True, True)["route"], "cpu_router")
        self.assertEqual(recommend_route_for_ticket(t2, True, True)["route"], "gpu_gateway")

        gpu_entered = threading.Event()
        gpu_release = threading.Event()

        def make_mock(tag: str, hold_gpu: bool = False):
            class MockLLM(BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def do_GET(self):
                    if self.path == "/health":
                        body = json.dumps({"status": "ok", "tag": tag}).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    self.send_error(404)

                def do_POST(self):
                    n = int(self.headers.get("Content-Length", 0))
                    payload = json.loads(self.rfile.read(n).decode("utf-8"))
                    if payload["model"] != (GPU_MODEL_ID if tag == "gpu" else CPU_MODEL_ID):
                        self.send_error(400)
                        return
                    if hold_gpu:
                        gpu_entered.set()
                        gpu_release.wait(timeout=3.0)
                    body = json.dumps(
                        {
                            "model": GPU_MODEL_ID if tag == "gpu" else CPU_MODEL_ID,
                            "choices": [{"message": {"content": f"```text\nfrom_{tag}\n```"}, "finish_reason": "stop"}],
                            "usage": {"prompt_tokens": 12, "completion_tokens": 6},
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            srv = ThreadingHTTPServer(("127.0.0.1", 0), MockLLM)
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            t.start()
            return srv

        gpu_srv = make_mock("gpu", hold_gpu=True)
        cpu_srv = make_mock("cpu", hold_gpu=False)
        try:
            gpu_ep = f"http://127.0.0.1:{gpu_srv.server_address[1]}/v1/chat/completions"
            cpu_ep = f"http://127.0.0.1:{cpu_srv.server_address[1]}/v1/chat/completions"

            pair = probe_gateway_pair(gpu_endpoint=gpu_ep, cpu_endpoint=cpu_ep, timeout_s=1.0)
            self.assertTrue(pair["gpu"]["healthy"])
            self.assertEqual(pair["gpu"]["resident_max"], 1)
            self.assertTrue(pair["cpu"]["healthy"])
            self.assertEqual(pair["cpu"]["vram_mb"], 0)

            # Verify GPU lease locks during GPU generate while health_check & CPU generate do not block
            gpu_gw = LocalGatewayBackend(endpoint=gpu_ep, model=GPU_MODEL_ID, role="gpu")
            cpu_gw = LocalGatewayBackend(endpoint=cpu_ep, model=CPU_MODEL_ID, role="cpu")
            gpu_out: dict[str, object] = {}

            def run_gpu():
                gpu_out["res"] = gpu_gw.generate("test")

            t_gpu = threading.Thread(target=run_gpu, daemon=True)
            t_gpu.start()
            self.assertTrue(gpu_entered.wait(timeout=2.0))
            self.assertTrue(is_gpu_lease_active())
            ok_h, _ = gpu_gw.health_check(timeout_s=1.0)
            self.assertTrue(ok_h)
            cpu_res = cpu_gw.generate("cpu test")
            self.assertTrue(cpu_res.ok)
            self.assertIn("from_cpu", cpu_res.content)
            gpu_release.set()
            t_gpu.join(timeout=2.0)
            self.assertFalse(is_gpu_lease_active())
            self.assertTrue(gpu_out["res"].ok)

            # Verify webapp /api/settings (:1234 block + cpu preservation) & /api/run auto/cpu/gpu/dry-run
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                for fn in ("t_auto.txt", "t_cpu.txt", "t_gpu.txt", "t_dry.txt"):
                    (root / fn).write_text("init\n", encoding="utf-8")
                (root / "tasks").mkdir(parents=True, exist_ok=True)
                (root / "tasks" / "queue.json").write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "tickets": [
                                {
                                    "id": "T-AUTO",
                                    "title": "Auto tier1 -> cpu",
                                    "tier": "tier1_scout",
                                    "target_files": ["t_auto.txt"],
                                    "goal": "Update",
                                    "verify_cmd": "python -c \"assert 'from_cpu' in open('t_auto.txt').read()\"",
                                },
                                {
                                    "id": "T-CPU",
                                    "title": "Explicit cpu",
                                    "tier": "tier2_builder",
                                    "target_files": ["t_cpu.txt"],
                                    "goal": "Update",
                                    "verify_cmd": "python -c \"assert 'from_cpu' in open('t_cpu.txt').read()\"",
                                },
                                {
                                    "id": "T-GPU",
                                    "title": "Explicit gpu",
                                    "tier": "tier2_builder",
                                    "target_files": ["t_gpu.txt"],
                                    "goal": "Update",
                                    "verify_cmd": "python -c \"assert 'from_gpu' in open('t_gpu.txt').read()\"",
                                },
                                {
                                    "id": "T-DRY",
                                    "title": "Dry run",
                                    "tier": "tier2_builder",
                                    "target_files": ["t_dry.txt"],
                                    "goal": "Keep",
                                    "verify_cmd": "python -c \"exit(0)\"",
                                },
                            ],
                        }
                    ),
                    encoding="utf-8",
                )
                srv = create_server(
                    root,
                    "127.0.0.1",
                    0,
                    endpoint=gpu_ep,
                    model=GPU_MODEL_ID,
                    cpu_endpoint=cpu_ep,
                    cpu_model=CPU_MODEL_ID,
                )
                st = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
                st.start()
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                try:
                    port = srv.server_address[1]
                    # Reject :1234 on both endpoint and cpu_endpoint
                    for bad_body in (
                        {"endpoint": "127.0.0.1:1234/v1/chat/completions"},
                        {"cpu_endpoint": "127.0.0.1:1234/v1/chat/completions"},
                    ):
                        req = urllib.request.Request(
                            f"http://127.0.0.1:{port}/api/settings",
                            data=json.dumps(bad_body).encode("utf-8"),
                            headers={"Content-Type": "application/json"},
                            method="POST",
                        )
                        with self.assertRaises(urllib.error.HTTPError) as ctx:
                            opener.open(req, timeout=3)
                        self.assertEqual(ctx.exception.code, 400)

                    # Partial legacy settings payload must preserve cpu_endpoint and cpu_model
                    part_req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/settings",
                        data=json.dumps({"endpoint": gpu_ep, "model": "gpu-updated"}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with opener.open(part_req, timeout=3) as resp:
                        part_res = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(part_res["model"], "gpu-updated")
                    self.assertEqual(part_res["cpu_endpoint"], cpu_ep)
                    self.assertEqual(part_res["cpu_model"], CPU_MODEL_ID)
                    # Restore the pinned role/model before exercising generation.
                    reset_req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/settings",
                        data=json.dumps({"endpoint": gpu_ep, "model": GPU_MODEL_ID}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with opener.open(reset_req, timeout=3) as resp:
                        self.assertEqual(json.loads(resp.read().decode("utf-8"))["model"], GPU_MODEL_ID)

                    capped_req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/run",
                        data=json.dumps({"ticket_id": "T-GPU", "backend": "auto"}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with (
                        patch.object(srv, "get_gateway_pair", return_value={
                            "gpu": {"healthy": True}, "cpu": {"healthy": False},
                        }),
                        patch("ai_forge.webapp._routing_vram_mb", return_value=4096),
                        patch("ai_forge.webapp._local_backend") as make_backend,
                    ):
                        with opener.open(capped_req, timeout=5) as resp:
                            capped_result = json.loads(resp.read().decode("utf-8"))
                        make_backend.assert_not_called()
                    self.assertEqual(capped_result["status"], "backend_offline")
                    self.assertIn("VRAM cap", capped_result["reason"])

                    for tid, backend_mode, expected_route in (
                        ("T-AUTO", "auto", "cpu_router"),
                        ("T-CPU", "cpu", "cpu_router"),
                        ("T-GPU", "gpu", "gpu_gateway"),
                        ("T-DRY", "dry-run", "dry_run"),
                    ):
                        run_req = urllib.request.Request(
                            f"http://127.0.0.1:{port}/api/run",
                            data=json.dumps({"ticket_id": tid, "backend": backend_mode}).encode("utf-8"),
                            headers={"Content-Type": "application/json"},
                            method="POST",
                        )
                        with opener.open(run_req, timeout=5) as resp:
                            run_res = json.loads(resp.read().decode("utf-8"))
                        self.assertEqual(run_res["status"], "passed", f"{tid} failed: {run_res}")
                        self.assertEqual(run_res["route"], expected_route)
                finally:
                    srv.shutdown()
                    srv.server_close()
        finally:
            gpu_release.set()
            gpu_srv.shutdown()
            gpu_srv.server_close()
            cpu_srv.shutdown()
            cpu_srv.server_close()

    def test_repo_structural_constraints(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[3]
        ai_forge_dir = repo_root / "tools" / "ai_forge"
        actual_py = sorted(
            p.relative_to(ai_forge_dir).as_posix() for p in ai_forge_dir.rglob("*.py")
        )
        expected_py = sorted(
            [
                "__init__.py",
                "backends.py",
                "bench_db.py",
                "bench_gatekeeper.py",
                "bench_parallel.py",
                "bench_combinations.py",
                "bench_telemetry.py",
                "build_runner.py",
                "cli.py",
                "cto/__init__.py",
                "cto/checkpoint.py",
                "cto/cli.py",
                "cto/core.py",
                "cto/review_pack.py",
                "discovery.py",
                "egress.py",
                "engine.py",
                "escalation.py",
                "guide.py",
                "governor.py",
                "governor_broker.py",
                "governor_client.py",
                "governor_ipc.py",
                "governor_inventory.py",
                "governor_gateway.py",
                "governor_collectors.py",
                "governor_forge_native.py",
                "governor_lmstudio_native.py",
                "governor_studio_collector.py",
                "governor_studio_native.py",
                "governor_jobs.py",
                "governor_managed.py",
                "governor_reservations.py",
                "governor_telemetry.py",
                "governor_windows_claim_contract.py",
                "governor_windows_store_lease.py",
                "governor_windows_store_provision.py",
                "governor_windows_fixture.py",
                "governor_windows_principal.py",
                "governor_windows_harness.py",
                "governor_windows_service_plan.py",
                "w3b_lifecycle_build.py",
                "heal.py",
                "judge.py",
                "layers.py",
                "ledger.py",
                "model_manager.py",
                "policy.py",
                "provider_advice.py",
                "provider_quota.py",
                "provider_wire.py",
                "queue.py",
                "research.py",
                "r4_shadow.py",
                "research_radar.py",
                "router.py",
                "self_upgrade.py",
                "upgrade.py",
                "webapp.py",
                "tests/check_pending.py",
                "tests/test_ai_forge.py",
                "tests/test_bench_combinations.py",
                "tests/test_bench_db.py",
                "tests/test_bench_gatekeeper.py",
                "tests/test_bench_parallel.py",
                "tests/test_bench_telemetry.py",
                "tests/test_build_runner.py",
                "tests/test_cto.py",
                "tests/test_discovery_and_upgrade.py",
                "tests/test_eaa_f11_retention.py",
                "tests/test_eaa_landlock.py",
                "tests/test_eaa_lane_isolation.py",
                "tests/test_eaa_native_write_scope.py",
                "tests/test_eaa_opencode_deny_guest.py",
                "tests/test_eaa_opencode_deny_wire.py",
                "tests/test_eaa_opencode_guest.py",
                "tests/test_eaa_opencode_mock_wire.py",
                "tests/test_eaa_opencode_native.py",
                "tests/test_eaa_opencode_offer_guest.py",
                "tests/test_egress.py",
                "tests/test_governor.py",
                "tests/test_governor_broker.py",
                "tests/test_governor_lifecycle.py",
                "tests/test_governor_client.py",
                "tests/test_governor_ipc.py",
                "tests/test_governor_inventory.py",
                "tests/test_governor_gateway.py",
                "tests/test_governor_collectors.py",
                "tests/test_governor_studio_collector.py",
                "tests/test_governor_jobs.py",
                "tests/test_governor_managed.py",
                "tests/test_governor_planning.py",
                "tests/test_governor_reservations.py",
                "tests/test_governor_telemetry.py",
                "tests/test_governor_windows_claim_contract.py",
                "tests/test_governor_windows_store_lease.py",
                "tests/test_governor_windows_empty_init.py",
                "tests/test_governor_windows_store_provision.py",
                "tests/test_governor_windows_fixture.py",
                "tests/test_governor_windows_principal.py",
                "tests/test_governor_windows_service_plan.py",
                "tests/test_governor_windows_w2_launcher.py",
                "tests/test_governor_windows_w3_contract.py",
                "tests/test_governor_windows_w3_guards.py",
                "tests/test_governor_windows_w3a_launcher.py",
                "tests/test_governor_windows_w3b_contract.py",
                "tests/test_governor_windows_w3b_stage_observation_bridge.py",
                "tests/test_governor_windows_w3b_stage_observation_gate.py",
                "tests/test_governor_windows_w3b_stage_observation_relay.py",
                "tests/test_governor_windows_w3b_stage_frame.py",
                "tests/test_governor_windows_w3b_stage_frame_csharp.py",
                "tests/test_governor_windows_w3b_stage_frame_cpp.py",
                "tests/w3b_stage_frame_reference.py",
                "tests/test_governor_windows_w3b_stage_receipt.py",
                "tests/test_governor_windows_w3b_startup.py",
                "tests/test_governor_windows_w3b_lifecycle_build.py",
                "tests/test_governor_windows_w3b_normal_sampling.py",
                "tests/test_governor_windows_w3b_parent_consent.py",
                "tests/test_governor_windows_w3b_manifest_v2.py",
                "tests/test_governor_windows_w3b_prepare_exit.py",
                "tests/test_governor_windows_w3c_contract.py",
                "tests/test_governor_windows_w3c_journal.py",
                "tests/test_layers.py",
                "tests/test_judge.py",
                "tests/test_model_manager.py",
                "tests/test_preboot_gates.py",
                "tests/test_provider_advice.py",
                "tests/test_research.py",
                "tests/test_research_radar.py",
                "tests/test_r4_shadow.py",
                "tests/test_studio_mcp.py",
            ]
        )
        self.assertEqual(actual_py, expected_py)

        cargo_toml = (repo_root / "crates" / "ai-osd-core" / "Cargo.toml").read_text(encoding="utf-8")
        deps_tail = cargo_toml.split("[dependencies]", 1)[1]
        deps_lines = []
        for ln in deps_tail.splitlines():
            s = ln.strip()
            if s.startswith("["):
                break
            if s and not s.startswith("#"):
                deps_lines.append(s)
        self.assertEqual(deps_lines, [], "crates/ai-osd-core default [dependencies] must remain empty")

        linux_header = "[target.'cfg(target_os = \"linux\")'.dependencies]"
        if linux_header in cargo_toml:
            linux_tail = cargo_toml.split(linux_header, 1)[1]
            for ln in linux_tail.splitlines():
                s = ln.strip()
                if s.startswith("["):
                    break
                if s and not s.startswith("#"):
                    self.assertIn("optional = true", s, f"Linux dep must be optional: {s}")


    def test_sprint_pr_supervision_and_math_formulas(self) -> None:
        import math
        import urllib.request

        from ai_forge.ledger import compute_efficiency_metrics, compute_ucb1_score

        expected_ucb = 0.8 + 0.6 * math.sqrt(math.log(10.0 + 1.0) / (2.0 + 1.0))
        self.assertAlmostEqual(compute_ucb1_score(0.8, 2, 10, c=0.6), expected_ucb, places=6)
        self.assertGreater(
            compute_ucb1_score(0.5, 0, 10),
            compute_ucb1_score(0.5, 8, 10),
        )

        eff = compute_efficiency_metrics(10_000, 5_000, 2)
        self.assertAlmostEqual(eff["savings_efficiency_pct"], (10_000 / 15_000) * 100.0, places=2)
        self.assertAlmostEqual(eff["local_leverage_ratio"], 2.0, places=4)
        zero_eff = compute_efficiency_metrics(0, 0, 0)
        self.assertEqual(zero_eff["savings_efficiency_pct"], 0.0)
        self.assertEqual(zero_eff["local_leverage_ratio"], 0.0)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "tasks").mkdir(parents=True)
            (root / "os" / "scripts").mkdir(parents=True)
            (root / "os" / "scripts" / "sample.sh").write_bytes(b"#!/usr/bin/env bash\necho ok\n")
            (root / "tasks" / "queue.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "tickets": [
                            {
                                "id": "L-01",
                                "title": "Escalated seed",
                                "tier": "tier2_builder",
                                "target_files": ["os/scripts/sample.sh"],
                                "goal": "Keep LF",
                                "verify_cmd": "python -c \"exit(0)\"",
                                "status": "escalated",
                                "attempts": 2,
                                "last_error": "boom",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            srv = create_server(root, "127.0.0.1", 0)
            st = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            st.start()
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                port = srv.server_address[1]

                def post_json(route: str, payload: dict) -> dict:
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}{route}",
                        data=json.dumps(payload).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with opener.open(req, timeout=5) as resp:
                        return json.loads(resp.read().decode("utf-8"))

                # Headless API banner & zero external URLs (UI converged to studio/)
                with opener.open(f"http://127.0.0.1:{port}/", timeout=3) as resp:
                    html = resp.read().decode("utf-8")
                self.assertIn("AI-OS Studio", html)
                self.assertNotIn("http://", html)
                self.assertNotIn("https://", html)

                with opener.open(f"http://127.0.0.1:{port}/api/performance", timeout=3) as resp:
                    self.assertEqual(json.load(resp)["static_asset_cache_entries"], 0)

                # /api/learning includes math formulas, UCB1 scores, route_health, and efficiency
                with opener.open(f"http://127.0.0.1:{port}/api/learning", timeout=3) as resp:
                    learn = json.loads(resp.read().decode("utf-8"))
                self.assertIn("ucb1_scores", learn)
                self.assertIn("route_health", learn)
                self.assertIn("efficiency", learn)
                self.assertIn("formulas", learn)
                self.assertIn("ucb1", learn["formulas"])

                # /api/sprint/live starts idle
                with opener.open(f"http://127.0.0.1:{port}/api/sprint/live", timeout=3) as resp:
                    live0 = json.loads(resp.read().decode("utf-8"))
                self.assertFalse(live0["running"])
                self.assertEqual(live0["stage"], "idle")

                # /api/sprint/create preset (tier0_audit) + duplicate prevention + phase3-build + custom
                p_res = post_json("/api/sprint/create", {"preset": "os-layering"})
                self.assertTrue(p_res["ok"])
                self.assertEqual(len(p_res["created"]), 2)
                self.assertEqual(p_res["created"][0]["id"], "L-02")
                self.assertEqual(p_res["created"][0]["tier"], "tier0_audit")

                p_dup = post_json("/api/sprint/create", {"preset": "os-layering"})
                self.assertEqual(len(p_dup["created"]), 0)
                self.assertEqual(len(p_dup["reused"]), 2)

                (root / "os" / "systemd").mkdir(parents=True)
                (root / "os" / "systemd" / "ai-os-thermal-guard.service").write_text("[Unit]\n", encoding="utf-8")
                b_res = post_json("/api/sprint/create", {"preset": "phase3-build"})
                self.assertTrue(b_res["ok"])
                self.assertEqual(len(b_res["created"]), 3)
                self.assertEqual(b_res["created"][0]["tier"], "tier2_builder")
                # Must skip the file that already exists on disk and advance to the next unbuilt item
                created_files = [t["target_files"][0] for t in b_res["created"]]
                self.assertNotIn("os/systemd/ai-os-thermal-guard.service", created_files)
                self.assertIn("os/scripts/ai-os-boot-verify.sh", created_files)

                c_res = post_json(
                    "/api/sprint/create",
                    {
                        "preset": "custom",
                        "title": "Custom LF check",
                        "file": "os/scripts/sample.sh",
                        "goal": "Ensure clean script",
                    },
                )
                self.assertTrue(c_res["ok"])
                self.assertEqual(c_res["created"][0]["id"], "L-07")

                # tier0_audit permits read-only policy checks on protected paths (intent.rs)
                audit_ticket = {
                    "tier": "tier0_audit",
                    "target_files": ["crates/ai-osd-core/src/intent.rs"],
                    "verify_cmd": "cargo test -p ai-osd-core intent::tests",
                }
                self.assertEqual(validate_ticket_for_local(audit_ticket), [])
                self.assertEqual(
                    recommend_route_for_ticket(audit_ticket, gpu_healthy=False, cpu_healthy=False)["route"],
                    "tier0_local",
                )

                # /api/sprint/retry-failed resets L-01
                r_res = post_json("/api/sprint/retry-failed", {})
                self.assertEqual(r_res["reset_ids"], ["L-01"])

                # /api/sprint/run executes L-01 (dry-run) and L-02 (tier0_audit, 0 tokens)
                run_res = post_json("/api/sprint/run", {"backend": "dry-run", "limit": 2})
                self.assertTrue(run_res["ok"])
                self.assertEqual(
                    run_res["pipeline"],
                    ["scout", "builder", "supervisor", "escalation"],
                )
                self.assertEqual(len(run_res["results"]), 2)
                self.assertTrue(run_res["results"][0]["supervisor"]["ok"])
                self.assertEqual(run_res["results"][1]["route"], "tier0_local")

                # /api/sprint/run async mode streams live state to completion
                async_res = post_json(
                    "/api/sprint/run", {"backend": "dry-run", "limit": 1, "async": True}
                )
                self.assertTrue(async_res["ok"])
                self.assertTrue(async_res["started"])
                deadline = time.monotonic() + 10.0
                live_end: dict = {}
                while time.monotonic() < deadline:
                    with opener.open(f"http://127.0.0.1:{port}/api/sprint/live", timeout=3) as resp:
                        live_end = json.loads(resp.read().decode("utf-8"))
                    if not live_end.get("running"):
                        break
                    time.sleep(0.1)
                self.assertFalse(live_end.get("running", True))
                self.assertEqual(live_end.get("completed_count"), 1)
                self.assertTrue(len(live_end.get("events") or []) >= 1)

                # /api/git/status & /api/git/pr (dry_run)
                with opener.open(f"http://127.0.0.1:{port}/api/git/status", timeout=5) as resp:
                    gs = json.loads(resp.read().decode("utf-8"))
                self.assertIn("branch", gs)
                self.assertIn("ahead", gs)
                self.assertIn("dirty_count", gs)

                pr = post_json("/api/git/pr", {"draft": True, "dry_run": True, "title": "Test Draft PR"})
                self.assertTrue(pr["ok"])
                self.assertTrue(pr["dry_run"])
                self.assertTrue(pr["draft"])
                self.assertEqual(pr["title"], "Test Draft PR")
                self.assertTrue(any("gh pr create --draft" in cmd for cmd in pr["commands"]))
            finally:
                srv.shutdown()
                srv.server_close()

    def test_probe_hardware_frames_for_missing_and_saved_profile(self) -> None:

        root = pathlib.Path(__file__).resolve().parents[3]
        binary = root / "target" / "debug" / ("ai-osd.exe" if os.name == "nt" else "ai-osd")
        method = "org.aios.Engine.ProbeHardware"

        def probe(runtime_dir):
            output = subprocess.run(
                [binary, "--serve-stdio", "--runtime-dir", runtime_dir],
                input=json.dumps({"method": method, "params": {}}) + "\n",
                text=True, capture_output=True, check=True, timeout=10,
            ).stdout
            self.assertEqual(len(output.splitlines()), 1)
            response = json.loads(output)
            self.assertEqual(set(response), {"method", "ok", "result"})
            self.assertEqual(response["method"], method)
            self.assertTrue(response["ok"])
            return response["result"]

        with tempfile.TemporaryDirectory() as runtime_dir:
            profile = probe(runtime_dir)
            self.assertIs(profile.pop("simulated"), True)
            self.assertEqual(profile["vram_cap_mb"], 5300)
            profile.update(external_dgpu_display=True, vram_cap_mb=4800)
            (pathlib.Path(runtime_dir) / "hardware.json").write_text(
                json.dumps(profile, indent=2), encoding="utf-8"
            )
            self.assertEqual(probe(runtime_dir), {**profile, "simulated": False})

    def test_libaios_python_sdk_calls_ai_osd_stdio(self) -> None:
        import importlib.util
        import os

        repo_root = pathlib.Path(__file__).resolve().parents[3]
        sdk_path = repo_root / "sdk" / "python" / "libaios.py"
        self.assertTrue(sdk_path.exists())
        self.assertNotIn(b"\r", sdk_path.read_bytes())

        spec = importlib.util.spec_from_file_location("libaios", sdk_path)
        self.assertIsNotNone(spec)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        bin_name = "ai-osd.exe" if os.name == "nt" else "ai-osd"
        bin_path = repo_root / "target" / "debug" / bin_name
        self.assertTrue(bin_path.exists(), f"missing compiled ai-osd binary: {bin_path}")

        status = mod.AiosClient.call_stdio(bin_path, mod.METHOD_GET_STATUS, {})
        self.assertTrue(status["ok"])
        self.assertEqual(status["result"]["status"], "serving")

        hardware = mod.AiosClient.call_stdio(bin_path, mod.METHOD_PROBE_HARDWARE, {})
        self.assertTrue(hardware["ok"])
        self.assertIsInstance(hardware["result"]["simulated"], bool)
        self.assertIn("vram_cap_mb", hardware["result"])

        exfil = mod.AiosClient.call_stdio(
            bin_path,
            mod.METHOD_EVALUATE_INTENT,
            {
                "verb": "network_connect",
                "target": "evil.example:443",
                "tainted": True,
                "secret_read": True,
            },
        )
        self.assertTrue(exfil["ok"])
        self.assertEqual(exfil["result"]["decision"], "DENY_SECRET_EXFILTRATION")

        with tempfile.TemporaryDirectory() as rt_dir:
            yld = mod.AiosClient.call_stdio(
                bin_path,
                mod.METHOD_YIELD_VRAM,
                {},
                priority=3,
                runtime_dir=rt_dir,
                no_host_yield=True,
            )
            # Fixture-only stdio mode must never invoke /usr/bin/ai-os-gaming-yield.
            result = yld["result"]
            self.assertFalse(yld["ok"], f"fixture-only yield must fail closed: {yld}")
            self.assertFalse(result["yielded"])
            self.assertIn("elapsed_ms", result)
            self.assertIsNone(result["ai_vram_mb"])

            missing_rt = pathlib.Path(rt_dir) / "does-not-exist"
            missing_yld = mod.AiosClient.call_stdio(
                bin_path,
                mod.METHOD_YIELD_VRAM,
                {},
                priority=3,
                runtime_dir=missing_rt,
                no_host_yield=True,
            )
            self.assertFalse(missing_yld["ok"], f"missing runtime_dir must fail closed: {missing_yld}")
            self.assertEqual(missing_yld["result"].get("error"), "breaker_persistence_failed")

        plan = mod.AiosClient.call_stdio(
            bin_path,
            mod.METHOD_SELECT_INFERENCE_PLAN,
            {
                "difficulty": "architectural",
                "context": "crates/ai-osd/src/main.rs",
                "external_display": False,
                "on_ac_power": True,
            },
        )
        self.assertTrue(plan["ok"])
        self.assertEqual(plan["result"]["preset"], "deep-architect")
        self.assertEqual(plan["result"]["lora_name"], "rust-systems")
        self.assertEqual(plan["result"]["offload_advisory"], "VRAM_RESIDENT")

        with tempfile.TemporaryDirectory() as tainted_dir:
            (pathlib.Path(tainted_dir) / "taint.state").write_text(
                "TAINT_EXTERNAL\n", encoding="utf-8"
            )
            forced = mod.AiosClient.call_stdio(
                bin_path,
                mod.METHOD_SCOPED_WRITE_FILE,
                {"path": "/var/lib/ai-os/test.txt", "content": "x", "tainted": False},
                runtime_dir=tainted_dir,
            )
            self.assertFalse(forced["ok"])
            self.assertEqual(forced["result"]["error"], "require_human_approval")

            legacy = mod.AiosClient.call_stdio(
                bin_path,
                mod.METHOD_SCOPED_WRITE_FILE,
                {"path": "/var/lib/aios/test.txt", "content": "x"},
                runtime_dir=tainted_dir,
            )
            self.assertFalse(legacy["ok"])
            self.assertEqual(legacy["result"]["error"], "invalid_path")

    def test_compiler_oracle_best_of_n_recovers_on_later_candidate(self) -> None:
        from ai_forge.engine import ORACLE_RETRY_TEMPS

        class SequenceOracleBackend:
            name = "mock-oracle"
            model = "qwen3.5-4b-mtp"

            def __init__(self) -> None:
                self.temps: list[float] = []
                self.min_ps: list[float] = []

            def health_check(self) -> tuple[bool, str]:
                return True, "mock oracle ready"

            def generate(
                self,
                prompt: str,
                current_file_content: str | None = None,
                *,
                temperature: float = 0.15,
                min_p: float = 0.05,
            ) -> WorkerResult:
                del prompt, current_file_content
                self.temps.append(temperature)
                self.min_ps.append(min_p)
                # Candidate 1 (attempt 1) fails; candidate 2 (attempt 2, T=0.25) fails;
                # candidate 3 (attempt 2, T=0.55) passes â€” candidate 4 (T=0.80) must NOT run.
                if len(self.temps) <= 2:
                    return WorkerResult(True, "```text\nBAD\n```", self.model, 100, 10)
                return WorkerResult(True, "```text\nGOOD_ORACLE\n```", self.model, 100, 10)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "target.txt").write_text("ORIG\n", encoding="utf-8")
            eng = ForgeEngine(root)
            eng.queue.add(
                TaskTicket(
                    id="O-01",
                    title="Oracle recovery",
                    tier="tier2_builder",
                    target_files=["target.txt"],
                    goal="Write GOOD_ORACLE",
                    verify_cmd="python -c \"assert 'GOOD_ORACLE' in open('target.txt').read()\"",
                )
            )
            backend = SequenceOracleBackend()
            res = eng.run_ticket("O-01", backend)
            self.assertEqual(res["status"], "passed")
            self.assertEqual(res["attempts"], 2)
            self.assertEqual(res["oracle_candidates_tried"], 2)
            self.assertEqual(backend.temps, [0.15, ORACLE_RETRY_TEMPS[0], ORACLE_RETRY_TEMPS[1]])
            self.assertEqual(backend.min_ps, [0.05, 0.05, 0.05])
            self.assertIn("GOOD_ORACLE", (root / "target.txt").read_text(encoding="utf-8"))

    def test_auto_sprint_autopilot_and_schedule(self) -> None:
        import urllib.request

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "tasks").mkdir(parents=True)
            (root / "os" / "scripts").mkdir(parents=True)
            (root / "os" / "systemd").mkdir(parents=True)
            (root / "os" / "systemd" / "ai-os-thermal-guard.service").write_text("[Unit]\n", encoding="utf-8")
            (root / "os" / "scripts" / "sample.sh").write_bytes(b"#!/usr/bin/env bash\necho ok\n")
            (root / "tasks" / "queue.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "tickets": [
                            {
                                "id": "L-01",
                                "title": "Seed dry-run ticket",
                                "tier": "tier2_builder",
                                "target_files": ["os/scripts/sample.sh"],
                                "goal": "Keep LF",
                                "verify_cmd": "python -c \"exit(0)\"",
                                "status": "pending",
                                "attempts": 0,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            srv = create_server(root, "127.0.0.1", 0)
            st = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            st.start()
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                port = srv.server_address[1]

                def post_json(route: str, payload: dict) -> dict:
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}{route}",
                        data=json.dumps(payload).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with opener.open(req, timeout=5) as resp:
                        return json.loads(resp.read().decode("utf-8"))

                # Headless API banner & zero external URLs (UI converged to studio/)
                with opener.open(f"http://127.0.0.1:{port}/", timeout=3) as resp:
                    html = resp.read().decode("utf-8")
                self.assertIn("AI-OS Studio", html)
                self.assertNotIn("http://", html)
                self.assertNotIn("https://", html)

                # /api/sprint/auto-generate skips existing files
                gen = post_json("/api/sprint/auto-generate", {"limit": 2})
                self.assertTrue(gen["ok"])
                self.assertEqual(len(gen["created"]), 2)
                gen_files = [t["target_files"][0] for t in gen["created"]]
                self.assertNotIn("os/systemd/ai-os-thermal-guard.service", gen_files)

                # /api/sprint/autopilot runs L-01 -> LF check -> pr_preview -> stage=done
                with patch.object(srv, "_publish_draft") as publish:
                    ap = post_json(
                        "/api/sprint/autopilot",
                        {
                            "backend": "dry-run",
                            "limit": 1,
                            "auto_pr": True,
                            "skip_ci": True,
                            "async": False,
                        },
                    )
                    publish.assert_not_called()
                self.assertTrue(ap["ok"])
                self.assertIsNone(ap["ci_ok"])
                self.assertTrue(ap["ci_skipped"])
                self.assertIn("**SKIPPED**", ap["pr_preview"]["body"])
                self.assertEqual(len(ap["results"]), 1)
                self.assertEqual(ap["results"][0]["status"], "passed")
                self.assertIsNotNone(ap["pr_preview"])
                self.assertTrue(ap["pr_preview"]["draft"])
                self.assertEqual(ap["live"]["stage"], "done")

                # /api/sprint/schedule GET/POST persists & clamps interval_min
                with opener.open(f"http://127.0.0.1:{port}/api/sprint/schedule", timeout=3) as resp:
                    s0 = json.loads(resp.read().decode("utf-8"))
                self.assertFalse(s0["enabled"])

                s_low = post_json("/api/sprint/schedule", {"enabled": True, "interval_min": 5, "auto_pr": True})
                self.assertTrue(s_low["enabled"])
                self.assertEqual(s_low["interval_min"], 15)
                self.assertTrue(s_low["auto_pr"])

                s_high = post_json("/api/sprint/schedule", {"enabled": False, "interval_min": 9999})
                self.assertFalse(s_high["enabled"])
                self.assertEqual(s_high["interval_min"], 1440)
                updated = post_json("/api/sprint/schedule", {"interval_min": "bad", "backend": "CPU", "last_run_at": 1})
                self.assertEqual(updated["interval_min"], 1440)
                self.assertEqual(updated["backend"], "cpu")
                self.assertEqual(updated["last_run_at"], s_high["last_run_at"])
                self.assertEqual(srv.schedule_snapshot()["backend"], "cpu")
            finally:
                srv.shutdown()
                srv.server_close()

    def test_local_gateway_updates_disables_reasoning_and_falls_back(self) -> None:
        captured: list[dict] = []
        reject = {"enabled": True}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                payload = json.loads(self.rfile.read(n).decode("utf-8"))
                captured.append(payload)
                if reject["enabled"] and "reasoning_effort" in payload:
                    body = json.dumps(
                        {
                            "error": {
                                "type": "invalid_request_error",
                                "message": "Unknown parameter: reasoning_effort",
                            }
                        }
                    ).encode()
                    self.send_response(400)
                else:
                    body = json.dumps(
                        {
                            "model": GPU_MODEL_ID,
                            "choices": [{"message": {"content": "```text\nUPDATED\n```"}, "finish_reason": "stop"}],
                            "usage": {"prompt_tokens": 10, "completion_tokens": 4},
                        }
                    ).encode()
                    self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            port = srv.server_address[1]
            endpoint = f"http://127.0.0.1:{port}/v1/chat/completions"
            reject["enabled"] = False
            gw = LocalGatewayBackend(endpoint=endpoint, model="qwen3.5-4b-mtp@q4_k_m")
            res = gw.generate("build it")
            self.assertTrue(res.ok)
            self.assertEqual(captured[-1]["reasoning_effort"], "none")
            self.assertIn("temperature", captured[-1])
            self.assertIn("min_p", captured[-1])

            captured.clear()
            reject["enabled"] = True
            gw_fallback = LocalGatewayBackend(
                endpoint=endpoint, model="qwen3.5-4b-mtp@q4_k_m", reasoning_effort="none"
            )
            res2 = gw_fallback.generate("build it")
            self.assertTrue(res2.ok)
            self.assertEqual(len(captured), 2)
            self.assertIn("reasoning_effort", captured[0])
            self.assertNotIn("reasoning_effort", captured[1])

            with self.assertRaises(ValueError):
                LocalGatewayBackend(endpoint=endpoint, reasoning_effort="extreme")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_cli_saved_settings_and_defaults_align_with_local_gateway(self) -> None:
        from types import SimpleNamespace
        from unittest import mock

        from ai_forge.cli import _resolve_gateway_config
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {}, clear=True):
            root = pathlib.Path(td)
            args = SimpleNamespace(endpoint="", model="", cpu_endpoint="", cpu_model="")
            # No saved settings: align with policy defaults (:12349 / qwen), never dead :8080 daily-flow.
            gpu_ep, gpu_model, cpu_ep, cpu_model = _resolve_gateway_config(args, root)
            self.assertEqual(gpu_ep, GPU_DEFAULT_ENDPOINT)
            self.assertEqual(gpu_model, "qwen3.5-4b-mtp@q4_k_m")
            self.assertEqual(cpu_ep, CPU_DEFAULT_ENDPOINT)
            self.assertEqual(cpu_model, CPU_MODEL_ID)

            settings = root / "tools" / "ai_forge" / "state" / "settings.json"
            settings.parent.mkdir(parents=True, exist_ok=True)
            settings.write_text(
                json.dumps({"endpoint": "http://127.0.0.1:12349/v1/chat/completions", "model": "saved-model"}),
                encoding="utf-8",
            )
            gpu_ep, gpu_model, _, _ = _resolve_gateway_config(args, root)
            self.assertEqual(gpu_ep, "http://127.0.0.1:12349/v1/chat/completions")
            self.assertEqual(gpu_model, "saved-model")

            cli_args = SimpleNamespace(
                endpoint="http://127.0.0.1:9999/v1/chat/completions", model="cli-model", cpu_endpoint="", cpu_model=""
            )
            gpu_ep, gpu_model, _, _ = _resolve_gateway_config(cli_args, root)
            self.assertEqual(gpu_ep, "http://127.0.0.1:9999/v1/chat/completions")
            self.assertEqual(gpu_model, "cli-model")

    def test_cli_auto_run_and_batch_stop_before_backend_when_unavailable(self) -> None:
        import contextlib
        import io

        from ai_forge.cli import main as cli_main

        with tempfile.TemporaryDirectory() as td:
            engine = self._make_engine(pathlib.Path(td))
            for ticket_id in ("T-CLI-OFFLINE", "T-CLI-NEXT"):
                engine.queue.add(TaskTicket(
                    id=ticket_id,
                    title="Offline route fixture",
                    tier="tier2_builder",
                    target_files=["fixture.txt"],
                    goal="Update fixture",
                    verify_cmd="echo ok",
                ))

            for command in (["run", "T-CLI-OFFLINE"], ["batch", "--limit", "2"]):
                with self.subTest(command=command):
                    output = io.StringIO()
                    with (
                        patch("ai_forge.cli.ForgeEngine", return_value=engine),
                        patch("ai_forge.cli.probe_gateway_pair", return_value={
                            "gpu": {"healthy": False}, "cpu": {"healthy": False},
                        }) as probe,
                        patch("ai_forge.cli.LocalGatewayBackend") as cli_backend,
                        patch("ai_forge.engine.LocalGatewayBackend") as engine_backend,
                        patch.object(engine, "_execute_with_backend") as execute,
                        contextlib.redirect_stdout(output),
                    ):
                        status = cli_main([
                            *command, "--route", "auto",
                            "--endpoint", "http://127.0.0.1:19090/v1/chat/completions",
                            "--cpu-endpoint", "http://127.0.0.1:19091/v1/chat/completions",
                        ])
                    probe.assert_called_once()
                    cli_backend.assert_not_called()
                    engine_backend.assert_not_called()
                    execute.assert_not_called()
                    self.assertEqual(status, 1)
                    result = json.loads(output.getvalue())
                    expected = {
                        "ticket_id": "T-CLI-OFFLINE",
                        "status": "backend_offline",
                        "reason": "tier2_builder prefers gpu_gateway but both GPU and CPU offline",
                        "route": "gpu_gateway",
                    }
                    self.assertEqual(result, expected if command[0] == "run" else [expected])
                    for ticket in engine.queue.list_tickets():
                        self.assertEqual((ticket.status, ticket.attempts), ("pending", 0))

    def test_local_routes_stay_coherent_and_match_pinned_runtime_models(self) -> None:
        profiles_dir = pathlib.Path(__file__).resolve().parents[1] / "profiles"
        lfm_profile = json.loads((profiles_dir / "lfm3-1.7b-single.json").read_text(encoding="utf-8"))
        qwen_profile = json.loads((profiles_dir / "qwen35-4b-single.json").read_text(encoding="utf-8"))
        self.assertEqual(lfm_profile["models"][0]["model"], CPU_MODEL_ID)
        self.assertEqual(qwen_profile["models"][0]["model"], GPU_MODEL_ID)
        self.assertEqual(
            {cap["model_id"] for cap in MODEL_CAPABILITIES.values()},
            {CPU_MODEL_ID, GPU_MODEL_ID},
        )

        # tier2_builder preference override used to flip only the route label while
        # leaving the CPU model/endpoint/VRAM attached to a gpu_gateway result.
        simple_t2 = {"tier": "tier2_builder", "target_files": ["a.txt"], "verify_cmd": "echo ok"}
        rec_t2 = recommend_route_for_ticket(simple_t2, gpu_healthy=True, cpu_healthy=True)
        self.assertEqual(rec_t2["route"], "gpu_gateway")
        self.assertEqual(rec_t2["model_id"], GPU_MODEL_ID)
        self.assertEqual(rec_t2["endpoint"], GPU_DEFAULT_ENDPOINT)
        self.assertGreater(rec_t2["vram_mb"], 0)

        # tier1_scout preference override to CPU must carry the CPU record end-to-end.
        complex_t1 = {
            "tier": "tier1_scout",
            "target_files": ["a.txt"],
            "goal": "security auth audit review",
            "verify_cmd": "echo ok",
        }
        rec_t1 = recommend_route_for_ticket(complex_t1, gpu_healthy=True, cpu_healthy=True)
        self.assertEqual(rec_t1["route"], "cpu_router")
        self.assertEqual(rec_t1["model_id"], CPU_MODEL_ID)
        self.assertEqual(rec_t1["endpoint"], CPU_DEFAULT_ENDPOINT)
        self.assertEqual(rec_t1["vram_mb"], 0)

        # VRAM cap below the 4,400 MB GPU model must block the GPU override and fallback.
        rec_capped_t2 = recommend_route_for_ticket(
            simple_t2, gpu_healthy=True, cpu_healthy=True, vram_cap_mb=4096
        )
        self.assertEqual(rec_capped_t2["route"], "cpu_router")
        self.assertEqual(rec_capped_t2["model_id"], CPU_MODEL_ID)
        self.assertEqual(rec_capped_t2["endpoint"], CPU_DEFAULT_ENDPOINT)
        self.assertEqual(rec_capped_t2["vram_mb"], 0)

        complex_t2 = {
            "tier": "tier2_builder",
            "target_files": ["a.txt"],
            "goal": "security auth audit review",
            "verify_cmd": "echo ok",
        }
        rec_capped_complex = recommend_route_for_ticket(
            complex_t2, gpu_healthy=True, cpu_healthy=True, vram_cap_mb=4096
        )
        self.assertEqual(rec_capped_complex["route"], "cpu_router")
        self.assertEqual(rec_capped_complex["model_id"], CPU_MODEL_ID)
        self.assertEqual(rec_capped_complex["vram_mb"], 0)

    def test_batch_does_not_create_backend_for_over_cap_gpu(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            engine = self._make_engine(pathlib.Path(td))
            engine.queue.add(TaskTicket(
                id="T-CAPPED",
                title="Edit fixture",
                tier="tier2_builder",
                target_files=["fixture.txt"],
                goal="Update fixture",
                verify_cmd="echo ok",
            ))
            with patch("ai_forge.engine.LocalGatewayBackend") as gateway:
                results = engine.run_batch_optimized(
                    limit=1, gpu_healthy=True, cpu_healthy=False, vram_cap_mb=4096,
                )
            gateway.assert_not_called()
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["status"], "backend_offline")
            self.assertIn("VRAM cap", results[0]["reason"])
            self.assertEqual(engine.queue.get("T-CAPPED").status, "pending")

    def test_webapp_pairs_model_and_endpoint_for_forced_route(self) -> None:
        cfg = {
            "endpoint": "http://127.0.0.1:19090/v1/chat/completions",
            "model": "gpu-mock",
            "cpu_endpoint": "http://127.0.0.1:19091/v1/chat/completions",
            "cpu_model": "cpu-mock",
        }
        gpu_route = {
            "route": "gpu_gateway",
            "model_id": GPU_MODEL_ID,
            "endpoint": GPU_DEFAULT_ENDPOINT,
            "vram_mb": 4400,
        }
        route_cpu, backend_cpu = _local_backend("cpu", gpu_route, cfg)
        self.assertEqual(route_cpu, "cpu_router")
        self.assertEqual(backend_cpu.role, "cpu")
        self.assertEqual(backend_cpu.endpoint, cfg["cpu_endpoint"])
        self.assertEqual(backend_cpu.model, "cpu-mock")
        self.assertEqual(gpu_route["route"], "gpu_gateway")
        self.assertEqual(gpu_route["model_id"], GPU_MODEL_ID)

        cpu_route = {
            "route": "cpu_router",
            "model_id": CPU_MODEL_ID,
            "endpoint": CPU_DEFAULT_ENDPOINT,
            "vram_mb": 0,
        }
        route_gpu, backend_gpu = _local_backend("gpu", cpu_route, cfg)
        self.assertEqual(route_gpu, "gpu_gateway")
        self.assertEqual(backend_gpu.role, "gpu")
        self.assertEqual(backend_gpu.endpoint, cfg["endpoint"])
        self.assertEqual(backend_gpu.model, "gpu-mock")
        self.assertEqual(cpu_route["route"], "cpu_router")
        self.assertEqual(cpu_route["model_id"], CPU_MODEL_ID)

        # Auto/local route keeps policy route and still uses configured model/endpoint pair.
        auto_route = {"route": "cpu_router", "model_id": CPU_MODEL_ID, "endpoint": CPU_DEFAULT_ENDPOINT}
        route_auto, backend_auto = _local_backend("auto", auto_route, cfg)
        self.assertEqual(route_auto, "cpu_router")
        self.assertEqual(backend_auto.endpoint, cfg["cpu_endpoint"])
        self.assertEqual(backend_auto.model, "cpu-mock")

    def test_tier0_audit_runs_deterministically_with_zero_model_calls(self) -> None:
        class FailIfCalledBackend:
            name = "local-gateway"
            model = "should-not-be-called"

            @staticmethod
            def health_check() -> tuple[bool, str]:
                raise AssertionError("tier0_audit must not probe or call an LLM backend")

            @staticmethod
            def generate(*args, **kwargs):
                raise AssertionError("tier0_audit must not generate AI tokens")

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            script = root / "os" / "scripts" / "check.sh"
            script.parent.mkdir(parents=True, exist_ok=True)
            script.write_bytes(b"#!/usr/bin/env bash\necho ok\n")
            engine = self._make_engine(root)
            engine.queue.add(
                TaskTicket(
                    id="T-LF",
                    title="LF audit",
                    tier="tier0_audit",
                    target_files=["os/scripts/check.sh"],
                    goal="Read-only LF audit",
                    verify_cmd="python -c \"import pathlib; assert pathlib.Path('os/scripts/check.sh').exists()\"",
                )
            )
            res = engine.run_ticket("T-LF", FailIfCalledBackend())
            self.assertEqual(res["status"], "passed")
            self.assertEqual(res["route"], "tier0_local")
            self.assertEqual(res["cloud_tokens_saved"], 1500)
            self.assertTrue(res["supervisor"]["ok"])
            summary = engine.ledger.summary()
            self.assertEqual(summary["total_local_tokens"], 0)
            self.assertEqual(summary["total_cloud_tokens_saved"], 1500)

            script.write_bytes(b"#!/usr/bin/env bash\r\necho bad\r\n")
            engine.queue.add(
                TaskTicket(
                    id="T-CR",
                    title="CRLF audit fails",
                    tier="tier0_audit",
                    target_files=["os/scripts/check.sh"],
                    goal="Read-only LF audit",
                    verify_cmd="python -c \"pass\"",
                )
            )
            cr = engine.run_ticket("T-CR", FailIfCalledBackend())
            self.assertEqual(cr["status"], "failed")
            self.assertFalse(cr["supervisor"]["ok"])
            self.assertEqual(cr["supervisor"]["crlf_found"], ["os/scripts/check.sh"])

    def test_local_gateway_noop_edit_is_rejected(self) -> None:
        class NoopLocalBackend:
            name = "local-gateway"
            model = "qwen3.5-4b-mtp@q4_k_m"
            role = "gpu"
            endpoint = "http://127.0.0.1:12349/v1/chat/completions"

            def __init__(self) -> None:
                self.calls = 0

            @staticmethod
            def health_check() -> tuple[bool, str]:
                return True, "ok"

            def generate(self, prompt: str, current_file_content: str | None = None) -> WorkerResult:
                self.calls += 1
                return WorkerResult(True, "```text\nORIGINAL = 1\n```", self.model, 10, 5)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            target = root / "safe.py"
            target.write_text("ORIGINAL = 1\n", encoding="utf-8")
            engine = self._make_engine(root)
            engine.queue.add(
                TaskTicket(
                    id="T-NOOP",
                    title="No-op local edit",
                    tier="tier2_builder",
                    target_files=["safe.py"],
                    goal="Change ORIGINAL to 2",
                    verify_cmd="python -c \"pass\"",
                )
            )
            backend = NoopLocalBackend()
            res = engine.run_ticket("T-NOOP", backend)
            self.assertEqual(res["status"], "escalated")
            self.assertEqual(res["error_kind"], "bad_output")
            self.assertEqual(backend.calls, 2)  # attempt 1 + one bounded retry after bad_output
            self.assertEqual(target.read_text(encoding="utf-8"), "ORIGINAL = 1\n")
            self.assertTrue(pathlib.Path(res["escalation_pack"]).exists())


    def test_gateway_context_and_response_identity_fail_closed(self) -> None:
        from ai_forge import backends as b

        cpu = LocalGatewayBackend(endpoint=CPU_DEFAULT_ENDPOINT, role="cpu", model=CPU_MODEL_ID)
        self.assertEqual(cpu.max_tokens, 2048)
        with patch.object(cpu, "_post_chat") as post, patch.object(b, "HostGpuLease") as lease:
            self.assertFalse(cpu.generate("hello", max_tokens=4096).ok)
            self.assertFalse(cpu.generate("x" * 4096, max_tokens=1).ok)
            self.assertFalse(cpu.generate("\U0001f600" * 1024, max_tokens=1).ok)
            post.assert_not_called()
            lease.assert_not_called()
        gpu = LocalGatewayBackend(model=CPU_MODEL_ID)
        with patch.object(gpu, "_post_chat") as post, patch.object(b, "HostGpuLease") as lease:
            self.assertFalse(gpu.generate("hello").ok)
            post.assert_not_called()
            lease.assert_not_called()
        exact = 4096 - len(b._LOCAL_SYSTEM_PROMPT.encode("utf-8")) - b._LOCAL_FRAME_MARGIN - 8
        response = {"model": CPU_MODEL_ID, "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 2}}
        with patch.object(cpu, "_post_chat", return_value=(response, "", 200, "")) as post:
            self.assertTrue(cpu.generate("x" * exact, max_tokens=8).ok)
            self.assertFalse(cpu.generate("x" * (exact + 1), max_tokens=8).ok)
            self.assertEqual(post.call_count, 1)
        for bad in ({k: v for k, v in response.items() if k != "model"},
                    dict(response, model=GPU_MODEL_ID), dict(response, model=None),
                    dict(response, usage={"prompt_tokens": 10, "completion_tokens": 9}),
                    dict(response, usage={"prompt_tokens": 4090, "completion_tokens": 2}),
                    dict(response, usage={"prompt_tokens": True, "completion_tokens": 2})):
            with self.subTest(bad=bad), patch.object(cpu, "_post_chat", return_value=(bad, "", 200, "")) as post:
                self.assertFalse(cpu.generate("hello", max_tokens=8).ok)
                self.assertEqual(post.call_count, 1)

    def test_local_gateway_request_cap_finish_reason_and_probe_cache(self) -> None:
        captured: list[dict] = []
        health_hits = {"n": 0}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                health_hits["n"] += 1
                body = b'{"status":"ok"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                payload = json.loads(self.rfile.read(n).decode("utf-8"))
                captured.append(payload)
                finish = "length" if int(payload.get("max_tokens", 0)) == 123 else "stop"
                body = json.dumps(
                    {
                        "model": GPU_MODEL_ID,
                        "choices": [
                            {"message": {"content": "```text\nOK\n```"}, "finish_reason": finish}
                        ],
                        "usage": {"prompt_tokens": 9, "completion_tokens": 3},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            port = srv.server_address[1]
            endpoint = f"http://127.0.0.1:{port}/v1/chat/completions"
            gw = LocalGatewayBackend(endpoint=endpoint, model=GPU_MODEL_ID, max_tokens=2048)
            res = gw.generate("hello", temperature=0.2, min_p=0.03)
            self.assertTrue(res.ok)
            self.assertEqual(res.finish_reason, "stop")
            self.assertEqual(captured[-1]["max_tokens"], 2048)
            self.assertEqual(captured[-1]["temperature"], 0.2)
            self.assertEqual(captured[-1]["min_p"], 0.03)

            res2 = gw.generate("hello", max_tokens=123)
            self.assertEqual(res2.finish_reason, "length")
            self.assertEqual(captured[-1]["max_tokens"], 123)
            with self.assertRaises(ValueError):
                gw.generate("hello", max_tokens=0)

            # Repeated auto-routing probes reuse the short cache; force bypasses it.
            first = probe_gateway_pair(
                gpu_endpoint=endpoint, gpu_model="m", cpu_endpoint=endpoint, cpu_model="c",
                timeout_s=1.0, cache_ttl_s=60.0,
            )
            self.assertTrue(first["gpu"]["healthy"])
            hits_after_first = health_hits["n"]
            self.assertGreaterEqual(hits_after_first, 2)
            second = probe_gateway_pair(
                gpu_endpoint=endpoint, gpu_model="m", cpu_endpoint=endpoint, cpu_model="c",
                timeout_s=1.0, cache_ttl_s=60.0,
            )
            self.assertTrue(second["gpu"]["healthy"])
            self.assertEqual(health_hits["n"], hits_after_first)
            probe_gateway_pair(
                gpu_endpoint=endpoint, gpu_model="m", cpu_endpoint=endpoint, cpu_model="c",
                timeout_s=1.0, cache_ttl_s=60.0, force=True,
            )
            self.assertGreater(health_hits["n"], hits_after_first)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_retry_governor_stops_on_backend_error_and_rejects_corrupt_output(self) -> None:
        class BackendErrorOnce:
            name = "local-gateway"
            model = "qwen3.5-4b-mtp@q4_k_m"

            def __init__(self) -> None:
                self.calls = 0

            @staticmethod
            def health_check() -> tuple[bool, str]:
                return True, "ok"

            def generate(self, prompt: str, current_file_content: str | None = None) -> WorkerResult:
                self.calls += 1
                return WorkerResult(False, "", self.model, 10, 0, "HTTP 409 model mismatch")

        class CorruptOutputBackend:
            name = "local-gateway"
            model = "qwen3.5-4b-mtp@q4_k_m"

            def __init__(self) -> None:
                self.calls = 0

            @staticmethod
            def health_check() -> tuple[bool, str]:
                return True, "ok"

            def generate(self, prompt: str, current_file_content: str | None = None) -> WorkerResult:
                self.calls += 1
                return WorkerResult(True, "```text\nBROKEN \ufffd OUTPUT\n```", self.model, 20, 10)

        class TruncatedBackend(CorruptOutputBackend):
            def generate(self, prompt: str, current_file_content: str | None = None) -> WorkerResult:
                self.calls += 1
                return WorkerResult(
                    True, "```text\nNEW CONTENT\n```", self.model, 20, 10, "", "length"
                )

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            target = root / "safe.txt"
            target.write_text("ORIGINAL\n", encoding="utf-8")
            engine = self._make_engine(root)
            for tid, title in (("T-ERR", "Backend error"), ("T-COR", "Corrupt"), ("T-LEN", "Truncated")):
                engine.queue.add(
                    TaskTicket(
                        id=tid,
                        title=title,
                        tier="tier2_builder",
                        target_files=["safe.txt"],
                        goal="Replace ORIGINAL",
                        verify_cmd="python -c \"exit(0)\"",
                    )
                )

            be = BackendErrorOnce()
            r_err = engine.run_ticket("T-ERR", be)
            self.assertEqual(r_err["status"], "escalated")
            self.assertEqual(r_err["error_kind"], "backend_error")
            self.assertEqual(r_err["reason"], "backend_error")
            self.assertEqual(be.calls, 1)
            self.assertEqual(r_err["attempts"], 1)

            corrupt = CorruptOutputBackend()
            r_cor = engine.run_ticket("T-COR", corrupt)
            self.assertEqual(r_cor["status"], "escalated")
            self.assertEqual(r_cor["error_kind"], "bad_output")
            self.assertEqual(corrupt.calls, 2)  # one primary + one bounded structural retry
            self.assertEqual(target.read_text(encoding="utf-8"), "ORIGINAL\n")

            trunc = TruncatedBackend()
            r_len = engine.run_ticket("T-LEN", trunc)
            self.assertEqual(r_len["status"], "escalated")
            self.assertEqual(r_len["error_kind"], "bad_output")
            self.assertEqual(trunc.calls, 2)
            self.assertEqual(target.read_text(encoding="utf-8"), "ORIGINAL\n")

    def test_retry_budget_stops_expensive_oracle_sweep_and_caps_output(self) -> None:
        from ai_forge.engine import (
            max_output_tokens_for_target,
            validate_output_content,
        )

        self.assertEqual(max_output_tokens_for_target("", False), 2048)
        self.assertEqual(max_output_tokens_for_target("x" * 400, True), 512)
        self.assertEqual(max_output_tokens_for_target("x" * 20_000, True), 4096)
        self.assertIn("replacement", validate_output_content("bad \ufffd"))
        self.assertIn("control", validate_output_content("bad\x00"))

        class ExpensiveRetryBackend:
            name = "mock-oracle"
            model = "expensive-local"

            def __init__(self) -> None:
                self.calls = 0
                self.max_tokens_seen: list[int] = []

            @staticmethod
            def health_check() -> tuple[bool, str]:
                return True, "ok"

            def generate(
                self,
                prompt: str,
                current_file_content: str | None = None,
                *,
                temperature: float = 0.15,
                min_p: float = 0.05,
                max_tokens: int | None = None,
            ) -> WorkerResult:
                del prompt, current_file_content, temperature, min_p
                self.calls += 1
                if max_tokens is not None:
                    self.max_tokens_seen.append(max_tokens)
                return WorkerResult(
                    True, f"```text\nEDIT_{self.calls}\n```", self.model, 6000, 1500
                )

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            target = root / "safe.txt"
            target.write_text("ORIGINAL\n", encoding="utf-8")
            engine = self._make_engine(root)
            engine.queue.add(
                TaskTicket(
                    id="T-EXP",
                    title="Expensive retries",
                    tier="tier2_builder",
                    target_files=["safe.txt"],
                    goal="Replace ORIGINAL",
                    verify_cmd="python -c \"import sys; sys.exit(1)\"",
                )
            )
            backend = ExpensiveRetryBackend()
            res = engine.run_ticket("T-EXP", backend)
            self.assertEqual(res["status"], "escalated")
            self.assertEqual(res["error_kind"], "budget_exceeded")
            self.assertEqual(res["reason"], "local_budget_exceeded")
            self.assertEqual(res["attempts"], 2)
            self.assertEqual(backend.calls, 2)  # oracle sweep stopped after first expensive retry
            self.assertTrue(all(512 <= cap <= 4096 for cap in backend.max_tokens_seen))
            self.assertEqual(target.read_text(encoding="utf-8"), "ORIGINAL\n")

    def test_learning_summary_tracks_recent_route_health_and_local_waste(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = Ledger(pathlib.Path(td) / "ledger.db")
            for i in range(5):
                ledger.record_learning_signal(
                    ticket_id=f"P-{i}", route="gpu_gateway", model="m", tier="tier2_builder",
                    outcome="passed", reward=1.0, prompt_tokens=100, output_tokens=50,
                    duration_ms=1000,
                )
            for i in range(20):
                ledger.record_learning_signal(
                    ticket_id=f"F-{i}", route="gpu_gateway", model="m", tier="tier2_builder",
                    outcome="escalated", reward=-0.4, prompt_tokens=100, output_tokens=50,
                    duration_ms=2000, error_kind="verify_failed",
                )
            ls = ledger.learning_summary()
            stats = ls["route_stats"]["gpu_gateway"]
            self.assertEqual(stats["runs"], 25)
            self.assertEqual(stats["passes"], 5)
            self.assertAlmostEqual(stats["pass_rate"], 0.2, places=4)
            self.assertEqual(stats["recent_runs"], 20)
            self.assertEqual(stats["recent_pass_rate"], 0.0)
            self.assertAlmostEqual(stats["recent_avg_reward"], -0.4, places=4)
            self.assertEqual(ls["recent_route_stats"]["gpu_gateway"]["runs"], 20)
            self.assertEqual(ls["recent_route_stats"]["gpu_gateway"]["pass_rate"], 0.0)
            eff = ls["efficiency"]
            self.assertEqual(eff["productive_local_tokens"], 5 * 150)
            self.assertEqual(eff["wasted_local_tokens"], 20 * 150)
            self.assertAlmostEqual(eff["local_token_waste_pct"], 80.0, places=2)
            self.assertIn("waste", ls["formulas"])
            self.assertIn("net_saved", ls["formulas"])

            # Recent degradation shifts a tier2 builder to the healthy CPU fallback.
            rec = recommend_route_for_ticket(
                {
                    "tier": "tier2_builder",
                    "target_files": ["a.txt"],
                    "verify_cmd": "echo ok",
                },
                gpu_healthy=True,
                cpu_healthy=True,
                route_stats=ls["route_stats"],
            )
            self.assertEqual(rec["route"], "cpu_router")

    def test_supervision_full_pipeline_human_gate_locks_and_protected_paths(self) -> None:
        from ai_forge.engine import SupervisionEngine

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            target = root / "hello.txt"
            target.write_text("original\n", encoding="utf-8")
            engine = self._make_engine(root)
            sup = SupervisionEngine(engine)

            engine.queue.add(
                TaskTicket(
                    id="T-SUP",
                    title="Supervised edit",
                    tier="tier2_builder",
                    target_files=["hello.txt"],
                    goal="Update hello.txt",
                    verify_cmd="python -c \"assert 'supervised' in open('hello.txt').read()\"",
                )
            )
            res = sup.supervise_ticket(
                "T-SUP",
                gpu_healthy=True,
                cpu_healthy=False,
                apply_changes=True,
                backend=DryRunBackend("pass", replacement_text="supervised\n"),
            )
            self.assertEqual(res["status"], "merged", res)
            self.assertEqual(target.read_text(encoding="utf-8"), "supervised\n")
            state = sup.get_supervision_state("T-SUP")
            self.assertEqual(state["stage"], "merged")
            self.assertEqual(state["held_locks"], [])
            self.assertTrue(state["plan"]["ok"])
            self.assertEqual(state["review_result"]["status"], "passed")
            self.assertEqual(state["qa_result"]["status"], "passed")
            # Reviewer must inspect nested builder result + verify_cmd correctly.
            self.assertEqual(sup._reviewer_stage("T-SUP")["status"], "passed")

            # Human approval gate: distinct named approver required; locks stay held
            # while awaiting human and are released only on approve/reject.
            (root / "gated.txt").write_text("original\n", encoding="utf-8")
            engine.queue.add(
                TaskTicket(
                    id="T-GATE",
                    title="Human-gated edit",
                    tier="tier2_builder",
                    target_files=["gated.txt"],
                    goal="Update gated.txt",
                    verify_cmd="python -c \"assert 'supervised' in open('gated.txt').read()\"",
                )
            )
            res = sup.supervise_ticket(
                "T-GATE",
                require_human=True,
                backend=DryRunBackend("pass", replacement_text="supervised\n"),
            )
            self.assertEqual(res["status"], "awaiting_human")
            gated_state = sup.get_supervision_state("T-GATE")
            self.assertEqual(gated_state["stage"], "awaiting_human")
            self.assertTrue(gated_state["held_locks"])
            self.assertEqual(sup.judge_approve("T-GATE", "", "no name")["status"], "error")
            self.assertEqual(sup.judge_approve("T-GATE", "model", "self")["status"], "error")
            self.assertEqual(sup.get_supervision_state("T-GATE")["stage"], "awaiting_human")
            approved = sup.judge_approve("T-GATE", "A. Human", "reviewed")
            self.assertEqual(approved["status"], "merged")
            self.assertEqual(approved["judge"]["approver"], "A. Human")
            self.assertEqual(sup.get_supervision_state("T-GATE")["held_locks"], [])

            (root / "rejected.txt").write_text("original\n", encoding="utf-8")
            engine.queue.add(
                TaskTicket(
                    id="T-REJ",
                    title="Rejected edit",
                    tier="tier2_builder",
                    target_files=["rejected.txt"],
                    goal="Update rejected.txt",
                    verify_cmd="python -c \"assert 'supervised' in open('rejected.txt').read()\"",
                )
            )
            res = sup.supervise_ticket(
                "T-REJ",
                require_human=True,
                backend=DryRunBackend("pass", replacement_text="supervised\n"),
            )
            self.assertEqual(res["status"], "awaiting_human")
            self.assertEqual(sup.judge_reject("T-REJ", "ai", "nope")["status"], "error")
            rejected = sup.judge_reject("T-REJ", "B. Human", "unsafe")
            self.assertEqual(rejected["status"], "rejected")
            self.assertEqual(sup.get_supervision_state("T-REJ")["held_locks"], [])

            # Protected paths are blocked before planning/building.
            engine.queue.add(
                TaskTicket(
                    id="T-PROT",
                    title="Protected path",
                    tier="tier2_builder",
                    target_files=["tools/ai_forge/policy.py"],
                    goal="Change policy",
                    verify_cmd="python -c \"pass\"",
                )
            )
            res = sup.supervise_ticket("T-PROT", backend=DryRunBackend("pass"))
            self.assertEqual(res["status"], "blocked")
            self.assertIn("protected", res["reason"])
            self.assertFalse((root / "tools" / "ai_forge" / "policy.py").exists())
            self.assertTrue(sup.is_path_protected("./tools\\ai_forge\\policy.py"))
            self.assertTrue(sup.is_path_protected("tools/ai_forge/tests/test_ai_forge.py"))
            self.assertFalse(sup.is_path_protected("tools/ai_forge/policy_notes.md"))

            # File-scope lock held by another ticket blocks without writing.
            (root / "locked.txt").write_text("original\n", encoding="utf-8")
            engine.queue.add(
                TaskTicket(
                    id="T-LOCK",
                    title="Lock conflict",
                    tier="tier2_builder",
                    target_files=["locked.txt"],
                    goal="Update locked.txt",
                    verify_cmd="python -c \"assert 'supervised' in open('locked.txt').read()\"",
                )
            )
            self.assertTrue(sup.acquire_file_lock("T-OTHER", "locked.txt"))
            res = sup.supervise_ticket(
                "T-LOCK",
                backend=DryRunBackend("pass", replacement_text="supervised\n"),
            )
            self.assertEqual(res["status"], "blocked")
            self.assertIn("lock", res["reason"])
            self.assertEqual((root / "locked.txt").read_text(encoding="utf-8"), "original\n")
            self.assertFalse(sup.acquire_file_lock("T-ANOTHER", "locked.txt"))
            sup.release_all_locks("T-OTHER")
            self.assertTrue(sup.acquire_file_lock("T-ANOTHER", "locked.txt"))
            sup.release_all_locks("T-ANOTHER")

            # Reviewer rejects a malformed/failed builder payload.
            sup._write_state(
                "T-REV",
                {"stage": "reviewing", "builder_result": {"status": "built", "result": {"status": "failed"}}},
            )
            engine.queue.add(
                TaskTicket(
                    id="T-REV",
                    title="Bad builder output",
                    tier="tier2_builder",
                    target_files=["hello.txt"],
                    goal="Review bad output",
                    verify_cmd="python -c \"pass\"",
                )
            )
            self.assertEqual(sup._reviewer_stage("T-REV")["status"], "changes_requested")

    def test_gateway_logging_and_benchmark_fallback_order(self) -> None:
        import socket
        from unittest import mock

        from ai_forge.backends import gateway_benchmark, gateway_log_path

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path in ("/health", "/v1/models"):
                    body = b'{"ok":true}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_error(404)

            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                self.rfile.read(n)
                body = json.dumps(
                    {
                        "model": GPU_MODEL_ID,
                        "choices": [
                            {"message": {"content": "benchmark-ok"}, "finish_reason": "stop"}
                        ],
                        "usage": {"prompt_tokens": 7, "completion_tokens": 3},
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        t.start()
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
        probe.close()
        try:
            port = srv.server_address[1]
            good_ep = f"http://127.0.0.1:{port}/v1/chat/completions"
            bad_ep = f"http://127.0.0.1:{closed_port}/v1/chat/completions"
            with tempfile.TemporaryDirectory() as td, mock.patch.dict(
                os.environ, {"AIOS_STATE_DIR": td}
            ):
                res = gateway_benchmark(
                    gpu_endpoint=good_ep,
                    gpu_model=GPU_MODEL_ID,
                    cpu_endpoint=bad_ep,
                    cpu_model=CPU_MODEL_ID,
                    timeout_s=0.5,
                )
                self.assertTrue(res["gpu"]["ok"], res)
                self.assertEqual(res["gpu"]["prompt_tokens"], 7)
                self.assertEqual(res["gpu"]["output_tokens"], 3)
                self.assertEqual(res["gpu"]["finish_reason"], "stop")
                self.assertFalse(res["cpu"]["ok"], res)
                self.assertEqual(res["cpu"]["error_kind"], "backend_offline")

                log_path = gateway_log_path()
                self.assertEqual(log_path, pathlib.Path(td) / "gateway.log")
                records = [
                    json.loads(ln)
                    for ln in log_path.read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]
                self.assertEqual(len(records), 2)
                ok_rec = next(r for r in records if r["ok"])
                err_rec = next(r for r in records if not r["ok"])
                self.assertEqual(ok_rec["route"], "gpu_gateway")
                self.assertEqual(ok_rec["endpoint"], good_ep)
                self.assertIsNone(ok_rec["ticket_id"])
                self.assertEqual(err_rec["error_kind"], "backend_offline")
                self.assertEqual(err_rec["endpoint"], bad_ep)

                # Direct generation threads ticket_id through to the JSONL log.
                direct = LocalGatewayBackend(endpoint=good_ep, model=GPU_MODEL_ID).generate(
                    "hi", max_tokens=8, ticket_id="T-9"
                )
                self.assertTrue(direct.ok)
                records = [
                    json.loads(ln)
                    for ln in log_path.read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]
                self.assertEqual(records[-1]["ticket_id"], "T-9")

                # :1234 is rejected before any probe/log is written.
                with self.assertRaises(ValueError):
                    gateway_benchmark(gpu_endpoint="http://127.0.0.1:1234/v1/chat/completions")

            # Default probe order must be :12349 -> :8080 (GPU) then :8081 (CPU).
            calls: list[tuple[str, str]] = []

            def fake_bench(role, endpoint, model, prompt, timeout_s):
                calls.append((role, endpoint))
                ok = ":8080/" in endpoint or ":8081/" in endpoint
                return {
                    "ok": ok,
                    "role": role,
                    "endpoint": endpoint,
                    "model": model,
                    "latency_ms": 1.0,
                    "error": "" if ok else "offline",
                    "error_kind": "" if ok else "backend_offline",
                }

            with mock.patch("ai_forge.backends._benchmark_endpoint", side_effect=fake_bench):
                fallback = gateway_benchmark()
            self.assertEqual(
                calls,
                [
                    ("gpu", "http://127.0.0.1:12349/v1/chat/completions"),
                    ("gpu", "http://127.0.0.1:8080/v1/chat/completions"),
                    ("cpu", "http://127.0.0.1:8081/v1/chat/completions"),
                ],
            )
            self.assertTrue(fallback["gpu"]["ok"])
            self.assertIn(":8080/", fallback["gpu"]["endpoint"])
            self.assertEqual(len(fallback["gpu_attempts"]), 2)
            self.assertTrue(fallback["cpu"]["ok"])

            # Health-pair probe follows :12349 -> :8080 fallback and never :1234.
            probed: list[str] = []

            def fake_health(self, timeout_s=0.75):
                probed.append(self.endpoint)
                if ":12349/" in self.endpoint:
                    return False, "offline :12349"
                return True, "ok"

            with mock.patch.object(LocalGatewayBackend, "health_check", fake_health):
                pair = probe_gateway_pair(force=True, cache_ttl_s=0.0)
            self.assertTrue(pair["gpu"]["healthy"])
            self.assertEqual(
                pair["gpu"]["endpoint"],
                "http://127.0.0.1:8080/v1/chat/completions",
            )
            self.assertTrue(pair["cpu"]["healthy"])
            self.assertIn("http://127.0.0.1:12349/v1/chat/completions", probed)
            self.assertIn("http://127.0.0.1:8080/v1/chat/completions", probed)
            self.assertLess(
                probed.index("http://127.0.0.1:12349/v1/chat/completions"),
                probed.index("http://127.0.0.1:8080/v1/chat/completions"),
            )
            self.assertTrue(all(":1234/" not in ep for ep in probed))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_heal_cycle_logs_pass_action_and_error(self) -> None:
        from unittest import mock

        from ai_forge.heal import HealEngine

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "tasks").mkdir(parents=True)
            with mock.patch.dict(os.environ, {"AIOS_STATE_DIR": str(root / "logs")}):
                with mock.patch.object(
                    HealEngine, "_read_vram_used_mb", return_value=512
                ), mock.patch.object(HealEngine, "_check_services", return_value=None):
                    heal = HealEngine(root)
                    r1 = heal.heal_cycle()
                    self.assertEqual(r1["actions"], [])
                    self.assertEqual(r1["errors"], [])
                    for name in ("vram", "taint", "failed_tickets", "services"):
                        self.assertEqual(r1["checks"][name]["status"], "ok")

                    heal.engine.queue.add(
                        TaskTicket(
                            id="T-FAILED",
                            title="Retry me",
                            tier="tier2_builder",
                            target_files=["a.txt"],
                            goal="Fix a.txt",
                            verify_cmd="exit 1",
                            status="failed",
                            attempts=0,
                        )
                    )
                    r2 = heal.heal_cycle()
                    self.assertEqual(r2["actions"][0]["action"], "ticket_retry")
                    self.assertEqual(r2["checks"]["failed_tickets"]["status"], "action")

                with mock.patch.object(
                    HealEngine, "_check_services", return_value=None
                ), mock.patch.object(
                    HealEngine,
                    "_read_vram_used_mb",
                    side_effect=RuntimeError("probe boom"),
                ):
                    r3 = heal.heal_cycle()
                self.assertEqual(r3["checks"]["vram"]["status"], "error")
                self.assertEqual(r3["errors"][0]["check"], "vram")
                self.assertIn("probe boom", r3["errors"][0]["error"])

                log_path = heal.heal_log_path()
                self.assertEqual(log_path, root / "logs" / "heal.log")
                records = [
                    json.loads(ln)
                    for ln in log_path.read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]
                self.assertEqual(len(records), 3)
                self.assertEqual(records[0]["checks"]["vram"]["status"], "ok")
                self.assertEqual(records[1]["actions"][0]["action"], "ticket_retry")
                self.assertEqual(records[2]["errors"][0]["check"], "vram")

    def test_heal_vram_yield_unload_and_fallback(self) -> None:
        import types
        from unittest import mock

        from ai_forge.heal import HealEngine

        calls: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            status = 200

            def log_message(self, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                self.rfile.read(n)
                calls.append(self.path)
                self.send_response(Handler.status)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            port = srv.server_address[1]
            unload_url = f"http://127.0.0.1:{port}/models/unload"
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                (root / "tasks").mkdir(parents=True)
                env = {
                    "AIOS_STATE_DIR": str(root / "logs"),
                    "AIOS_GPU_UNLOAD_URL": unload_url,
                }
                with mock.patch.dict(os.environ, env), mock.patch.object(
                    HealEngine, "_read_vram_used_mb", return_value=6000
                ), mock.patch.object(HealEngine, "_check_services", return_value=None):
                    heal = HealEngine(root)
                    r1 = heal.heal_cycle()
                    self.assertEqual(r1["actions"][0]["action"], "vram_yield")
                    self.assertIn("HTTP 200", r1["actions"][0]["detail"])
                    self.assertEqual(calls, ["/models/unload"])

                    # hardware.json overrides the cap (external display = 4,800 MB).
                    hw_path = root / "hardware.json"
                    hw_path.write_text(
                        json.dumps({"vram_cap_mb": 4800}), encoding="utf-8"
                    )
                    with mock.patch.dict(
                        os.environ, {"AIOS_HARDWARE_JSON": str(hw_path)}
                    ), mock.patch.object(
                        HealEngine, "_read_vram_used_mb", return_value=4900
                    ):
                        r_ext = heal.heal_cycle()
                    self.assertEqual(r_ext["actions"][0]["action"], "vram_yield")
                    self.assertIn("4800MB cap", r_ext["actions"][0]["detail"])

                    # POST failure falls back to systemctl stop ai-gpu-router.service.
                    Handler.status = 500
                    with mock.patch(
                        "subprocess.run",
                        return_value=types.SimpleNamespace(
                            returncode=0, stdout="", stderr=""
                        ),
                    ) as run_mock:
                        r_fb = heal.heal_cycle()
                    self.assertEqual(r_fb["actions"][0]["action"], "vram_yield")
                    self.assertIn(
                        "systemctl stop ai-gpu-router.service succeeded",
                        r_fb["actions"][0]["detail"],
                    )
                    self.assertEqual(
                        run_mock.call_args.args[0],
                        ["systemctl", "stop", "ai-gpu-router.service"],
                    )

                    # Both unload paths failing is an explicit error (never a fake action).
                    with mock.patch("subprocess.run", side_effect=FileNotFoundError("no systemctl")):
                        r_fail = heal.heal_cycle()
                    vram_err = next(e for e in r_fail["errors"] if e["check"] == "vram")
                    self.assertIn("systemctl unavailable", vram_err["error"])
                    self.assertIn("500", vram_err["error"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_escalation_pack_line_dedup_and_supervision_cli_wiring(self) -> None:
        import contextlib
        import io
        from unittest import mock

        from ai_forge.cli import main as cli_main
        from ai_forge.engine import SupervisionEngine
        from ai_forge.escalation import _dedup_lines, build_escalation_pack

        self.assertEqual(_dedup_lines([]), [])
        self.assertEqual(_dedup_lines(["a", "a", "a", "b", "a"]), ["a  [x3]", "b", "a"])

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "llms.txt").write_text("- INVARIANT=1\n", encoding="utf-8")
            ticket = TaskTicket(
                id="T-DUP",
                title="Dedup errors",
                tier="tier2_builder",
                target_files=["a.txt"],
                goal="Fix a.txt",
                verify_cmd="exit 1",
                attempts=2,
                max_attempts=2,
            )
            pack = build_escalation_pack(
                root,
                ticket,
                "diff --git a/a.txt b/a.txt",
                "error: X\n" * 30 + "root cause\n",
                root / "esc",
            )
            text = pack.read_text(encoding="utf-8")
            self.assertIn("error: X  [x30]", text)
            self.assertIn("root cause", text)
            self.assertLessEqual(len(text), ESCALATION_MAX_CHARS)

            engine = self._make_engine(root)
            target = root / "cli.txt"
            target.write_text("original\n", encoding="utf-8")
            engine.queue.add(
                TaskTicket(
                    id="T-CLI-PROT",
                    title="CLI protected",
                    tier="tier2_builder",
                    target_files=["tools/ai_forge/policy.py"],
                    goal="Blocked",
                    verify_cmd="python -c \"pass\"",
                )
            )
            SupervisionEngine(engine)
            with mock.patch("ai_forge.cli.ForgeEngine", return_value=engine):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc_list = cli_main(["supervision", "list"])
                self.assertEqual(rc_list, 0)
                self.assertEqual(len(json.loads(out.getvalue())), 0)

                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc_block = cli_main(
                        ["supervision", "run", "T-CLI-PROT", "--backend", "dry-run"]
                    )
                self.assertEqual(rc_block, 1)
                blocked = json.loads(out.getvalue())
                self.assertEqual(blocked["status"], "blocked")
                self.assertIn("protected", blocked["reason"])


def test_supervisor_efficiency_and_routing(self):
    """Verify supervisor routes tickets efficiently and respects VRAM caps."""
    from pathlib import Path

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "tasks").mkdir(parents=True)
        (root / "tasks" / "queue.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "tickets": [
                        {
                            "id": "L-66-T1",
                            "title": "Simple config edit",
                            "tier": "tier1_scout",
                            "target_files": ["os/systemd/ai-os-thermal-guard.service"],
                            "goal": "Update timer interval",
                            "verify_cmd": "python -c exit(0)",
                        },
                        {
                            "id": "L-66-T2",
                            "title": "Complex Rust change",
                            "tier": "tier2_builder",
                            "target_files": ["crates/ai-osd-core/src/intent.rs"],
                            "goal": "Add taint rule",
                            "verify_cmd": "cargo test -p ai-osd-core intent::tests",
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        root = Path(td)
        engine = ForgeEngine(root)
        pair = probe_gateway_pair(timeout_s=0.3)
        route_stats = engine.ledger.learning_summary().get("route_stats")
        for ticket in engine.queue.next_local_pending(2):
            rec = recommend_route_for_ticket(
                ticket.to_dict(),
                gpu_healthy=bool(pair["gpu"]["healthy"]),
                cpu_healthy=bool(pair["cpu"]["healthy"]),
                route_stats=route_stats,
            )
            if ticket.id == "L-66-T1":
                self.assertEqual(rec["route"], "cpu_router")
                self.assertEqual(rec["vram_mb"], 0)
            elif ticket.id == "L-66-T2":
                self.assertEqual(rec["route"], "gpu_gateway")
                self.assertGreater(rec["vram_mb"], 0)


if __name__ == "__main__":
    unittest.main()
