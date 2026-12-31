"""Offline regression tests for the local worker client (loopback fixtures only)."""
from scripts.ci_test_env import patched_environment
import contextlib
import http.server
import json
import os
import pathlib
import tempfile
import threading
import unittest
from unittest.mock import patch

from scripts import local_worker as lw

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
PROFILES = REPO_ROOT / "tools" / "ai_forge" / "profiles"


class _MockLLM(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        state = self.server.state
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        state["calls"].append(body)
        mode = state["mode"]
        if mode == "reject_reasoning" and "reasoning_effort" in body:
            self._send(400, {"error": {"message": "unknown field reasoning_effort"}})
            return
        if mode == "http_400":
            self._send(400, {"error": {"message": "bad request"}})
            return
        inner = "{not-json" if mode == "bad_json" else json.dumps({
            "status": "needs_escalation" if mode == "abstain" else "ok",
            "summary": "mock",
            "edits": [],
            "citations": [],
            "confidence": 0.5,
        })
        response = {
            "model": "wrong" if mode == "wrong_model" else body["model"],
            "choices": [{
                "message": {"content": inner},
                "finish_reason": "length" if mode == "length" else "stop",
            }],
        }
        self._send(200, response)

    def _send(self, code, payload):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@contextlib.contextmanager
def _loopback(state):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockLLM)
    server.state = state
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    try:
        port = server.server_address[1]
        yield {
            "kind": "openai",
            "chat_url": f"http://127.0.0.1:{port}/v1/chat/completions",
            "model": lw.ROLE_MODELS["scout"],
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=1)


class LocalWorkerContractTests(unittest.TestCase):
    def test_role_models_and_context_match_single_model_profiles(self):
        scout = json.loads((PROFILES / "lfm3-1.7b-single.json").read_text(encoding="utf-8"))
        builder = json.loads((PROFILES / "qwen35-4b-single.json").read_text(encoding="utf-8"))
        self.assertEqual(scout["models"][0]["model"], lw.ROLE_MODELS["scout"])
        self.assertEqual(builder["models"][0]["model"], lw.ROLE_MODELS["builder"])
        self.assertEqual(
            scout["models"][0]["config"]["context_length"], lw.ROLE_CONTEXT_TOKENS["scout"]
        )
        self.assertEqual(
            builder["models"][0]["config"]["context_length"], lw.ROLE_CONTEXT_TOKENS["builder"]
        )
        for role in ("scout", "builder"):
            self.assertLessEqual(
                lw.MAX_INPUT_TOKENS_DEFAULT + lw.MAX_OUTPUT_TOKENS_DEFAULT,
                lw.ROLE_CONTEXT_TOKENS[role],
            )

    def test_validate_worker_payload(self):
        good = {"status": "ok", "summary": "s", "edits": [], "citations": [], "confidence": 0.4}
        self.assertEqual(lw.validate_worker_payload(good), (True, "ok"))
        self.assertEqual(lw.validate_worker_payload({**good, "confidence": 0}), (True, "ok"))
        for bad in (
            [],
            {"status": "ok"},
            {**good, "status": "done"},
            {**good, "summary": 1},
            {**good, "edits": {}},
            {**good, "citations": "x"},
            {**good, "confidence": True},
            {**good, "confidence": 1.5},
            {**good, "confidence": -0.1},
        ):
            self.assertFalse(lw.validate_worker_payload(bad)[0], bad)

    def test_chunking_preserves_line_ranges_within_budget(self):
        text = "\n".join(f"line {i}" for i in range(1, 41))
        chunks = lw.chunk_with_line_ranges(text, max_tokens=20)
        self.assertGreater(len(chunks), 1)
        self.assertEqual(chunks[0]["start_line"], 1)
        self.assertEqual(chunks[-1]["end_line"], 40)
        for prev, nxt in zip(chunks, chunks[1:]):
            self.assertEqual(nxt["start_line"], prev["end_line"] + 1)
        for chunk in chunks:
            self.assertLessEqual(lw.estimate_tokens(chunk["text"]), 20)
        with self.assertRaises(ValueError):
            lw.chunk_with_line_ranges("x", max_tokens=15)

    def test_oversize_and_budget_rejections_send_no_request(self):
        big = "\n".join(f"line {i}: {'x' * 60}" for i in range(400))
        endpoint = {"kind": "openai", "chat_url": "http://127.0.0.1:1/v1/chat/completions", "model": "m"}
        with patch.object(lw, "_http_post_json") as post:
            rc, out = lw.run_worker("scout", big, endpoint=endpoint)
            self.assertEqual((rc, out["reason"], out["attempts"]), (1, "input_requires_decomposition", 0))
            rc, out = lw.run_worker("scout", "short", endpoint=endpoint, max_input_tokens=4000)
            self.assertEqual((rc, out["reason"], out["attempts"]), (1, "context_budget_exceeded", 0))
            rc, out = lw.run_worker("builder", "short", endpoint=endpoint, max_output_tokens=0)
            self.assertEqual((rc, out["reason"], out["attempts"]), (1, "context_budget_exceeded", 0))
            rc, out = lw.run_worker("ghost", "short", endpoint=endpoint)
            self.assertEqual((rc, out["reason"], out["attempts"]), (1, "unknown_role", 0))
        post.assert_not_called()

    def test_escalation_capsule_is_bounded_and_carries_lessons(self):
        lessons = [{"id": f"L{i}", "signature": "sig", "verified_fix": "fix " * 40} for i in range(3)]
        capsule = lw.build_escalation_capsule("builder", "m", "p" * 5000, ["err " * 100, "err2"], lessons)
        self.assertLessEqual(lw.estimate_tokens(capsule), lw.MAX_ESCALATION_TOKENS)
        parsed = json.loads(capsule)
        self.assertEqual(parsed["role"], "builder")
        self.assertEqual(parsed["attempts"], 2)
        self.assertEqual([m["id"] for m in parsed["matched_lessons"]], ["L0", "L1", "L2"])
        self.assertLessEqual(len(parsed["errors"][0]), 240)

    def test_cli_empty_prompt_rejected_without_probe(self):
        with patch.object(lw, "discover_endpoint") as disc:
            self.assertEqual(lw.main(["--role", "scout"]), 2)
        disc.assert_not_called()


class LocalWorkerLoopbackTests(unittest.TestCase):
    def test_loopback_payload_reasoning_effort_compat_retry_and_response_validation(self):
        state = {"mode": "ok", "calls": []}
        with _loopback(state) as endpoint, tempfile.TemporaryDirectory() as td, \
                patched_environment({"AIOS_STATE_DIR": td}):
            rc, out = lw.run_worker("scout", "prompt", endpoint=endpoint)
            self.assertEqual((rc, out["attempts"]), (0, 1))
            self.assertEqual(state["calls"][-1].get("reasoning_effort"), lw.REASONING_EFFORT)
            self.assertEqual(state["calls"][-1].get("max_tokens"), lw.MAX_OUTPUT_TOKENS_DEFAULT)

            state["mode"] = "reject_reasoning"
            before = len(state["calls"])
            rc, out = lw.run_worker("scout", "prompt", endpoint=endpoint)
            self.assertEqual((rc, out["attempts"]), (0, 1))
            self.assertEqual(len(state["calls"]) - before, 2)
            self.assertNotIn("reasoning_effort", state["calls"][-1])

            state["mode"] = "http_400"
            before = len(state["calls"])
            rc, out = lw.run_worker("scout", "prompt", endpoint=endpoint)
            self.assertEqual(rc, 1)
            self.assertEqual(len(state["calls"]) - before, 1)

            for mode in ("wrong_model", "length", "bad_json", "abstain"):
                state["mode"] = mode
                rc, out = lw.run_worker("scout", "prompt", endpoint=endpoint)
                self.assertEqual(rc, 1, mode)

            log_lines = (pathlib.Path(td) / "gateway.log").read_text(encoding="utf-8").splitlines()
            self.assertTrue(log_lines)
            self.assertTrue(all(json.loads(line)["route"] == "local_worker" for line in log_lines))

    def test_loopback_builder_retry_injects_lesson_and_capsule_stays_bounded(self):
        state = {"mode": "bad_json", "calls": []}
        with _loopback(state) as endpoint, tempfile.TemporaryDirectory() as td, \
                patched_environment({"AIOS_STATE_DIR": td}):
            endpoint = {**endpoint, "model": lw.ROLE_MODELS["builder"]}
            cap = pathlib.Path(td) / "capsule.json"
            rc, out = lw.run_worker(
                "builder", "bindgen --diff unexpected argument", endpoint=endpoint, escalation_out=cap
            )
            self.assertEqual((rc, out["status"]), (1, "escalated"))
            self.assertEqual(len(state["calls"]), 2)
            self.assertEqual(state["calls"][0]["model"], lw.ROLE_MODELS["builder"])
            self.assertNotIn("Prior verified fixes", state["calls"][0]["messages"][-1]["content"])
            self.assertIn("Prior verified fixes", state["calls"][1]["messages"][-1]["content"])
            self.assertIn("L007", out["matched_lessons"])
            cap_text = cap.read_text(encoding="utf-8")
            self.assertLessEqual(lw.estimate_tokens(cap_text), lw.MAX_ESCALATION_TOKENS)
            self.assertIn("L007", cap_text)


class LocalWorkerDiscoveryTests(unittest.TestCase):
    def test_forbidden_1234_and_non_loopback_overrides_rejected(self):
        with self.assertRaisesRegex(ValueError, "forbidden"):
            lw.discover_endpoint("m", env_override="http://127.0.0.1:1234/v1")
        with self.assertRaisesRegex(ValueError, "non-loopback"):
            lw.discover_endpoint("m", env_override="http://192.168.1.5:8080/v1")

    def test_single_resident_guard_fails_closed(self):
        model = lw.ROLE_MODELS["scout"]
        lms_path = "C:\\fake\\lms.exe" if os.name == "nt" else "/fake/lms"
        with patch.object(lw, "_http_get_json", return_value={"service": "GameDevAI"}), \
                patch.object(lw.shutil, "which", return_value=lms_path), \
                patch.object(lw.subprocess, "check_output") as ps:
            ps.return_value = json.dumps([{"modelKey": model}, {"modelKey": model}])
            with self.assertRaisesRegex(RuntimeError, "Single-resident"):
                lw.discover_endpoint(model, env_override="", gamedevai_url="http://127.0.0.1:12349", fallbacks=())
            ps.return_value = json.dumps([{"modelKey": lw.ROLE_MODELS["builder"]}])
            with self.assertRaisesRegex(RuntimeError, "not single-resident"):
                lw.discover_endpoint(model, env_override="", gamedevai_url="http://127.0.0.1:12349", fallbacks=())
            ps.return_value = json.dumps([{"modelKey": model}])
            ep = lw.discover_endpoint(model, env_override="", gamedevai_url="http://127.0.0.1:12349", fallbacks=())
        self.assertEqual(ep, {
            "kind": "gamedevai",
            "chat_url": "http://127.0.0.1:12349/v1/chat/completions",
            "model": model,
        })


if __name__ == "__main__":
    unittest.main()
