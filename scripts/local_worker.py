#!/usr/bin/env python3
"""Local LLM worker client & offline self-test for AI-OS v3.0 (Python 3.12+ stdlib only).

Discovery order:
  1. AI_OS_LOCAL_LLM_URL override (OpenAI-compatible base URL, e.g. http://127.0.0.1:8080/v1)
  2. GameDevAI local GPU-lease filter:
       - GET http://127.0.0.1:12349/health (never /v1/models, never send Origin header)
       - Verify one resident model via local `lms ps --json`
       - POST http://127.0.0.1:12349/v1/chat/completions (no Origin header)
  3. Direct OpenAI-compatible fallbacks:
       http://127.0.0.1:8080/v1 (GPU) -> http://127.0.0.1:8081/v1 (CPU)
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from typing import Any

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from tools.ai_forge.backends import gateway_log
from tools.ai_forge.policy import validate_endpoint

ROLE_MODELS = {
    "scout": "lfm3-1.7b@q4_k_m",
    "builder": "qwen3.5-4b-mtp@q4_k_m",
}

# Context ceilings mirrored from tools/ai_forge/profiles/*-single.json
# (lfm3-1.7b-single.json = 4096, qwen35-4b-single.json = 8192).
ROLE_CONTEXT_TOKENS = {
    "scout": 4096,
    "builder": 8192,
}

MAX_INPUT_TOKENS_DEFAULT = 3500
MAX_OUTPUT_TOKENS_DEFAULT = 512
# Qwen3.5/LFM thinking tokens are pure local latency for scoped JSON passes and
# can exhaust max_tokens before any JSON content appears. Older llama-server
# builds reject the field; one compatibility retry omits it on HTTP 400/422.
REASONING_EFFORT = "none"
MAX_ESCALATION_TOKENS = 1500
REQUIRED_STATUSES = {"ok", "needs_escalation", "error"}
DEFAULT_LESSONS_PATH = pathlib.Path(__file__).resolve().parents[1] / "knowledge" / "lessons.jsonl"


def estimate_tokens(text: str) -> int:
    """Heuristic token estimate (~3 chars/token); not an exact tokenizer or context guarantee."""
    if not text:
        return 0
    return max(1, (len(text) + 2) // 3)


def chunk_with_line_ranges(text: str, max_tokens: int = MAX_INPUT_TOKENS_DEFAULT) -> list[dict[str, Any]]:
    """Split text by estimated token budget while preserving 1-based line ranges."""
    if max_tokens < 16:
        raise ValueError(f"max_tokens too small: {max_tokens}")
    max_chars = max_tokens * 3
    lines = text.splitlines(keepends=True)
    if not lines:
        return [{"start_line": 1, "end_line": 1, "text": ""}]

    chunks: list[dict[str, Any]] = []
    buf: list[str] = []
    buf_len = 0
    start_line = 1

    for idx, line in enumerate(lines, start=1):
        # Hard-slice single ultra-long lines safely
        if len(line) > max_chars:
            if buf:
                chunks.append({"start_line": start_line, "end_line": idx - 1, "text": "".join(buf)})
                buf = []
                buf_len = 0
            for offset in range(0, len(line), max_chars):
                chunks.append({"start_line": idx, "end_line": idx, "text": line[offset : offset + max_chars]})
            start_line = idx + 1
            continue

        if buf and buf_len + len(line) > max_chars:
            chunks.append({"start_line": start_line, "end_line": idx - 1, "text": "".join(buf)})
            buf = [line]
            buf_len = len(line)
            start_line = idx
        else:
            buf.append(line)
            buf_len += len(line)

    if buf:
        chunks.append({"start_line": start_line, "end_line": len(lines), "text": "".join(buf)})
    return chunks


def validate_worker_payload(data: Any) -> tuple[bool, str]:
    """Validate strict JSON schema required from local Scout/Builder responses."""
    if not isinstance(data, dict):
        return False, "response must be a JSON object"
    required = ("status", "summary", "edits", "citations", "confidence")
    for key in required:
        if key not in data:
            return False, f"missing required field: {key}"
    if data["status"] not in REQUIRED_STATUSES:
        return False, f"invalid status: {data['status']!r}"
    if not isinstance(data["summary"], str):
        return False, "summary must be a string"
    if not isinstance(data["edits"], list):
        return False, "edits must be a list"
    if not isinstance(data["citations"], list):
        return False, "citations must be a list"
    conf = data["confidence"]
    if isinstance(conf, bool) or not isinstance(conf, (int, float)) or not (0.0 <= float(conf) <= 1.0):
        return False, "confidence must be a number in [0.0, 1.0]"
    return True, "ok"


def load_lessons(lessons_path: pathlib.Path = DEFAULT_LESSONS_PATH) -> list[dict[str, Any]]:
    if not lessons_path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for raw in lessons_path.read_text(encoding="utf-8").splitlines():
        raw = raw.strip()
        if not raw:
            continue
        rows.append(json.loads(raw))
    return rows


def match_lessons(query_text: str, lessons_path: pathlib.Path = DEFAULT_LESSONS_PATH, limit: int = 3) -> list[dict[str, Any]]:
    """Return top matching prior fixes from knowledge/lessons.jsonl by token overlap."""
    q_tokens = set(re.findall(r"[a-z0-9_.:/-]{3,}", query_text.lower()))
    if not q_tokens:
        return []
    scored: list[tuple[int, dict[str, Any]]] = []
    for row in load_lessons(lessons_path):
        hay = " ".join(
            str(row.get(k, "")) for k in ("signature", "root_cause", "verified_fix", "regression_check")
        ).lower()
        score = sum(1 for tok in q_tokens if tok in hay)
        if score > 0:
            scored.append((score, row))
    scored.sort(key=lambda pair: (-pair[0], str(pair[1].get("id", ""))))
    return [row for _, row in scored[:limit]]


def build_escalation_capsule(
    role: str,
    model: str,
    prompt: str,
    errors: list[str],
    matched_lessons: list[dict[str, Any]],
) -> str:
    """Build a bounded <= 1,500-token escalation capsule for Tier-3 review."""
    capsule = {
        "role": role,
        "model": model,
        "attempts": len(errors),
        "errors": [e[:240] for e in errors[-2:]],
        "matched_lessons": [
            {"id": l.get("id"), "signature": l.get("signature"), "verified_fix": l.get("verified_fix")}
            for l in matched_lessons[:3]
        ],
        "prompt_excerpt": prompt[:1200],
    }
    text = json.dumps(capsule, indent=2)
    max_chars = MAX_ESCALATION_TOKENS * 3
    if len(text) > max_chars:
        capsule["prompt_excerpt"] = prompt[:400]
        text = json.dumps(capsule, indent=2)[:max_chars]
    return text + "\n"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _request(req: urllib.request.Request, timeout: float, model: str = "") -> dict[str, Any]:
    validate_endpoint(req.full_url)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    start = time.monotonic()
    ok = False
    try:
        with opener.open(req, timeout=timeout) as resp:
            result = json.load(resp)
            ok = True
            return result
    finally:
        gateway_log(None, "local_worker", req.full_url, model, ok=ok,
                    latency_ms=(time.monotonic() - start) * 1000)


def _http_get_json(url: str, timeout: float = 3.0) -> dict[str, Any]:
    return _request(urllib.request.Request(url, method="GET"), timeout)


def _http_post_json(url: str, payload: dict[str, Any], timeout: float = 60.0) -> dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    # Intentionally omit any Origin header (GameDevAI :12349 rejects Origin with 403).
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    return _request(req, timeout, payload.get("model", ""))


def _http_error_snippet(exc: urllib.error.HTTPError, limit: int = 2048) -> str:
    """Read a bounded error body from one failed HTTP attempt; never retained raw."""
    try:
        return exc.read(limit).decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return ""


def _post_chat(url: str, payload: dict[str, Any], timeout: float = 60.0) -> dict[str, Any]:
    """POST chat payload; retry once without reasoning_effort on 400/422 rejection."""
    try:
        return _http_post_json(url, payload, timeout)
    except urllib.error.HTTPError as exc:
        if (
            exc.code in (400, 422)
            and "reasoning_effort" in payload
            and "reasoning_effort" in _http_error_snippet(exc).lower()
        ):
            compat = {key: value for key, value in payload.items() if key != "reasoning_effort"}
            return _http_post_json(url, compat, timeout)
        raise


def _resident_keys() -> list[str]:
    try:
        lms_bin = shutil.which("lms")
        if not lms_bin or not os.path.isabs(lms_bin):
            raise FileNotFoundError("lms")
        data = json.loads(subprocess.check_output([lms_bin, "ps", "--json"], timeout=15))
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise RuntimeError("Cannot verify GPU residency via lms ps --json") from exc
    if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
        raise RuntimeError("Unexpected lms ps response")
    return [row.get("modelKey") or row.get("identifier") or "" for row in data]


def discover_endpoint(
    desired_model: str,
    *,
    env_override: str | None = None,
    gamedevai_url: str = "http://127.0.0.1:12349",
    fallbacks: tuple[str, ...] = (
        "http://127.0.0.1:8080/v1",
        "http://127.0.0.1:8081/v1",
    ),
    timeout: float = 3.0,
) -> dict[str, Any]:
    """Return discovered chat endpoint descriptor or raise RuntimeError."""
    override = env_override if env_override is not None else os.environ.get("AI_OS_LOCAL_LLM_URL", "").strip()
    if override:
        base = override.rstrip("/")
        validate_endpoint(base)
        if urlsplit(base).port == 12349:
            gamedevai_url = base.removesuffix("/v1")
            fallbacks = ()
        else:
            return _openai_endpoint(desired_model, (base,), timeout)

    # A healthy lease gateway with unverified residency must fail closed.
    try:
        health = _http_get_json(f"{gamedevai_url.rstrip('/')}/health", timeout=timeout)
        if health.get("service") == "GameDevAI":
            resident = _resident_keys()
            if len(resident) > 1:
                raise RuntimeError(
                    f"Single-resident VRAM guardrail triggered: {len(resident)} models loaded ({resident})"
                )
            if resident and resident[0] == desired_model:
                return {
                    "kind": "gamedevai",
                    "chat_url": f"{gamedevai_url.rstrip('/')}/v1/chat/completions",
                    "model": desired_model,
                }
            raise RuntimeError(
                f"GameDevAI /health is UP, but desired model {desired_model!r} is not single-resident on "
                f"LM Studio (loaded={resident}). Warm via G:\\GameDevAI\\tools\\lmstudio_up.ps1 -SingleResident."
            )
    except urllib.error.URLError:
        pass
    except TimeoutError:
        pass

    return _openai_endpoint(desired_model, fallbacks, timeout)


def _openai_endpoint(desired_model: str, fallbacks: tuple[str, ...], timeout: float) -> dict[str, Any]:
    for base in fallbacks:
        try:
            data = _http_get_json(f"{base.rstrip('/')}/models", timeout=timeout)
            ids = [m.get("id") for m in data.get("data", []) if isinstance(m, dict)]
            if desired_model in ids:
                return {
                    "kind": "openai",
                    "chat_url": f"{base.rstrip('/')}/chat/completions",
                    "model": desired_model,
                }
        except (OSError, ValueError):
            continue

    raise RuntimeError(
        f"No reachable local LLM endpoint with {desired_model!r} ready "
        f"(OpenAI-compatible endpoints: {fallbacks})"
    )


def run_worker(
    role: str,
    prompt: str,
    *,
    endpoint: dict[str, Any],
    max_input_tokens: int = MAX_INPUT_TOKENS_DEFAULT,
    max_output_tokens: int = MAX_OUTPUT_TOKENS_DEFAULT,
    lessons_path: pathlib.Path = DEFAULT_LESSONS_PATH,
    escalation_out: pathlib.Path | None = None,
) -> tuple[int, dict[str, Any]]:
    context_tokens = ROLE_CONTEXT_TOKENS.get(role)
    if context_tokens is None:
        return 1, {
            "status": "needs_escalation",
            "reason": "unknown_role",
            "attempts": 0,
        }
    if (
        max_input_tokens < 16
        or max_output_tokens < 1
        or max_input_tokens + max_output_tokens > context_tokens
    ):
        return 1, {
            "status": "needs_escalation",
            "reason": "context_budget_exceeded",
            "context_tokens": context_tokens,
            "attempts": 0,
        }
    chunks = chunk_with_line_ranges(prompt, max_tokens=max_input_tokens)
    if len(chunks) != 1:
        # A partial prompt is not a successful execution of the whole task.
        return 1, {
            "status": "needs_escalation",
            "reason": "input_requires_decomposition",
            "chunks": len(chunks),
            "attempts": 0,
        }
    errors: list[str] = []
    matched: list[dict[str, Any]] = []

    max_attempts = 1 if role == "scout" else 2
    for attempt in range(1, max_attempts + 1):
        user_content = prompt
        if attempt == 2 and matched:
            hints = "; ".join(f"{m.get('id')}: {m.get('verified_fix')}" for m in matched)
            user_content += f"\n\n[Prior verified fixes from lessons.jsonl: {hints}]"

        payload = {
            "model": endpoint["model"],
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Respond strictly with JSON containing keys: status (ok|needs_escalation|error), "
                        "summary (string), edits (list), citations (list), confidence (0.0..1.0)."
                    ),
                },
                {"role": "user", "content": user_content},
            ],
            "response_format": {"type": "json_object"},
            "temperature": 0.1,
            "max_tokens": max_output_tokens,
            "reasoning_effort": REASONING_EFFORT,
        }
        try:
            raw = _post_chat(endpoint["chat_url"], payload)
            if raw.get("model") != endpoint["model"]:
                raise ValueError("missing or mismatched response model identity")
            choice = raw["choices"][0]
            if choice.get("finish_reason") != "stop":
                raise ValueError("response did not finish normally")
            content = choice["message"]["content"]
            if not isinstance(content, str) or not content.strip():
                raise ValueError("missing response content")
            parsed = json.loads(content)
            ok, reason = validate_worker_payload(parsed)
            if ok:
                # A well-formed abstention/error is not a successful candidate.
                return (0 if parsed["status"] == "ok" else 1), {
                    "result": parsed, "chunks": len(chunks), "attempts": attempt,
                }
            errors.append(f"attempt {attempt}: schema invalid: {reason}")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"attempt {attempt}: {exc}")

        if attempt == 1 and max_attempts > 1:
            matched = match_lessons(f"{prompt}\n{errors[-1]}", lessons_path=lessons_path)

    capsule = build_escalation_capsule(role, endpoint["model"], prompt, errors, matched)
    if escalation_out is not None:
        escalation_out.parent.mkdir(parents=True, exist_ok=True)
        escalation_out.write_bytes(capsule.encode("utf-8"))
    return 1, {"status": "escalated", "errors": errors, "matched_lessons": [m.get("id") for m in matched], "capsule_tokens": estimate_tokens(capsule)}


def run_self_test() -> int:
    """Deterministic loopback self-test verifying :12349 protocol, chunking, schema, and escalation."""
    state: dict[str, Any] = {"mode": "good", "origin_seen": False, "v1_models_hit": False, "calls": 0}

    class MockHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            # Keep mock HTTP logs off the worker's structured stdout.
            if os.environ.get("AIOS_SELF_TEST_DEBUG"):
                super().log_message(fmt, *args)

        def do_GET(self) -> None:
            if self.headers.get("Origin"):
                state["origin_seen"] = True
                self.send_error(403)
                return
            if self.path == "/health":
                body = json.dumps({"service": "GameDevAI", "version": 3, "pid": os.getpid()}).encode("utf-8")
                self._send_json(200, body)
            elif self.path == "/v1/models":
                state["v1_models_hit"] = True
                self.send_error(404)
            else:
                self.send_error(404)

        def do_POST(self) -> None:
            if self.headers.get("Origin"):
                state["origin_seen"] = True
                self.send_error(403)
                return
            if self.path != "/v1/chat/completions":
                self.send_error(403)
                return
            length = int(self.headers.get("Content-Length", "0"))
            req_body = json.loads(self.rfile.read(length).decode("utf-8"))
            state["calls"] += 1
            state["last_payload"] = req_body
            state["last_prompt"] = req_body["messages"][-1]["content"]
            if state["mode"] == "reject_reasoning" and "reasoning_effort" in req_body:
                self._send_json(400, json.dumps({"error": {"message": "unknown field: reasoning_effort"}}).encode("utf-8"))
                return
            if state["mode"] != "bad":
                inner = json.dumps(
                    {
                        "status": "needs_escalation" if state["mode"] == "abstain" else "ok",
                        "summary": "mock scout pass",
                        "edits": [],
                        "citations": ["scripts/local_worker.py:1"],
                        "confidence": 0.95,
                    }
                )
            else:
                inner = "{not-valid-json"
            response = {
                "choices": [{
                    "message": {"content": "" if state["mode"] == "empty" else inner},
                    "finish_reason": "length" if state["mode"] == "length" else "stop",
                }],
            }
            if state["mode"] != "missing_model":
                response["model"] = "wrong-model" if state["mode"] == "wrong_model" else req_body["model"]
            resp = json.dumps(response).encode("utf-8")
            self._send_json(200, resp)

        def _send_json(self, code: int, body: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        from unittest.mock import patch
        import unittest
        case = unittest.TestCase()
        model = ROLE_MODELS["scout"]
        with case.assertRaisesRegex(ValueError, "forbidden"):
            discover_endpoint(model, env_override="http://127.0.0.1:1234/v1")
        with patch.object(subprocess, "check_output") as ps:
            ps.return_value = json.dumps([{"modelKey": model}] * 2)
            with case.assertRaisesRegex(RuntimeError, "Single-resident"):
                discover_endpoint(model, env_override="", gamedevai_url=base, fallbacks=())
            ps.return_value = json.dumps([{"modelKey": model}])
            ep = discover_endpoint(model, env_override="", gamedevai_url=base, fallbacks=())
        case.assertEqual(ep["kind"], "gamedevai")
        case.assertFalse(state["v1_models_hit"], "must never probe /v1/models on GameDevAI")
        case.assertFalse(state["origin_seen"], "must never send Origin header")

        # 1. Oversized input is rejected without sending any partial request.
        big = "\n".join(f"line {i}: {'x' * 60}" for i in range(400))
        chunks = chunk_with_line_ranges(big, max_tokens=3500)
        case.assertGreaterEqual(len(chunks), 2)
        for ch in chunks:
            case.assertLessEqual(estimate_tokens(ch["text"]), 3500)
        rc, out = run_worker("scout", big, endpoint=ep)
        case.assertEqual((rc, out["attempts"], out["chunks"]), (1, 0, len(chunks)))
        case.assertEqual(out["reason"], "input_requires_decomposition")
        case.assertEqual(state["calls"], 0)

        rc, out = run_worker("scout", "complete prompt", endpoint=ep)
        case.assertEqual((rc, out["attempts"], out["chunks"]), (0, 1, 1))
        case.assertEqual(state["last_prompt"], "complete prompt")
        case.assertEqual(state["last_payload"].get("reasoning_effort"), REASONING_EFFORT)
        case.assertEqual(state["last_payload"].get("max_tokens"), MAX_OUTPUT_TOKENS_DEFAULT)
        for mode in ("wrong_model", "missing_model", "length", "empty", "bad", "abstain"):
            state["mode"] = mode
            before = state["calls"]
            rc, out = run_worker("scout", "complete prompt", endpoint=ep)
            case.assertEqual(rc, 1, mode)
            case.assertEqual(state["calls"] - before, 1, mode)

        # 1b. Context budget, role and compatibility retry guards.
        state["mode"] = "good"
        before = state["calls"]
        rc, out = run_worker("scout", "complete prompt", endpoint=ep, max_input_tokens=4000)
        case.assertEqual((rc, out["reason"], out["attempts"]), (1, "context_budget_exceeded", 0))
        rc, out = run_worker("ghost", "complete prompt", endpoint=ep)
        case.assertEqual((rc, out["reason"], out["attempts"]), (1, "unknown_role", 0))
        case.assertEqual(state["calls"], before)
        state["mode"] = "reject_reasoning"
        before = state["calls"]
        rc, out = run_worker("scout", "complete prompt", endpoint=ep)
        case.assertEqual((rc, out["attempts"]), (0, 1))
        case.assertEqual(state["calls"] - before, 2)
        case.assertNotIn("reasoning_effort", state["last_payload"])

        # 2. Two bad attempts -> lessons.jsonl lookup on retry #2 -> <= 1,500-token capsule
        state["mode"] = "bad"
        with tempfile.TemporaryDirectory() as td:
            cap_path = pathlib.Path(td) / "capsule.json"
            rc2, out2 = run_worker(
                "builder",
                "bindgen --diff unexpected argument",
                endpoint={**ep, "model": ROLE_MODELS["builder"]},
                escalation_out=cap_path,
            )
            case.assertEqual((rc2, out2["status"]), (1, "escalated"))
            case.assertIn("L007", out2["matched_lessons"])
            case.assertIn("Prior verified fixes", state["last_prompt"])
            cap_text = cap_path.read_text(encoding="utf-8")
            case.assertLessEqual(estimate_tokens(cap_text), MAX_ESCALATION_TOKENS)
            case.assertIn("L007", cap_text)
        print("SELF_TEST=PASS")
        return 0
    finally:
        srv.shutdown()
        srv.server_close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=tuple(ROLE_MODELS), default="scout")
    parser.add_argument("--prompt", default="")
    parser.add_argument("--input-file", type=pathlib.Path, default=None)
    parser.add_argument("--max-input-tokens", type=int, default=MAX_INPUT_TOKENS_DEFAULT)
    parser.add_argument("--max-output-tokens", type=int, default=MAX_OUTPUT_TOKENS_DEFAULT)
    parser.add_argument("--escalation-out", type=pathlib.Path, default=None)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--live-probe", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    if args.input_file is None and not args.prompt.strip():
        print("[OFFLINE] provide --prompt or --input-file", file=sys.stderr)
        return 2

    model = ROLE_MODELS[args.role]
    try:
        ep = discover_endpoint(model)
    except (RuntimeError, ValueError) as exc:
        print(f"[OFFLINE] {exc}", file=sys.stderr)
        return 2

    if args.live_probe:
        print(json.dumps({"ok": True, "endpoint": ep}))
        return 0

    text = args.input_file.read_text(encoding="utf-8") if args.input_file else args.prompt
    rc, result = run_worker(
        args.role,
        text,
        endpoint=ep,
        max_input_tokens=args.max_input_tokens,
        max_output_tokens=args.max_output_tokens,
        escalation_out=args.escalation_out,
    )
    print(json.dumps(result, indent=2))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
