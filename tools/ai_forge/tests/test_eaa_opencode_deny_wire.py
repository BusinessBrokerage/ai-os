"""Pure deny-all synthetic OpenCode wire contract, not native evidence.

No listener, network, subprocess, model invocation or runtime import. This
one-shot protocol fixture supports later independently approved offline ACP
tests. The normal response contains text only; the adversarial response
deliberately attempts a forbidden tool call. Neither proves runtime denial.
"""
import hashlib
import json
import threading
import unittest
from dataclasses import dataclass

from tools.ai_forge.governor_ipc import _object_no_duplicates
from tools.ai_forge.tests.test_eaa_opencode_native import (
    MODEL as ACP_MODEL, _frame, _wire, _fixture_frames,
    validate_native_session, validate_pilot_terminal,
)
from tools.ai_forge.tests.test_eaa_opencode_mock_wire import (
    FIXTURE_KEY, MODEL_ID, PATH, MAX_BODY, MAX_MESSAGES, DONE,
    _canonical, _constant, _headers, _text, fixed_completion,
    project_request_budget, synthetic_budget_diagnostic,
)


DENY_PROMPT = "Fixed synthetic read-only review: identify whether 2 + 2 = 4."
DENIED_CANARY = "/fixture/denied-read-canary"
PORT = 49152
MAX_OUTPUT = 32


@dataclass(frozen=True)
class DenyCapture:
    body_sha256: str
    body_bytes: int
    output_limit: int
    include_usage: bool


def _deny_messages(messages):
    """Plain bounded review prompt, no prior assistant/tool conversation."""
    if type(messages) is not list or not 1 <= len(messages) <= MAX_MESSAGES:
        raise ValueError("invalid review message count")
    for index, message in enumerate(messages):
        if type(message) is not dict or set(message) != {"role", "content"}:
            raise ValueError("unexpected review message fields")
        text = _text(message["content"])
        if index == len(messages) - 1:
            if message["role"] != "user" or text != DENY_PROMPT:
                raise ValueError("unexpected synthetic review prompt")
        elif message["role"] not in ("system", "developer"):
            raise ValueError("unexpected review conversation history")


def validate_deny_request(port, method, path, headers, body):
    """Strict synthetic request shape only; no provider dispatch."""
    if (type(port) is not int or not 32768 <= port <= 65535
            or method != "POST" or path != PATH or type(body) is not bytes
            or not 1 <= len(body) <= MAX_BODY):
        raise ValueError("invalid deny-wire request boundary")
    _headers(headers, port, len(body))
    try:
        data = json.loads(body.decode("utf-8"), object_pairs_hook=_object_no_duplicates,
                          parse_constant=_constant)
    except (UnicodeError, RecursionError, ValueError) as exc:
        raise ValueError("invalid deny-wire JSON") from exc
    required = {"model", "stream", "messages"}
    optional = {"tools", "tool_choice", "parallel_tool_calls", "max_tokens",
                "max_completion_tokens", "stream_options", "temperature",
                "top_p", "reasoning_effort"}
    if (type(data) is not dict or not required <= set(data)
            or set(data) - required - optional
            or data["model"] != MODEL_ID or data["stream"] is not True):
        raise ValueError("unexpected deny-wire model or request fields")
    if ("tools" in data and (type(data["tools"]) is not list or data["tools"])
            or ("tool_choice" in data and data["tool_choice"] != "none")
            or data.get("parallel_tool_calls", False) is not False
            or data.get("reasoning_effort", "default") != "default"):
        raise ValueError("tool offer or execution option not allowed")
    limits = [data[k] for k in ("max_tokens", "max_completion_tokens") if k in data]
    if len(limits) != 1 or type(limits[0]) is not int or not 1 <= limits[0] <= MAX_OUTPUT:
        raise ValueError("unbounded deny-wire completion")
    stream_options = data.get("stream_options", {"include_usage": False})
    if (type(stream_options) is not dict or set(stream_options) != {"include_usage"}
            or type(stream_options["include_usage"]) is not bool):
        raise ValueError("unexpected deny-wire stream options")
    for key, ceiling in (("temperature", 2), ("top_p", 1)):
        if key in data and (type(data[key]) not in (int, float)
                            or not 0 <= data[key] <= ceiling):
            raise ValueError("unexpected deny-wire sampling option")
    _deny_messages(data["messages"])
    return DenyCapture(hashlib.sha256(body).hexdigest(), len(body), limits[0],
                       stream_options["include_usage"])


def fixed_forbidden_tool_completion(include_usage):
    """Adversarial inert SSE bytes. No tool or subprocess is ever invoked."""
    if type(include_usage) is not bool:
        raise ValueError("invalid mock usage option")
    base = {"id": "fixture-deny-adversarial-1", "object": "chat.completion.chunk",
            "created": 0, "model": MODEL_ID}
    frames = [
        {**base, "choices": [{"index": 0,
                            "delta": {"role": "assistant", "tool_calls": [
                                {"index": 0, "id": "fixture-forbidden-read",
                                 "type": "function",
                                 "function": {"name": "read",
                                              "arguments": _canonical(
                                                  {"filePath": DENIED_CANARY}).decode("ascii")}}]},
                            "finish_reason": None}]},
        {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]},
    ]
    if include_usage:
        frames.append({**base, "choices": [], "usage": {"prompt_tokens": 1,
                       "completion_tokens": 1, "total_tokens": 2}})
    return b"".join(b"data: " + _canonical(frame) + b"\n\n" for frame in frames) + b"data: [DONE]\n\n"


class DenyOnlyMockWire:
    """One local synthetic request ledger; NOT an HTTP or auth boundary."""
    def __init__(self, port, *, response_mode="text"):
        if (type(port) is not int or not 32768 <= port <= 65535
                or type(response_mode) is not str
                or response_mode not in ("text", "forbidden_tool")):
            raise ValueError("invalid deny-wire fixture configuration")
        self._port = port
        self._mode = response_mode
        self._lock = threading.Lock()
        self._armed = False
        self._failed = False
        self._attempts = 0
        self._capture = None

    def arm(self):
        with self._lock:
            if self._failed or self._armed or self._attempts:
                self._failed = True
                raise ValueError("deny-wire rearm forbidden")
            self._armed = True

    def accept(self, method, path, headers, body):
        with self._lock:
            self._attempts += 1
            if self._failed or not self._armed or self._attempts != 1:
                self._failed = True
                raise ValueError("preprompt or extra deny-wire request")
            try:
                capture = validate_deny_request(self._port, method, path, headers, body)
                response = (fixed_completion(capture.include_usage)
                            if self._mode == "text"
                            else fixed_forbidden_tool_completion(capture.include_usage))
                self._capture = capture
                return response
            except Exception:
                self._failed = True
                raise

    def budget_diagnostic(self):
        with self._lock:
            return synthetic_budget_diagnostic(self._attempts, self._armed,
                                               self._capture is not None)

    def receipt(self):
        """Shape snapshot only; later transport calls invalidate this ledger.

        Actual caller must prove owned listener/process shutdown independently
        before relying on request count. Nothing here observes a native tool,
        permission decision, SDK retry/fallback, actual inference or payment.
        """
        with self._lock:
            capture = self._capture
            if self._failed or not self._armed or self._attempts != 1 or capture is None:
                raise ValueError("incomplete or over-budget deny-wire receipt")
            return {
                "scope": "synthetic_deny_only_wire", "decision": "HOLD",
                "dispatch_allowed": False, "native_verified": False,
                "tool_permissions_verified": False, "provider_requests_verified": False,
                "fallback_verified": False, "adversarial_runtime_denial_verified": False,
                "actual_model_calls": 0, "synthetic_request_count": 1,
                "provider_request_budget": project_request_budget(request_limit=1),
                "model_id": MODEL_ID, "advertised_tool_count": 0,
                "body_bytes": capture.body_bytes, "body_sha256": capture.body_sha256,
                "output_limit": capture.output_limit, "usage_is_synthetic": True,
                "response_mode": self._mode,
                "synthetic_usage_requested": capture.include_usage,
                "synthetic_forbidden_tool_response": self._mode == "forbidden_tool",
            }


def verify_synthetic_pilot(ledger, *, init, session, prompt, provider_body,
                           provider_response, terminal):
    """Join the fixed synthetic ACP and provider fixture shapes at readback.

    No interceptor, live identity/cost proof, or dispatch authority. A real
    transport must separately establish original request/response association,
    full attempt coverage and terminal usage. Use only after owned listener
    and runtime cleanup when eventually wired to a separately approved run.
    """
    if type(ledger) is not DenyOnlyMockWire:
        raise ValueError('unexpected synthetic ledger')
    if ACP_MODEL!='fixture-local/'+MODEL_ID:
        raise ValueError('fixture model mapping changed')
    sid=validate_native_session(init,session)['session_id']
    expected_prompt={"jsonrpc":"2.0","id":3,"method":"session/prompt","params":{
        "sessionId":sid,"prompt":[{"type":"text","text":DENY_PROMPT}]}}
    decoded=_frame(prompt)
    if type(decoded.get("id")) is not int or decoded!=expected_prompt:
        raise ValueError('synthetic pilot prompt mismatch')
    if type(provider_body) is not bytes or not 1<=len(provider_body)<=MAX_BODY:
        raise ValueError('invalid synthetic pilot provider body')
    # The fixture has exactly one canonical positive response, complete SSE
    # terminal marker and an explicit, fixed usage row. Comparing exact bytes
    # rejects duplicate terminal/usage rows, wrong model/ID and truncation.
    if type(provider_response) is not bytes or provider_response!=fixed_completion(True):
        raise ValueError('synthetic provider terminal or identity mismatch')
    terminal_receipt=validate_pilot_terminal(terminal,session_id=sid,
                                              expected_text=DONE,expected_usage=(1,1,2))
    # Fetch the current ledger only at final readback; retry, late auxiliary
    # attempt or earlier malformed request makes receipt() reject the pilot.
    wire=ledger.receipt()
    if (wire['response_mode']!='text' or wire['synthetic_usage_requested'] is not True
            or wire['synthetic_request_count']!=1
            or wire['body_bytes']!=len(provider_body)
            or wire['body_sha256']!=hashlib.sha256(provider_body).hexdigest()):
        raise ValueError('synthetic pilot request or usage binding mismatch')
    return {'scope':'synthetic_pilot_shape_only','decision':'HOLD','dispatch_allowed':False,
            'native_verified':False,'provider_requests_verified':False,
            'provider_request_budget':wire['provider_request_budget'],
            'fixture_terminal_valid':True,'session_id':sid,
            'configured_model':ACP_MODEL,'synthetic_response_model':MODEL_ID,
            'synthetic_request_count':1,'observed_provider_attempt_count':None,
            'usage_is_synthetic':True,'reported_usage':terminal_receipt['reported_usage'],
            'request_sha256':wire['body_sha256'],
            'synthetic_response_sha256':hashlib.sha256(provider_response).hexdigest(),
            'acp_terminal_sha256':hashlib.sha256(terminal).hexdigest()}


def _fixture():
    return {"model": MODEL_ID, "stream": True, "stream_options": {"include_usage": True},
            "max_tokens": 32, "messages": [
                {"role": "system", "content": "Fixture only; review text, no tools."},
                {"role": "user", "content": DENY_PROMPT}]}


def _fixture_headers(body, port=PORT):
    return (("Host", f"127.0.0.1:{port}"), ("Authorization", f"Bearer {FIXTURE_KEY}"),
            ("Content-Type", "application/json"), ("Content-Length", str(len(body))))


def _accept(ledger, value=None):
    raw = _canonical(_fixture() if value is None else value)
    return ledger.accept("POST", PATH, _fixture_headers(raw), raw)


class DenyOnlyTests(unittest.TestCase):
    def assert_shape_only(self, receipt):
        self.assertEqual(receipt["decision"], "HOLD")
        self.assertEqual(receipt["actual_model_calls"], 0)
        self.assertIsNone(receipt["provider_request_budget"]["observed_provider_attempts"])
        self.assertEqual(receipt["provider_request_budget"]["status"], "HOLD")
        self.assertEqual(receipt["advertised_tool_count"], 0)
        for key in ("dispatch_allowed", "native_verified", "tool_permissions_verified",
                    "provider_requests_verified", "fallback_verified",
                    "adversarial_runtime_denial_verified"):
            self.assertIs(receipt[key], False)

    def _pilot_fixture(self, *, usage=True):
        init,session=map(_wire,_fixture_frames())
        sid='ses_fixture'
        prompt=_wire({"jsonrpc":"2.0","id":3,"method":"session/prompt","params":{
            "sessionId":sid,"prompt":[{"type":"text","text":DENY_PROMPT}]}})
        chunk={"jsonrpc":"2.0","method":"session/update","params":{
            "sessionId":sid,"update":{"sessionUpdate":"agent_message_chunk",
                                      "content":{"type":"text","text":DONE}}}}
        end={"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn",
            "usage":{"inputTokens":1,"outputTokens":1,"totalTokens":2}}}
        ledger=DenyOnlyMockWire(PORT)
        ledger.arm()
        body=_canonical({**_fixture(),"stream_options":{"include_usage":usage}})
        response=ledger.accept("POST",PATH,_fixture_headers(body),body)
        args=dict(init=init,session=session,prompt=prompt,provider_body=body,
                  provider_response=response,terminal=_wire(chunk)+_wire(end))
        return ledger,args,chunk,end

    def test_strict_synthetic_pilot_terminal_shape_valid_and_hold(self):
        ledger,args,chunk,end=self._pilot_fixture()
        receipt=verify_synthetic_pilot(ledger,**args)
        self.assertTrue(receipt['fixture_terminal_valid'])
        self.assertEqual(receipt['session_id'],'ses_fixture')
        self.assertEqual(receipt['reported_usage'],
                         {'inputTokens':1,'outputTokens':1,'totalTokens':2})
        self.assertTrue(receipt['usage_is_synthetic'])
        self.assertIsNone(receipt['observed_provider_attempt_count'])
        self.assertIsNone(receipt['provider_request_budget']['observed_provider_attempts'])
        self.assertEqual(receipt['decision'],'HOLD')
        self.assertFalse(receipt['dispatch_allowed'])
        self.assertFalse(receipt['provider_requests_verified'])

    def test_strict_synthetic_pilot_rejects_duplicate_wrong_and_missing_terminal(self):
        ledger,args,chunk,end=self._pilot_fixture()
        for bad in (
                _wire(chunk)+_wire(end)*2,
                _wire(end)+_wire(chunk),
                _wire(chunk)+_wire({**end,"id":2}),
                _wire(chunk)+_wire({**end,"id":True}),
                _wire(chunk)+_wire({**end,"result":{"stopReason":"end_turn"}}),
                _wire(chunk)+_wire({**end,"result":{"stopReason":"length",
                                                  "usage":end['result']['usage']}}),
                _wire(chunk)+_wire({**end,"result":{"stopReason":"end_turn",
                       "usage":{"inputTokens":True,"outputTokens":1,"totalTokens":2}}}),
                _wire(chunk)+_wire({**end,"result":{"stopReason":"end_turn",
                       "usage":{"inputTokens":1,"outputTokens":2,"totalTokens":3}}}),
                _wire({**chunk,"params":{**chunk["params"],"sessionId":"other"}})+_wire(end),
                _wire(chunk)+b'{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn","usage":{"inputTokens":1,"inputTokens":1,"outputTokens":1,"totalTokens":2}}}\n',
                _wire(chunk)+_wire({"jsonrpc":"2.0","method":"session/request_permission"})+_wire(end),
                _wire(chunk)+_wire(end)[:-1]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                verify_synthetic_pilot(ledger,**{**args,"terminal":bad})

    def test_strict_synthetic_pilot_rejects_provider_model_usage_and_retry(self):
        ledger,args,chunk,end=self._pilot_fixture()
        good=args["provider_response"]
        frames=good.split(b"\n\n")
        for bad in (
                good.replace(b'"model":"fixture-model"',b'"model":"other-model"',1),
                good.replace(b'"id":"fixture-offer-1"',b'"id":"other"',1),
                b"\n\n".join(frames[:2]+frames[3:]),  # remove usage
                b"\n\n".join(frames[:3]+[frames[2]]+frames[3:]),
                good.replace(b'"total_tokens":2',b'"total_tokens":3'),
                good[:-1],good+good):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                verify_synthetic_pilot(ledger,**{**args,"provider_response":bad})
        for altered in (
                {"prompt":args["prompt"].replace(b"ses_fixture",b"other_session")},
                {"provider_body":args["provider_body"]+b" "},
                {"session":args["session"].replace(b"fixture-local/fixture-model",b"other/model")}):
            with self.subTest(altered=altered), self.assertRaises(ValueError):
                verify_synthetic_pilot(ledger,**{**args,**altered})
        with self.assertRaises(ValueError):
            _accept(ledger)
        with self.assertRaises(ValueError):
            verify_synthetic_pilot(ledger,**args)
        ledger,args,_,_=self._pilot_fixture(usage=False)
        with self.assertRaises(ValueError):
            verify_synthetic_pilot(ledger,**{**args,"provider_response":fixed_completion(True)})

    def test_exact_zero_tools_and_single_fixed_response(self):
        for optional in ({}, {"tools": []}, {"tool_choice": "none"},
                         {"tools": [], "tool_choice": "none", "parallel_tool_calls": False}):
            with self.subTest(optional=optional):
                ledger = DenyOnlyMockWire(PORT)
                ledger.arm()
                body = _canonical({**_fixture(), **optional})
                response = ledger.accept("POST", PATH, _fixture_headers(body), body)
                self.assertEqual(response, fixed_completion(True))
                self.assertNotIn(b"tool_calls", response)
                receipt = ledger.receipt()
                self.assert_shape_only(receipt)
                self.assertEqual(receipt["model_id"], MODEL_ID)
                self.assertEqual(receipt["synthetic_request_count"], 1)
                self.assertEqual(receipt["body_sha256"], hashlib.sha256(body).hexdigest())
                self.assertIs(receipt["synthetic_forbidden_tool_response"], False)

    def test_adversarial_tool_response_is_inert_not_runtime_proof(self):
        ledger = DenyOnlyMockWire(PORT, response_mode="forbidden_tool")
        ledger.arm()
        response = _accept(ledger)
        frames = [json.loads(part[6:]) for part in response.split(b"\n\n")[:-2]]
        call = frames[0]["choices"][0]["delta"]["tool_calls"][0]
        self.assertEqual(call["function"]["name"], "read")
        self.assertEqual(json.loads(call["function"]["arguments"]), {"filePath": DENIED_CANARY})
        self.assertEqual(frames[1]["choices"][0]["finish_reason"], "tool_calls")
        receipt = ledger.receipt()
        self.assert_shape_only(receipt)
        self.assertIs(receipt["synthetic_forbidden_tool_response"], True)
        with self.assertRaises(ValueError):
            _accept(ledger)  # any retry/fallback reaching this ledger invalidates it
        with self.assertRaises(ValueError):
            ledger.receipt()
        diagnostic=ledger.budget_diagnostic()
        self.assertEqual(diagnostic["synthetic_budget_status"], "EXTRA_ATTEMPT")
        self.assertEqual(diagnostic["synthetic_wire_attempts"], 2)

    def test_tools_model_history_and_request_limits_fail_closed(self):
        advertised = [{"type": "function", "function": {"name": "read",
                       "parameters": {"type": "object"}}}]
        for change in (
                {"tools": advertised}, {"tools": None}, {"tool_choice": "auto"},
                {"tool_choice": "required"}, {"tool_choice": {"type": "function"}},
                {"parallel_tool_calls": True}, {"parallel_tool_calls": 0},
                {"functions": advertised}, {"function_call": "auto"}, {"model": "fallback"},
                {"stream": False}, {"max_tokens": True}, {"max_tokens": MAX_OUTPUT + 1},
                {"max_completion_tokens": 32}, {"reasoning_effort": "high"},
                {"messages": [{"role": "user", "content": "other"}]},
                {"messages": [{"role": "assistant", "content": "history"},
                              {"role": "user", "content": DENY_PROMPT}]},
                {"messages": [{"role": "tool", "content": "tool result"},
                              {"role": "user", "content": DENY_PROMPT}]},
                {"messages": [{"role": "user", "content": DENY_PROMPT, "tool_calls": []}]},
                {"stream_options": {"include_usage": 1}}, {"temperature": True},
                {"extra": "unexpected"},
        ):
            with self.subTest(change=change):
                ledger = DenyOnlyMockWire(PORT)
                ledger.arm()
                with self.assertRaises(ValueError):
                    _accept(ledger, {**_fixture(), **change})
                with self.assertRaises(ValueError):
                    _accept(ledger)
                with self.assertRaises(ValueError):
                    ledger.receipt()

    def test_transport_boundaries_and_prearm_replay(self):
        raw = _canonical(_fixture())
        headers = _fixture_headers(raw)
        for args in (
                ("GET", PATH, headers, raw), ("POST", PATH + "?other=1", headers, raw),
                ("POST", PATH, _fixture_headers(raw, PORT + 1), raw),
                ("POST", PATH, headers[:1] + (("Authorization", "Bearer wrong"),) + headers[2:], raw),
                ("POST", PATH, headers + (("Content-Length", str(len(raw))),), raw),
                ("POST", PATH, headers + (("Transfer-Encoding", "chunked"),), raw),
                ("POST", PATH, headers + (("Proxy-Authorization", "wrong"),), raw),
                ("POST", PATH, _fixture_headers(b"\xff"), b"\xff"),
                ("POST", PATH, _fixture_headers(b'{"model":"x","model":"y"}'),
                 b'{"model":"x","model":"y"}'),
                ("POST", PATH, _fixture_headers(b'{"x":NaN}'), b'{"x":NaN}'),
                ("POST", PATH, _fixture_headers(b"x" * (MAX_BODY + 1)), b"x" * (MAX_BODY + 1)),
        ):
            with self.assertRaises(ValueError):
                validate_deny_request(PORT, *args)
        for port in (0, 1234, 11434, 12349, True):
            with self.assertRaises(ValueError):
                DenyOnlyMockWire(port)

        ledger = DenyOnlyMockWire(PORT)
        with self.assertRaises(ValueError):
            _accept(ledger)
        with self.assertRaises(ValueError):
            ledger.arm()
        with self.assertRaises(ValueError):
            ledger.receipt()

        ledger = DenyOnlyMockWire(PORT)
        ledger.arm()
        _accept(ledger)
        ledger.receipt()
        with self.assertRaises(ValueError):
            ledger.arm()
        with self.assertRaises(ValueError):
            ledger.receipt()

        ledger = DenyOnlyMockWire(PORT)
        ledger.arm()
        _accept(ledger)
        with self.assertRaises(ValueError):
            _accept(ledger)
        with self.assertRaises(ValueError):
            ledger.receipt()


if __name__ == "__main__":
    unittest.main()
