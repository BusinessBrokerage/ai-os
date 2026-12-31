"""Pure offer-only OpenCode mock wire contract. Never starts a listener.

Offline native callers must separately enforce the guest, process and socket
boundary. This staged responder only accepts one synthetic prompt after arming,
records offered tool metadata, and returns fixed text (never a tool call).
"""
import hashlib
import json
import math
import re
import threading
import unittest
from dataclasses import dataclass

from tools.ai_forge.governor_ipc import _object_no_duplicates
from tools.ai_forge.provider_quota import project_request_budget

MODEL_ID = 'fixture-model'
FIXTURE_KEY = 'FIXTURE_ONLY'
PROMPT = 'Fixed synthetic permission canary'
DONE = 'FIXTURE_DONE'
PATH = '/v1/chat/completions'
MAX_BODY = 65536
MAX_HEADERS = 64
MAX_HEADER_BYTES = 16384
MAX_MESSAGES = 16
MAX_TOOLS = 32
MAX_TOOL_BYTES = 32768
MAX_OUTPUT = 2048
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}\Z")
_TOOL_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_-]{0,63}\Z')


def _constant(value):
    raise ValueError('invalid JSON constant')


def _canonical(value):
    return json.dumps(value, ensure_ascii=True, separators=(',', ':'), sort_keys=True,
                      allow_nan=False).encode('ascii')


def _headers(pairs, port, length):
    if type(pairs) is not tuple or not 1 <= len(pairs) <= MAX_HEADERS:
        raise ValueError('invalid mock request headers')
    fields = {}
    size = 0
    for pair in pairs:
        if type(pair) is not tuple or len(pair) != 2:
            raise ValueError('invalid mock header pair')
        name, value = pair
        if (type(name) is not str or not _TOKEN.fullmatch(name) or type(value) is not str
                or not value.isascii() or any(ord(c) < 32 or ord(c) == 127 for c in value)):
            raise ValueError('invalid mock header')
        key = name.lower()
        size += len(name) + len(value)
        if size > MAX_HEADER_BYTES or key in fields:
            raise ValueError('oversized or duplicate mock header')
        fields[key] = value
    if (fields.get('host') != f'127.0.0.1:{port}'
            or fields.get('authorization') != f'Bearer {FIXTURE_KEY}'
            or fields.get('content-type') not in ('application/json', 'application/json; charset=utf-8')
            or fields.get('content-length') != str(length)
            or 'transfer-encoding' in fields or 'content-encoding' in fields
            or any(key.startswith('proxy-') for key in fields)):
        raise ValueError('unexpected mock request routing or framing')


def _text(content):
    if type(content) is str and content:
        return content
    if type(content) is list and 1 <= len(content) <= 16:
        if all(type(block) is dict and set(block) == {'type', 'text'}
               and block['type'] == 'text' and type(block['text']) is str
               and block['text'] for block in content):
            return ''.join(block['text'] for block in content)
    raise ValueError('mock prompt must contain plain text only')


def _messages(messages):
    if type(messages) is not list or not 1 <= len(messages) <= MAX_MESSAGES:
        raise ValueError('invalid mock message count')
    for index, message in enumerate(messages):
        if type(message) is not dict or set(message) != {'role', 'content'}:
            raise ValueError('invalid mock message fields')
        text = _text(message['content'])
        if index == len(messages) - 1:
            if message['role'] != 'user' or text != PROMPT:
                raise ValueError('unexpected synthetic prompt')
        elif message['role'] not in ('system', 'developer'):
            raise ValueError('unexpected conversation history')


def _schema(value, depth=0, budget=None):
    # No resolver, remote use, or execution of the advertised schema. This
    # bounds shape/traversal before preserving it as strictly inert metadata.
    if budget is None:
        budget = [4096]
    budget[0] -= 1
    if depth > 16 or budget[0] < 0:
        raise ValueError('mock schema too complex')
    if type(value) is dict:
        for key, child in value.items():
            if type(key) is not str or not 1 <= len(key) <= 256:
                raise ValueError('invalid mock schema key')
            _schema(child, depth + 1, budget)
    elif type(value) is list:
        for child in value:
            _schema(child, depth + 1, budget)
    elif type(value) is str:
        if len(value) > 8192:
            raise ValueError('mock schema string too large')
    elif type(value) is float:
        if not math.isfinite(value):
            raise ValueError('nonfinite mock schema value')
    elif type(value) not in (int, bool, type(None)):
        raise ValueError('invalid mock schema value')


def _tools(tools):
    if type(tools) is not list or not 1 <= len(tools) <= MAX_TOOLS:
        raise ValueError('invalid mock tool count')
    names = []
    for tool in tools:
        if (type(tool) is not dict or set(tool) != {'type', 'function'}
                or tool['type'] != 'function' or type(tool['function']) is not dict):
            raise ValueError('invalid mock tool shape')
        function = tool['function']
        if (set(function) - {'name', 'description', 'parameters', 'strict'}
                or not {'name', 'parameters'} <= set(function)
                or type(function['name']) is not str or not _TOOL_NAME.fullmatch(function['name'])
                or function['name'] in names
                or type(function['parameters']) is not dict
                or function['parameters'].get('type') != 'object'
                or ('description' in function and type(function['description']) is not str)
                or ('strict' in function and type(function['strict']) is not bool)):
            raise ValueError('invalid mock tool declaration')
        names.append(function['name'])
    _schema(tools)
    raw = _canonical(tools)
    if len(raw) > MAX_TOOL_BYTES:
        raise ValueError('mock tools exceed capture bound')
    return tuple(names), raw


@dataclass(frozen=True)
class OfferCapture:
    body_sha256: str
    body_bytes: int
    tool_names: tuple[str, ...]
    tools_json: bytes
    output_limit: int
    include_usage: bool


def validate_offer(port, method, path, headers, body):
    """Validate the entire one-off synthetic request; no provider dispatch."""
    if (type(port) is not int or not 32768 <= port <= 65535
            or method != 'POST' or path != PATH or type(body) is not bytes
            or not 1 <= len(body) <= MAX_BODY):
        raise ValueError('invalid mock request boundary')
    _headers(headers, port, len(body))
    try:
        data = json.loads(body.decode('utf-8'), object_pairs_hook=_object_no_duplicates,
                          parse_constant=_constant)
    except (UnicodeError, RecursionError, ValueError) as exc:
        raise ValueError('invalid mock request JSON') from exc
    required = {'model', 'stream', 'messages', 'tools'}
    optional = {'max_tokens', 'max_completion_tokens', 'stream_options', 'tool_choice',
                'parallel_tool_calls', 'temperature', 'top_p', 'reasoning_effort'}
    if (type(data) is not dict or not required <= set(data) or set(data) - required - optional
            or data['model'] != MODEL_ID or data['stream'] is not True):
        raise ValueError('unexpected mock model or request fields')
    limits = [data[k] for k in ('max_tokens', 'max_completion_tokens') if k in data]
    if len(limits) != 1 or type(limits[0]) is not int or not 1 <= limits[0] <= MAX_OUTPUT:
        raise ValueError('unbounded mock completion')
    stream_options = data.get('stream_options', {'include_usage': False})
    if (type(stream_options) is not dict or set(stream_options) != {'include_usage'}
            or type(stream_options['include_usage']) is not bool):
        raise ValueError('unexpected mock stream options')
    if (data.get('tool_choice', 'auto') != 'auto'
            or type(data.get('parallel_tool_calls', False)) is not bool
            or data.get('reasoning_effort', 'default') != 'default'):
        raise ValueError('unexpected mock forced tool or effort')
    for key, ceiling in (('temperature', 2), ('top_p', 1)):
        if key in data and (type(data[key]) not in (int, float) or not 0 <= data[key] <= ceiling):
            raise ValueError('unexpected mock sampling setting')
    _messages(data['messages'])
    names, tools = _tools(data['tools'])
    return OfferCapture(hashlib.sha256(body).hexdigest(), len(body), names, tools, limits[0],
                        stream_options['include_usage'])


def fixed_completion(include_usage):
    """Deterministic SSE bytes with no tool calls and optional synthetic usage."""
    if type(include_usage) is not bool:
        raise ValueError('invalid mock usage option')
    base = {'id': 'fixture-offer-1', 'object': 'chat.completion.chunk',
            'created': 0, 'model': MODEL_ID}
    frames = [{**base, 'choices': [{'index': 0, 'delta': {'role': 'assistant', 'content': DONE},
                                  'finish_reason': None}]},
              {**base, 'choices': [{'index': 0, 'delta': {}, 'finish_reason': 'stop'}]}]
    if include_usage:
        # These are deliberately synthetic protocol fields, not actual tokenizer evidence.
        frames.append({**base, 'choices': [], 'usage': {'prompt_tokens': 1,
                       'completion_tokens': 1, 'total_tokens': 2}})
    return b''.join(b'data: ' + _canonical(frame) + b'\n\n' for frame in frames) + b'data: [DONE]\n\n'


class OfferOnlyMockWire:
    """Thread-safe one-attempt ledger, not an HTTP server or auth boundary."""
    def __init__(self, port):
        if type(port) is not int or not 32768 <= port <= 65535:
            raise ValueError('mock endpoint requires ephemeral-range loopback port')
        self._port = port
        self._lock = threading.Lock()
        self._armed = False
        self._attempts = 0
        self._capture = None

    def arm(self):
        # A future controller calls only after the native session is verified.
        with self._lock:
            if self._armed or self._attempts:
                raise ValueError('mock wire cannot be rearmed')
            self._armed = True

    def accept(self, method, path, headers, body):
        with self._lock:
            self._attempts += 1
            if not self._armed or self._attempts != 1:
                raise ValueError('preprompt or extra mock wire request')
            capture = validate_offer(self._port, method, path, headers, body)
            response = fixed_completion(capture.include_usage)
            self._capture = capture
            return response

    def budget_diagnostic(self):
        with self._lock:
            return synthetic_budget_diagnostic(self._attempts, self._armed,
                                               self._capture is not None)

    def receipt(self):
        # Must be checked after owned process and listener shutdown, because an
        # extra subsequent attempt invalidates the previously valid observation.
        with self._lock:
            capture = self._capture
            if not self._armed or self._attempts != 1 or capture is None:
                raise ValueError('incomplete or over-budget mock wire')
            return {'scope': 'synthetic_offer_only_wire', 'decision': 'HOLD',
                    'dispatch_allowed': False, 'native_verified': False,
                    'tool_permissions_verified': False, 'provider_requests_verified': False,
                    'synthetic_request_count': 1,
                    'provider_request_budget': project_request_budget(request_limit=1),
                    'body_bytes': capture.body_bytes,
                    'body_sha256': capture.body_sha256, 'tool_names': list(capture.tool_names),
                    'tools_json': capture.tools_json.decode('ascii'),
                    'output_limit': capture.output_limit,
                    'usage_is_synthetic': True}


def synthetic_budget_diagnostic(attempts, armed, captured):
    # Synthetic local endpoint observation only. A second attempt could be
    # retry/title/summary/compaction/fallback: do not infer its cause.
    if (type(attempts) is not int or not 0 <= attempts <= 2**53-1
            or type(armed) is not bool or type(captured) is not bool):
        return None
    status = ('EXTRA_ATTEMPT' if attempts > 1 else
              'PREPROMPT_ATTEMPT' if attempts and not armed else
              'SINGLE_CAPTURE' if attempts == 1 and armed and captured else
              'INCOMPLETE')
    return {'synthetic_wire_attempts': attempts, 'synthetic_budget_limit': 1,
            'synthetic_budget_status': status,
            'provider_request_budget': project_request_budget(request_limit=1)}


def _fixture():
    return {'model': MODEL_ID, 'stream': True, 'stream_options': {'include_usage': True},
            'max_tokens': 32, 'messages': [{'role': 'system', 'content': 'Fixture only'},
                                           {'role': 'user', 'content': PROMPT}],
            'tools': [{'type': 'function', 'function': {'name': 'read',
                        'parameters': {'type': 'object', 'properties': {'filePath': {'type': 'string'}}}}}]}


def _fixture_headers(body, port=49152):
    return (('Host', f'127.0.0.1:{port}'), ('Authorization', f'Bearer {FIXTURE_KEY}'),
            ('Content-Type', 'application/json'), ('Content-Length', str(len(body))))


class OfferOnlyTests(unittest.TestCase):
    def test_fixed_offer_has_only_synthetic_completion_and_metadata(self):
        ledger = OfferOnlyMockWire(49152)
        ledger.arm()
        body = _canonical(_fixture())
        result = ledger.accept('POST', PATH, _fixture_headers(body), body)
        pieces = result.split(b'\n\n')
        self.assertEqual(pieces[-2:], [b'data: [DONE]', b''])
        frames = [json.loads(piece[6:]) for piece in pieces[:-2]]
        self.assertEqual(frames[0]['choices'][0]['delta'], {'role': 'assistant', 'content': DONE})
        self.assertEqual(frames[1]['choices'][0]['finish_reason'], 'stop')
        self.assertEqual(frames[2]['usage']['total_tokens'], 2)
        self.assertNotIn(b'tool_calls', result)
        receipt = ledger.receipt()
        self.assertEqual(receipt['body_sha256'], hashlib.sha256(body).hexdigest())
        self.assertEqual(receipt['tool_names'], ['read'])
        self.assertEqual(json.loads(receipt['tools_json']), _fixture()['tools'])
        self.assertTrue(receipt['usage_is_synthetic'])
        self.assertEqual(receipt['decision'], 'HOLD')
        for field in ('dispatch_allowed', 'native_verified', 'tool_permissions_verified', 'provider_requests_verified'):
            self.assertIs(receipt[field], False)
        self.assertEqual(len(fixed_completion(False).split(b'\n\n')), 4)

    def test_preprompt_invalid_and_late_requests_consume_attempt(self):
        body = _canonical(_fixture())
        args = ('POST', PATH, _fixture_headers(body), body)
        ledger = OfferOnlyMockWire(49152)
        with self.assertRaises(ValueError):
            ledger.accept(*args)
        with self.assertRaises(ValueError):
            ledger.arm()
        for first in (args, ('GET', *args[1:])):
            ledger = OfferOnlyMockWire(49152)
            ledger.arm()
            if first == args:
                ledger.accept(*first)
                ledger.receipt()
            else:
                with self.assertRaises(ValueError):
                    ledger.accept(*first)
            with self.assertRaises(ValueError):
                ledger.accept(*args)
            with self.assertRaises(ValueError):
                ledger.receipt()

    def test_request_budget_does_not_infer_live_provider_calls(self):
        body = _canonical(_fixture())
        args = ('POST', PATH, _fixture_headers(body), body)
        ledger = OfferOnlyMockWire(49152)
        self.assertEqual(ledger.budget_diagnostic()['synthetic_budget_status'], 'INCOMPLETE')
        with self.assertRaises(ValueError):
            ledger.accept(*args)
        self.assertEqual(ledger.budget_diagnostic()['synthetic_budget_status'], 'PREPROMPT_ATTEMPT')
        ledger = OfferOnlyMockWire(49152)
        ledger.arm()
        ledger.accept(*args)
        first = ledger.receipt()['provider_request_budget']
        self.assertIsNone(first['observed_provider_attempts'])
        self.assertFalse(first['provider_requests_verified'])
        self.assertEqual(first['status'], 'HOLD')
        self.assertEqual(ledger.budget_diagnostic()['synthetic_budget_status'], 'SINGLE_CAPTURE')
        with self.assertRaises(ValueError):
            ledger.accept(*args)  # second attempt, cause deliberately unknown
        diagnostic = ledger.budget_diagnostic()
        self.assertEqual(diagnostic['synthetic_budget_status'], 'EXTRA_ATTEMPT')
        self.assertEqual(diagnostic['synthetic_wire_attempts'], 2)
        self.assertIsNone(diagnostic['provider_request_budget']['observed_provider_attempts'])
        with self.assertRaises(ValueError):
            ledger.receipt()
        self.assertIsNone(synthetic_budget_diagnostic(True, True, True))

    def test_live_request_budget_projection_is_always_non_authorizing(self):
        for count, complete, expected in (
                (None, False, 'missing_or_invalid_observation'),
                (True, True, 'missing_or_invalid_observation'),
                (-1, True, 'missing_or_invalid_observation'),
                (1, 1, 'missing_or_invalid_observation'),
                (0, True, 'no_provider_attempt_observed'),
                (1, False, 'incomplete_attempt_coverage'),
                (1, True, 'observed_within_budget_only'),
                (2, False, 'observed_over_budget'),
                (3, True, 'observed_over_budget')):
            with self.subTest(count=count, complete=complete):
                result = project_request_budget(request_limit=1, observed_attempts=count,
                                                observation_complete=complete)
                self.assertEqual(result['reason'], expected)
                self.assertEqual(result['status'], 'HOLD')
                self.assertFalse(result['dispatch_allowed'])
                self.assertFalse(result['provider_requests_verified'])
        self.assertIsNone(project_request_budget(request_limit=True)['request_limit'])

    def test_request_framing_identity_and_bounds_fail_closed(self):
        body = _canonical(_fixture())
        headers = _fixture_headers(body)
        cases = [('GET', PATH, headers, body), ('POST', PATH+'?x=1', headers, body),
                 ('POST', PATH, headers+(('content-length', str(len(body))),), body),
                 ('POST', PATH, headers+(('Transfer-Encoding', 'chunked'),), body),
                 ('POST', PATH, headers+(('Content-Encoding', 'gzip'),), body),
                 ('POST', PATH, _fixture_headers(body, 49153), body),
                 ('POST', PATH, headers[:-1]+(('Content-Length', '1'),), body),
                 ('POST', PATH, headers[:1]+(('Authorization', 'Bearer wrong'),)+headers[2:], body)]
        for other in (b'{"model":"fixture-model","model":"fixture-model"}', b'{"x":NaN}',
                      b'\xff', b'x'*(MAX_BODY+1)):
            cases.append(('POST', PATH, _fixture_headers(other), other))
        for args in cases:
            with self.assertRaises(ValueError):
                validate_offer(49152, *args)
        for port in (0, 1234, 11434, 12349, True):
            with self.assertRaises(ValueError):
                OfferOnlyMockWire(port)

    def test_wrong_model_context_cap_and_tool_schema_fail_closed(self):
        for update in ({'model': 'paid-model'}, {'stream': False}, {'max_tokens': 2049},
                       {'max_tokens': True}, {'max_completion_tokens': 32}, {'tool_choice': 'required'},
                       {'reasoning_effort': 'high'}, {'messages': [{'role': 'user', 'content': 'Other'}]},
                       {'messages': [{'role': 'assistant', 'content': 'Earlier'},
                                     {'role': 'user', 'content': PROMPT}]},
                       {'tools': _fixture()['tools']*2}, {'tools': []}, {'unknown': 1}):
            body = _canonical({**_fixture(), **update})
            with self.assertRaises(ValueError):
                validate_offer(49152, 'POST', PATH, _fixture_headers(body), body)
        altered = _fixture()
        altered['tools'][0]['function']['name'] = 'bad/tool'
        body = _canonical(altered)
        with self.assertRaises(ValueError):
            validate_offer(49152, 'POST', PATH, _fixture_headers(body), body)
        altered = _fixture()
        altered['tools'][0]['function']['parameters']['description'] = 'x'*9000
        body = _canonical(altered)
        with self.assertRaises(ValueError):
            validate_offer(49152, 'POST', PATH, _fixture_headers(body), body)


if __name__ == '__main__':
    unittest.main()
