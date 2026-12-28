"""A2UI 1.0 function-RPC validation subset; no dispatch or authorization service.

Caller direction/session and catalog rules come from a trusted host, not JSON.
This only validates read-only calls; activation, mutating calls, dynamic
expressions, other A2UI messages and renderer identity are out of scope.
"""
import json
from dataclasses import dataclass

MAX_FRAME = 65536
MAX_CALLS = 256
INVALID = 'INVALID_FUNCTION_CALL'


def _pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(INVALID)
        obj[key] = value
    return obj


def _invalid_constant(_):
    raise ValueError(INVALID)


def _parse(frame, kind):
    try:
        if not isinstance(frame, bytes) or len(frame) > MAX_FRAME or not frame.endswith(b'\n') or b'\n' in frame[:-1]:
            raise ValueError(INVALID)
        data = json.loads(frame.decode('utf-8'), object_pairs_hook=_pairs, parse_constant=_invalid_constant)
        if not isinstance(data, dict) or set(data) != {'version', kind} or data['version'] != '1.0' or not isinstance(data[kind], dict):
            raise ValueError(INVALID)
        return data[kind]
    except (ValueError, RecursionError, UnicodeError) as exc:
        raise ValueError(INVALID) from exc


def _id(value):
    return isinstance(value, str) and 0 < len(value) <= 256 and not any(ord(ch) < 32 for ch in value)


@dataclass(frozen=True)
class Rule:
    allowed_callers: str = 'rendererOnly'
    requires_user_activation: bool = True
    read_only: bool = False
    args: tuple = ()  # Strict required scalar args: (name, Python type).


class FunctionGate:
    def __init__(self, catalogs, *, session_started=False, surfaces=()):
        self.catalogs = dict(catalogs)  # keys: (direction, catalogId, name)
        self.session_started = session_started is True
        self.surfaces = frozenset(surfaces)
        self.seen = set()
        self.pending = set()

    def validate_call(self, frame, *, direction, taint_mask):
        if direction not in ('agent_to_renderer', 'renderer_to_agent') or not self.session_started or type(taint_mask) is not int or taint_mask != 0:
            raise ValueError(INVALID)
        is_agent = direction == 'agent_to_renderer'
        kind = 'callRendererFunction' if is_agent else 'callAgentFunction'
        payload = _parse(frame, kind)
        if not {'functionCallId', 'callFunction'} <= set(payload) <= {'functionCallId', 'callFunction', 'surfaceId'}:
            raise ValueError(INVALID)
        call_id = payload['functionCallId']
        surface = payload.get('surfaceId')
        if not _id(call_id) or ('surfaceId' in payload and (not _id(surface) or surface not in self.surfaces)) or (not is_agent and not _id(surface)):
            raise ValueError(INVALID)
        call = payload['callFunction']
        if not isinstance(call, dict) or not {'@call', 'catalogId'} <= set(call) <= {'@call', 'catalogId', 'args'}:
            raise ValueError(INVALID)
        catalog, name = call['catalogId'], call['@call']
        if not _id(catalog) or not _id(name):
            raise ValueError(INVALID)
        rule = self.catalogs.get((direction, catalog, name))
        allowed = ('agentOnly', 'rendererOrAgent') if is_agent else ('rendererOnly', 'rendererOrAgent')
        if not isinstance(rule, Rule) or rule.allowed_callers not in allowed or rule.requires_user_activation is not False or rule.read_only is not True:
            raise ValueError(INVALID)
        args = call.get('args', {})
        schema = dict(rule.args)
        if not isinstance(args, dict) or set(args) != set(schema) or any(t not in (str, int, bool) or type(args[k]) is not t or (t is str and len(args[k]) > 4096) for k, t in schema.items()):
            raise ValueError(INVALID)
        key = (direction, call_id)
        if key in self.seen or len(self.seen) >= MAX_CALLS:
            raise ValueError(INVALID)
        self.seen.add(key)
        self.pending.add(key)
        return payload  # Validation only, never execute a function here.

    def validate_response(self, frame, *, direction):
        if direction not in ('agent_to_renderer', 'renderer_to_agent') or not self.session_started:
            raise ValueError(INVALID)
        is_agent = direction == 'agent_to_renderer'
        payload = _parse(frame, 'agentFunctionResponse' if is_agent else 'rendererFunctionResponse')
        if set(payload) not in ({'functionCallId', 'value'}, {'functionCallId', 'error'}):
            raise ValueError(INVALID)
        if 'error' in payload:
            error = payload['error']
            if not isinstance(error, dict) or set(error) != {'code', 'message'} or not _id(error['code']) or not isinstance(error['message'], str):
                raise ValueError(INVALID)
        call_id = payload['functionCallId']
        if not _id(call_id):
            raise ValueError(INVALID)
        key = ('renderer_to_agent' if is_agent else 'agent_to_renderer', call_id)
        if key not in self.pending:
            raise ValueError(INVALID)
        self.pending.remove(key)
        return {'payload': payload, 'trust': 'TAINTED_EXTERNAL'}
