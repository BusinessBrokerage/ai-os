"""Staged ACP initialization contract; no native binary or provider is launched.

The synthetic transcript establishes parser/identity rules only. A future
controller must enforce process, filesystem, network and request accounting
independently in an authorized offline guest before using these requests.
"""
import json
import os
import re
import unittest
from pathlib import PurePosixPath
from unittest.mock import patch

from tools.ai_forge.governor_ipc import _object_no_duplicates
from tools.ai_forge.tests.test_governor_lifecycle import _require_isolated_guest

OPT_IN = 'AIOS_EAA_OPENCODE_FIXTURE'
MARKER = 'DISPOSABLE_ACP_INITIALIZE_ONLY'
VERSION = '2.6.7'
AGENT_NAME = 'OpenCode'  # exact name observed in pinned offline ACP response
MODEL = 'fixture-local/fixture-model'
ROLE = 'aios-eaa-coordinator'
MAX_FRAME = 65536


def require_guest():
    if os.environ.get(OPT_IN) != MARKER:
        raise RuntimeError('separate ACP fixture opt-in required')
    _require_isolated_guest()


def staged_requests(cwd):
    """Fixed ACP v1 requests for a private empty guest work directory."""
    if (type(cwd) is not str or '\\' in cwd or len(cwd) > 256
            or not re.fullmatch(r'/tmp/eaa-acp-[0-9a-f]{16}/work', cwd)
            or str(PurePosixPath(cwd)) != cwd):
        raise ValueError('invalid fixture cwd')
    return (
        {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
            'protocolVersion': 1, 'clientCapabilities': {}}},
        {'jsonrpc': '2.0', 'id': 2, 'method': 'session/new', 'params': {
            'cwd': cwd, 'mcpServers': [], 'additionalDirectories': []}},
    )


def _constant(value):
    raise ValueError('invalid JSON constant')


def _frame(raw):
    if (type(raw) is not bytes or not 1 <= len(raw) <= MAX_FRAME
            or not raw.endswith(b'\n') or b'\n' in raw[:-1]):
        raise ValueError('invalid ACP frame')
    obj = json.loads(raw.decode('utf-8'), object_pairs_hook=_object_no_duplicates,
                     parse_constant=_constant)
    if type(obj) is not dict or obj.get('jsonrpc') != '2.0':
        raise ValueError('invalid ACP JSON-RPC')
    return obj


def _result(obj, req_id):
    if (set(obj) != {'jsonrpc', 'id', 'result'} or type(obj['id']) is not int
            or obj['id'] != req_id or type(obj['result']) is not dict):
        raise ValueError('unexpected ACP response')
    return obj['result']


def _options(options):
    if type(options) is not list or len(options) != 2:
        raise ValueError('unexpected ACP config options')
    expected = {'model': MODEL, 'mode': ROLE}
    for item in options:
        if type(item) is not dict or item.get('type') != 'select':
            raise ValueError('invalid ACP config option')
        key = item.get('id')
        if type(key) is not str or key not in expected:
            raise ValueError('unknown or duplicate ACP option')
        value = expected.pop(key)
        choices = item.get('options')
        if (item.get('category') != key or item.get('currentValue') != value
                or type(choices) is not list or len(choices) != 1
                or type(choices[0]) is not dict or choices[0].get('value') != value
                or 'options' in choices[0]):
            raise ValueError('unexpected ACP model or agent choice')


def validate_transcript(frames):
    """Recognize strictly bounded responses; unexpected frames always HOLD.

    This is deliberately not a generic ACP client: supported notifications
    will be widened only using a pinned native capture and explicit review.
    No usage claims, dispatch permission, or runtime attestation are returned.
    """
    if type(frames) is not tuple or len(frames) != 2:
        raise ValueError('unexpected ACP transcript length')
    init = _result(_frame(frames[0]), 1)
    info = init.get('agentInfo')
    if (type(init.get('protocolVersion')) is not int or init['protocolVersion'] != 1
            or type(info) is not dict or info.get('name') != AGENT_NAME
            or info.get('version') != VERSION):
        raise ValueError('unexpected ACP runtime identity')
    session = _result(_frame(frames[1]), 2)
    sid = session.get('sessionId')
    if type(sid) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', sid):
        raise ValueError('invalid ACP session identity')
    _options(session.get('configOptions'))
    return {'decision': 'HOLD', 'dispatch_allowed': False, 'native_verified': False,
            'scope': 'synthetic_acp_transcript', 'session_id': sid}


def _wire(obj):
    return json.dumps(obj).encode('utf-8') + b'\n'


def _fixture_frames():
    init = {'jsonrpc': '2.0', 'id': 1, 'result': {
        'protocolVersion': 1, 'agentInfo': {'name': AGENT_NAME, 'version': VERSION}}}
    session = {'jsonrpc': '2.0', 'id': 2, 'result': {'sessionId': 'ses_fixture',
        'configOptions': [{'id': key, 'category': key, 'type': 'select',
                           'currentValue': value, 'options': [{'value': value, 'name': key}]}
                          for key, value in [('model', MODEL), ('mode', ROLE)]]}}
    return init, session


class AcpContractTests(unittest.TestCase):
    def test_guest_requires_explicit_opt_in(self):
        with patch.dict(os.environ, {OPT_IN: ''}), patch(__name__+'._require_isolated_guest') as guard:
            with self.assertRaises(RuntimeError):
                require_guest()
            guard.assert_not_called()
        with patch.dict(os.environ, {OPT_IN: MARKER}), patch(__name__+'._require_isolated_guest',
                side_effect=RuntimeError('not guest')) as guard:
            with self.assertRaisesRegex(RuntimeError, 'not guest'):
                require_guest()
            guard.assert_called_once_with()

    def test_requests_only_create_private_session_no_prompt_or_auth(self):
        requests = staged_requests('/tmp/eaa-acp-0123456789abcdef/work')
        self.assertEqual([x['method'] for x in requests], ['initialize', 'session/new'])
        self.assertEqual(requests[1]['params']['mcpServers'], [])
        self.assertEqual(requests[1]['params']['additionalDirectories'], [])
        for path in ('/tmp/eaa-acp-0123456789abcdef/work/..', '/home/user',
                     'C:/Users/user', '/tmp/eaa-acp-0123456789abcdef/work/peer'):
            with self.assertRaises(ValueError):
                staged_requests(path)

    def test_valid_synthetic_transcript_remains_hold(self):
        receipt = validate_transcript(tuple(map(_wire, _fixture_frames())))
        self.assertEqual(receipt, {'decision': 'HOLD', 'dispatch_allowed': False,
            'native_verified': False, 'scope': 'synthetic_acp_transcript', 'session_id': 'ses_fixture'})

    def test_wire_order_and_injected_requests_fail_closed(self):
        init, session = map(_wire, _fixture_frames())
        for frames in ((session, init), (init,), (init, session, _wire({'method': 'session/request_permission'})),
                       (init, b'{"jsonrpc":"2.0","id":2,"id":2,"result":{}}\n'),
                       (init, b'{"jsonrpc":"2.0","id":2,"result":{"x":NaN}}\n'),
                       (init, session[:-1]), (init, b'x' * (MAX_FRAME+1)),
                       (init, _wire({'jsonrpc':'2.0','id':2,'error':{'code':-1}}))):
            with self.subTest(length=len(frames)), self.assertRaises(ValueError):
                validate_transcript(frames)

    def test_identity_and_hidden_fallback_fail_closed(self):
        def change_init(i, key, value):
            i['result'][key] = value
        def change_option(s, key, value):
            s['result']['configOptions'][0][key] = value
        for mutate in (
                lambda i,s: change_init(i, 'protocolVersion', True),
                lambda i,s: change_init(i, 'agentInfo', {'name':AGENT_NAME,'version':'2.6.6'}),
                lambda i,s: i.update(id=True),
                lambda i,s: change_option(s,'currentValue','paid/model'),
                lambda i,s: change_option(s,'options',[{'value':MODEL},{'value':'paid/model'}]),
                lambda i,s: change_option(s,'id','mode'),
                lambda i,s: s['result']['configOptions'][1].update(currentValue='build'),
                lambda i,s: s['result']['configOptions'].append({'id':'effort'}),
                lambda i,s: s['result'].update(sessionId='../../session')):
            init, session = _fixture_frames()
            mutate(init, session)
            with self.assertRaises(ValueError):
                validate_transcript((_wire(init), _wire(session)))


if __name__ == '__main__':
    unittest.main()
