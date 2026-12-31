"""Staged ACP initialization contract; no native binary or provider is launched.

The synthetic transcript establishes parser/identity rules only. A future
controller must enforce process, filesystem, network and request accounting
independently in an authorized offline guest before using these requests.
"""
from scripts.ci_test_env import patched_environment
import json
import os
import re
import unittest
from pathlib import PurePosixPath
from unittest.mock import patch

from tools.ai_forge.governor_ipc import _object_no_duplicates
from tools.ai_forge.tests.test_governor_lifecycle import _require_isolated_guest

OPT_IN = 'AIOS_EAA_OPENCODE_FIXTURE'
MOUNT_DIAGNOSTIC_OPT_IN = 'AIOS_EAA_MOUNT_DIAGNOSTIC'
MARKER = 'DISPOSABLE_ACP_INITIALIZE_ONLY'
VERSION = '2.6.7'
AGENT_NAME = 'OpenCode'  # exact name observed in pinned offline ACP response
MODEL = 'fixture-local/fixture-model'
ROLE = 'aios-eaa-coordinator'
MAX_FRAME = 65536
# Metadata observed in the complete, hash-checked d7d63ec offline capture.
# Neither an offered effort nor a slash command permits selecting or invoking it.
_NATIVE_COMMANDS = (
    ('init', 'guided AGENTS.md setup'),
    ('review', 'review changes [commit|branch|pr], defaults to uncommitted'),
    ('goal', 'keep working until an objective is met [pause|resume|clear]'),
    ('automation', "create an automation, or list, update, pause, resume and delete this project's automations"),
    ('compact', 'Compact the session'),
)


def _effort_option():
    return {'id': 'effort', 'name': 'Effort', 'description': 'Available effort levels for this model',
            'category': 'thought_level', 'type': 'select', 'currentValue': 'default',
            'options': [{'value': value, 'name': label} for value, label in
                        (('low', 'Low'), ('medium', 'Medium'), ('high', 'High'), ('default', 'Default'))]}


def require_guest():
    if os.environ.get(OPT_IN) != MARKER:
        raise RuntimeError('separate ACP fixture opt-in required')
    if MOUNT_DIAGNOSTIC_OPT_IN in os.environ:
        raise RuntimeError('conflicting mount diagnostic fixture authorization')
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
    if type(options) is not list or len(options) != 3:
        raise ValueError('unexpected ACP config options')
    expected = {'model': MODEL, 'mode': ROLE, 'effort': 'default'}
    for item in options:
        if type(item) is not dict or item.get('type') != 'select':
            raise ValueError('invalid ACP config option')
        key = item.get('id')
        if type(key) is not str or key not in expected:
            raise ValueError('unknown or duplicate ACP option')
        value = expected.pop(key)
        if key == 'effort':
            if item != _effort_option():
                raise ValueError('unexpected ACP effort option')
            continue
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


def validate_native_session(init_raw, session_raw):
    """Pinned session/new reply plus at most one observed inert command notice.

    This proves selection only, not tool-policy enforcement. No notification
    can authorize a third request, and the caller never invokes commands.
    """
    if (type(session_raw) is not bytes or not 1 <= len(session_raw) <= MAX_FRAME
            or not session_raw.endswith(b'\n')):
        raise ValueError('invalid native session capture')
    frames = tuple(line+b'\n' for line in session_raw[:-1].split(b'\n'))
    if len(frames) not in (1, 2):
        raise ValueError('unexpected native session frame count')
    responses = []
    notices = []
    for frame in frames:
        obj = _frame(frame)
        if 'id' in obj:
            responses.append(frame)
        else:
            notices.append(obj)
    if len(responses) != 1:
        raise ValueError('unexpected native session response count')
    receipt = validate_transcript((init_raw, responses[0]))
    for notice in notices:
        if set(notice) != {'jsonrpc', 'method', 'params'} or notice['method'] != 'session/update':
            raise ValueError('unexpected native session notification')
        params = notice['params']
        if (type(params) is not dict or set(params) != {'sessionId', 'update'}
                or params['sessionId'] != receipt['session_id']):
            raise ValueError('notification session mismatch')
        update = params['update']
        if (type(update) is not dict or set(update) != {'sessionUpdate', 'availableCommands'}
                or update['sessionUpdate'] != 'available_commands_update'):
            raise ValueError('unexpected native update')
        commands = update['availableCommands']
        if commands != [{'name': name, 'description': description}
                        for name, description in _NATIVE_COMMANDS]:
            raise ValueError('unexpected native slash command')
    return receipt

def validate_pilot_terminal(raw, *, session_id, expected_text, expected_usage):
    """Strict synthetic-only pilot shape, separate from optional native ACP usage.

    ACP omits provider identity from its terminal result. The caller must
    independently bind provider-side evidence and total attempt coverage.
    """
    if (type(session_id) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', session_id)
            or type(expected_text) is not str or not 1<=len(expected_text)<=128
            or type(expected_usage) is not tuple or len(expected_usage)!=3
            or any(type(v) is not int or not 0<v<=2**53-1 for v in expected_usage)
            or expected_usage[0]+expected_usage[1]!=expected_usage[2]
            or type(raw) is not bytes or not 1<=len(raw)<=MAX_FRAME
            or not raw.endswith(b'\n')):
        raise ValueError('invalid synthetic pilot boundary')
    frames=raw[:-1].split(b'\n')
    if not 2<=len(frames)<=16:
        raise ValueError('invalid synthetic pilot frame count')
    chunks=[]
    for line in frames[:-1]:
        obj=_frame(line+b'\n')
        if set(obj)!={'jsonrpc','method','params'} or obj['method']!='session/update':
            raise ValueError('unexpected synthetic pilot update')
        params=obj['params']
        if (type(params) is not dict or set(params)!={'sessionId','update'}
                or params['sessionId']!=session_id):
            raise ValueError('synthetic pilot session mismatch')
        item=params['update']
        if (type(item) is not dict or set(item)!={'sessionUpdate','content'}
                or item['sessionUpdate']!='agent_message_chunk'):
            raise ValueError('unexpected synthetic pilot event')
        content=item['content']
        if (type(content) is not dict or set(content)!={'type','text'}
                or content['type']!='text' or type(content['text']) is not str
                or not content['text']):
            raise ValueError('invalid synthetic pilot text')
        chunks.append(content['text'])
    terminal=_result(_frame(frames[-1]+b'\n'),3)
    if (set(terminal)-{'stopReason','usage','_meta'}
            or terminal.get('stopReason')!='end_turn' or terminal.get('_meta',{})!={}):
        raise ValueError('invalid synthetic pilot terminal')
    usage=terminal.get('usage')
    fields=('inputTokens','outputTokens','totalTokens')
    if (type(usage) is not dict or set(usage)!=set(fields)
            or any(type(usage[key]) is not int for key in fields)
            or tuple(usage[key] for key in fields)!=expected_usage):
        raise ValueError('missing or mismatched synthetic terminal usage')
    if ''.join(chunks)!=expected_text:
        raise ValueError('synthetic pilot text mismatch')
    return {'decision':'HOLD','dispatch_allowed':False,'provider_requests_verified':False,
            'scope':'synthetic_acp_pilot_terminal','fixture_terminal_valid':True,
            'reported_usage':dict(zip(fields,expected_usage))}


def _wire(obj):
    return json.dumps(obj).encode('utf-8') + b'\n'


def _fixture_frames():
    init = {'jsonrpc': '2.0', 'id': 1, 'result': {
        'protocolVersion': 1, 'agentInfo': {'name': AGENT_NAME, 'version': VERSION}}}
    session = {'jsonrpc': '2.0', 'id': 2, 'result': {'sessionId': 'ses_fixture',
        'configOptions': [{'id': key, 'category': key, 'type': 'select',
                           'currentValue': value, 'options': [{'value': value, 'name': key}]}
                          for key, value in [('model', MODEL), ('mode', ROLE)]]}}
    session['result']['configOptions'].insert(1, _effort_option())
    return init, session


class AcpContractTests(unittest.TestCase):
    def test_guest_requires_explicit_opt_in(self):
        with patched_environment({OPT_IN: ''}), patch(__name__+'._require_isolated_guest') as guard:
            with self.assertRaises(RuntimeError):
                require_guest()
            guard.assert_not_called()
        with patched_environment({OPT_IN: MARKER}), patch(__name__+'._require_isolated_guest',
                side_effect=RuntimeError('not guest')) as guard:
            with self.assertRaisesRegex(RuntimeError, 'not guest'):
                require_guest()
            guard.assert_called_once_with()

    def test_guest_rejects_mount_diagnostic_marker_before_isolated_guard(self):
        for value in ('ONE_OFFLINE_MOUNT_OBSERVATION_ONLY', 'unexpected', ''):
            with self.subTest(value=value), patched_environment({
                    OPT_IN: MARKER, MOUNT_DIAGNOSTIC_OPT_IN: value}, clear=True), patch(
                    __name__+'._require_isolated_guest') as guard:
                with self.assertRaisesRegex(RuntimeError, 'conflicting mount diagnostic'):
                    require_guest()
                guard.assert_not_called()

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

    def test_native_session_allows_only_observed_inert_notice(self):
        init, session = map(_wire, _fixture_frames())
        notice = {'jsonrpc':'2.0','method':'session/update','params':{
            'sessionId':'ses_fixture','update':{'sessionUpdate':'available_commands_update',
                'availableCommands':[{'name':name,'description':description}
                                     for name,description in _NATIVE_COMMANDS]}}}
        for output in (session, session+_wire(notice), _wire(notice)+session):
            self.assertEqual(validate_native_session(init, output)['session_id'], 'ses_fixture')
        for bad in (session+session, session+_wire(notice)*2, session+_wire(notice)[:-1],
                    session+_wire({**notice, 'id':3}),
                    session+_wire({**notice, 'method':'session/request_permission'}),
                    session+_wire({**notice,'params':{**notice['params'],'sessionId':'other'}}),
                    session+_wire({**notice,'params':{**notice['params'],'update':{
                        'sessionUpdate':'available_commands_update','availableCommands':[
                            {'name':'shell','description':'bad'}]}}}),
                    session+_wire({**notice,'params':{**notice['params'],'update':{
                        'sessionUpdate':'available_commands_update','availableCommands':
                        notice['params']['update']['availableCommands'][:-1]}}}),
                    session+_wire({**notice,'params':{**notice['params'],'update':{
                        'sessionUpdate':'available_commands_update','availableCommands':
                        [{**c, 'description':'changed'} if c['name']=='goal' else c
                         for c in notice['params']['update']['availableCommands']]}}})):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_native_session(init, bad)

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
                lambda i,s: s['result']['configOptions'][2].update(currentValue='build'),
                lambda i,s: s['result']['configOptions'].append({'id':'effort'}),
                lambda i,s: s['result']['configOptions'].pop(1),
                lambda i,s: s['result']['configOptions'][1].update(currentValue='high'),
                lambda i,s: s['result']['configOptions'][1].update(category='mode'),
                lambda i,s: s['result']['configOptions'][1].update(description='changed'),
                lambda i,s: s['result']['configOptions'][1]['options'].reverse(),
                lambda i,s: s['result']['configOptions'][1]['options'][0].update(value='paid/model'),
                lambda i,s: s['result']['configOptions'][1]['options'][0].update(name='Other'),
                lambda i,s: s['result']['configOptions'][1]['options'].append({'value':'extra','name':'Extra'}),
                lambda i,s: s['result']['configOptions'][1].update(extra=True),
                lambda i,s: s['result'].update(sessionId='../../session')):
            init, session = _fixture_frames()
            mutate(init, session)
            with self.assertRaises(ValueError):
                validate_transcript((_wire(init), _wire(session)))


if __name__ == '__main__':
    unittest.main()
