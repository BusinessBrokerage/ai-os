import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from scripts import a2ui_wire_gate as wire
from scripts import a2ui_event_store as store
from contextlib import closing


def frame(kind, value):
    return (json.dumps({'version': '1.0', kind: value}) + '\n').encode()


class WireTests(unittest.TestCase):
    def setUp(self):
        self.gate = wire.FunctionGate({
            ('agent_to_renderer', 'device:sensors', 'read'): wire.Rule('agentOnly', False, True),
            ('agent_to_renderer', 'device:sensors', 'openUrl'): wire.Rule('rendererOnly', True, False),
            ('agent_to_renderer', 'device:sensors', 'activation'): wire.Rule('agentOnly', True, True),
            ('renderer_to_agent', 'data', 'lookup'): wire.Rule('rendererOnly', False, True, (('id', str),)),
        }, session_started=True, surfaces=['hud'])

    def call(self, name='read', call_id='one', **extra):
        return frame('callRendererFunction', {'functionCallId': call_id, 'callFunction': {'@call': name, 'catalogId': 'device:sensors', 'args': {}}, **extra})

    def test_denies_unsafe_calls_and_untrusted_fields(self):
        for item in (self.call('openUrl'), self.call('activation'), self.call('unknown'), self.call(surfaceId='unknown'), self.call(allowedCallers='agentOnly'), self.call(requiresUserActivation=False), b'{"version":"1.0","version":"1.0"}\n'):
            with self.assertRaisesRegex(ValueError, 'INVALID_FUNCTION_CALL'):
                self.gate.validate_call(item, direction='agent_to_renderer', taint_mask=0)
        with self.assertRaises(ValueError):
            self.gate.validate_call(self.call(), direction='agent_to_renderer', taint_mask=1)

    def test_correlation_and_replay(self):
        self.gate.validate_call(self.call(), direction='agent_to_renderer', taint_mask=0)
        with self.assertRaises(ValueError):
            self.gate.validate_call(self.call(), direction='agent_to_renderer', taint_mask=0)
        result = frame('rendererFunctionResponse', {'functionCallId': 'one', 'value': 'result'})
        self.assertEqual(self.gate.validate_response(result, direction='renderer_to_agent')['trust'], 'TAINTED_EXTERNAL')
        with self.assertRaises(ValueError):
            self.gate.validate_response(result, direction='renderer_to_agent')

    def test_reverse_direction_requires_known_surface_and_typed_args(self):
        payload = {'surfaceId': 'hud', 'functionCallId': 'back', 'callFunction': {'@call': 'lookup', 'catalogId': 'data', 'args': {'id': {'@call': 'evil'}}}}
        with self.assertRaises(ValueError):
            self.gate.validate_call(frame('callAgentFunction', payload), direction='renderer_to_agent', taint_mask=0)
        payload['callFunction']['args'] = {'id': 'valid'}
        self.gate.validate_call(frame('callAgentFunction', payload), direction='renderer_to_agent', taint_mask=0)
        result = frame('agentFunctionResponse', {'functionCallId': 'back', 'value': {}, 'error': {'code': 'x', 'message': 'x'}})
        with self.assertRaises(ValueError):
            self.gate.validate_response(result, direction='agent_to_renderer')
        result = frame('agentFunctionResponse', {'functionCallId': 'back', 'value': {}})
        self.assertEqual(self.gate.validate_response(result, direction='agent_to_renderer')['trust'], 'TAINTED_EXTERNAL')

    def test_session_and_frame_boundaries(self):
        gate = wire.FunctionGate({}, session_started=False)
        with self.assertRaises(ValueError):
            gate.validate_call(self.call(), direction='agent_to_renderer', taint_mask=0)
        for item in (self.call()[:-1], self.call() + self.call(), b'x' * (wire.MAX_FRAME + 1)):
            with self.assertRaises(ValueError):
                self.gate.validate_call(item, direction='agent_to_renderer', taint_mask=0)


class StoreTests(unittest.TestCase):
    def test_crash_recovery_and_fts_rebuild_preserve_provenance(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = str(Path(td) / 'events.sqlite')
            script = "from scripts.a2ui_event_store import connect, append_event; import os,sys; db=connect(sys.argv[1]); append_event(db,'source-a','TAINTED_EXTERNAL','longer than twelve characters'); db.execute(\"INSERT INTO events(source,trust,content) VALUES ('source-b','TRUSTED_LOCAL','uncommitted')\"); os._exit(7)"
            proc = subprocess.run([sys.executable, '-B', '-c', script, db_path], timeout=10)
            self.assertEqual(proc.returncode, 7)
            with closing(store.connect(db_path)) as db:
                self.assertEqual(db.execute('PRAGMA synchronous').fetchone()[0], 2)
                self.assertEqual(db.execute('SELECT source,trust FROM events').fetchall(), [('source-a', 'TAINTED_EXTERNAL')])
                store.append_event(db, 'secret-source', 'TAINT_SECRET_READ', 'privateword')
                store.rebuild_fts(db)
                self.assertEqual(store.search(db, 'privateword'), [])
                self.assertEqual(db.execute("SELECT trust FROM events WHERE source='secret-source'").fetchone()[0], 'TAINT_SECRET_READ')
                expected = [(1, 'source-a', 'TAINTED_EXTERNAL', 'longer than twelve characters')]
                self.assertEqual(store.search(db, 'characters'), expected)
                db.execute('DELETE FROM event_search')
                db.commit()
                self.assertEqual(store.search(db, 'characters'), [])
                store.rebuild_fts(db)
                self.assertEqual(store.search(db, 'characters'), expected)
                with self.assertRaises(ValueError):
                    store.append_event(db, 'source', 'unknown', 'bad')
