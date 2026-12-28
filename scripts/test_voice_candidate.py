import json
import pathlib
import shutil
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BASH = shutil.which('bash') or r'C:\Program Files\Git\bin\bash.exe'


@unittest.skipUnless(pathlib.Path(BASH).is_file() or shutil.which(BASH), 'bash unavailable')
class VoiceControlTests(unittest.TestCase):
    def run_ctl(self, *args):
        proc = subprocess.run([BASH, 'os/scripts/ai-os-voice-ctl.sh', *args], cwd=ROOT, capture_output=True, text=True, timeout=10)
        return proc.returncode, json.loads(proc.stdout)

    def test_no_live_voice_claim(self):
        for action in ('status', 'stt', 'tts'):
            with self.subTest(action=action):
                code, payload = self.run_ctl(action)
                self.assertNotEqual(code, 0)
                self.assertFalse(payload['ok'])
                self.assertFalse(payload['ready'])
                self.assertIsNone(payload['vram_mb'])

    def test_dry_run_not_runtime_evidence(self):
        for action in ('status', 'stt', 'tts'):
            code, payload = self.run_ctl('--dry-run', action)
            self.assertEqual(code, 0)
            self.assertTrue(payload['dry_run'])
            self.assertFalse(payload['ready'])
            self.assertIsNone(payload['vram_mb'])

    def test_multiple_actions_rejected(self):
        code, payload = self.run_ctl('--dry-run', 'status', 'tts')
        self.assertNotEqual(code, 0)
        self.assertFalse(payload['ok'])

import base64
import importlib.util
import io
import struct
import sys
import tempfile

spec = importlib.util.spec_from_file_location('voice_candidate', ROOT / 'os/optional/voice/ai_voice.py')
voice = importlib.util.module_from_spec(spec)
spec.loader.exec_module(voice)


class FakeBackend:
    def __init__(self):
        self.worker = None
        self.synth_calls = []

    def synthesize(self, text):
        self.synth_calls.append(text)
        return 16000, [0.0, 0.1, -0.1]

    def transcribe(self, samples):
        assert self.worker.queue == []
        return 'external words'


class CandidateWorkerTests(unittest.TestCase):
    def setUp(self):
        self.backend = FakeBackend()
        self.worker = voice.VoiceWorker(self.backend)
        self.backend.worker = self.worker

    def test_queue_reuses_backend_and_cancels_pending(self):
        handle = self.worker.handle
        self.assertTrue(handle({'action': 'status'})['ready'])
        self.assertIsNone(handle({'action': 'status'})['vram_mb'])
        self.assertEqual(handle({'action': 'enqueue', 'clauses': ['one', 'two']})['queued'], 2)
        segment = handle({'action': 'next'})
        self.assertEqual(segment['sample_rate'], 16000)
        self.assertEqual(len(base64.b64decode(segment['pcm16_b64'])), 6)
        result = handle({'action': 'cancel'})
        self.assertEqual(result['dropped'], 1)
        self.assertFalse(result['inflight_cancelled'])
        self.assertTrue(handle({'action': 'next'})['empty'])
        self.assertEqual(self.backend.synth_calls, ['one'])

    def test_silence_preserves_queue_and_speech_clears_before_decode(self):
        handle = self.worker.handle
        handle({'action': 'enqueue', 'clauses': ['one']})
        silence = base64.b64encode(b'\x00' * 320).decode()
        self.assertFalse(handle({'action': 'speech', 'pcm16_b64': silence})['speech'])
        self.assertEqual(len(self.worker.queue), 1)
        audio = base64.b64encode(struct.pack('<160h', *([1000] * 160))).decode()
        result = handle({'action': 'speech', 'pcm16_b64': audio})
        self.assertTrue(result['speech'])
        self.assertEqual(result['trust'], 'TAINTED_EXTERNAL')
        self.assertEqual(result['queued'], 0)

    def test_invalid_requests_do_not_enqueue_or_transcribe(self):
        for data in ({'action': 'enqueue', 'clauses': ['a'] * 9}, {'action': 'enqueue', 'clauses': ['a' * 251]}, {'action': 'speech', 'pcm16_b64': '???'}, {'action': 'speech', 'pcm16_b64': 'AA=='}, {'action': 'status', 'file': 'secret'}, {'action': []}):
            with self.subTest(data=data):
                self.assertFalse(self.worker.handle(data)['ok'])
        self.assertEqual(self.worker.queue, [])

    def test_stream_bounds_and_json_failure(self):
        out = io.StringIO()
        self.assertEqual(voice.serve(self.worker, io.BytesIO(b'bad\n' + b'x' * (voice.MAX_LINE + 1)), out), 2)
        self.assertEqual([json.loads(line)['ok'] for line in out.getvalue().splitlines()], [False, False])

    def test_missing_assets_cannot_report_ready(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run([sys.executable, '-B', str(ROOT / 'os/optional/voice/ai_voice.py'), '--model-root', tmp], capture_output=True, text=True, timeout=10)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(json.loads(proc.stdout)['ready'])

    def test_candidate_remains_unshipped(self):
        container = (ROOT / 'os/Containerfile').read_text(encoding='utf-8')
        self.assertNotIn('os/optional/voice', container)
        self.assertNotIn('COPY os/systemd/ai-voice.service', container)
