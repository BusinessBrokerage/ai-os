"""Adversarial held-out fixtures for exact offline edit candidates."""
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.eaa_edit import deterministic_replacement, validate_candidate, _unique_pairs
from tools.ai_forge.cto.core import CTO
from tools.ai_forge.queue import TaskTicket


class EaaEditTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = 'tools/ai_forge/layers.py'
        self.target = self.root / self.path
        self.target.parent.mkdir(parents=True)
        self.text = 'def work(x):\n    value = x + 1\n    return value\n\ndef other():\n    return 17\n'
        self.target.write_bytes(self.text.encode())
        (self.root / 'AGENTS.md').write_bytes(b'Keep verification immutable.\n')
        (self.root / 'llms.txt').write_bytes(b'No dispatch.\n')
        self.git('init', '-q'); self.git('config', 'user.name', 'Fixture')
        self.git('config', 'user.email', 'fixture@example.invalid'); self.git('config', 'core.autocrlf', 'false')
        self.git('add', '.'); self.git('commit', '-qm', 'fixture')
        self.rev = self.git('rev-parse', 'HEAD').strip()
        self.cto = CTO(self.root)
        self.ticket = TaskTicket('T1', 'Test', 'tier2_builder', [self.path], 'Change arithmetic',
                                 ['Do not edit other'], 'python -m unittest')
        self.request = {'commit': self.rev, 'path': self.path,
                        'base_sha256': hashlib.sha256(self.text.encode()).hexdigest(),
                        'first_line': 2, 'last_line': 2, 'old': '    value = x + 1\n', 'new': '    value = x + 2\n'}

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.root), *args], text=True)

    def validate(self, **kw):
        return validate_candidate(self.cto, self.rev, self.ticket, 'work', dict(self.request, **kw))

    def test_exact_preview_never_writes_or_claims_pass(self):
        self.target.write_bytes(b'working tree changed, not the pinned base\n')
        out = self.validate()
        self.assertIn('+    value = x + 2\n', out['diff'])
        self.assertEqual(out['candidate_sha256'], hashlib.sha256(self.text.replace('x + 1', 'x + 2').encode()).hexdigest())
        self.assertFalse(out['applied']); self.assertFalse(out['execution_authorized'])
        self.assertIsNone(out['verified_success'])
        self.assertEqual(self.target.read_bytes(), b'working tree changed, not the pinned base\n')
        self.assertEqual(out['verify_cmd_sha256'], hashlib.sha256(self.ticket.verify_cmd.encode()).hexdigest())

    def test_reject_wrong_identity_range_and_exact_old(self):
        for kw in ({'commit': '0'*40}, {'path':'tools/ai_forge/engine.py'}, {'base_sha256':'0'*64},
                   {'first_line': 1}, {'last_line': 6}, {'first_line': True}, {'old':'    value = x + 7\n'},
                   {'new': self.request['old']}, {'verify_cmd':'true'}, {'new':'    return 0\r\n'},
                   {'new':'bad syntax !!\n'}, {'new':'    break\n'}, {'new':'    pass\n'*41}, {'new':'    #'+('a'*4097)+'\n'}):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                self.validate(**kw)

    def test_dedent_and_protected_targets_fail_closed(self):
        with self.assertRaises(ValueError):
            self.validate(new='    return 9\n\ndef injected():\n    pass\n')
        with self.assertRaises(ValueError):
            self.validate(new='def work(x):\n    return 9\n')
        for path in ('docs/adr/protected.py', 'tools/ai_forge/tests/test_ai_forge.py', 'scripts/eaa_edit.py'):
            self.ticket.target_files = [path]
            with self.assertRaises(ValueError):
                self.validate(path=path)

    def test_deterministic_exact_rule_and_ambiguity(self):
        out = deterministic_replacement(self.cto,self.rev,self.ticket,'work',self.request['old'],self.request['new'])
        self.assertEqual(out['method'],'deterministic_exact_replacement')
        self.assertEqual(out['candidate_sha256'], self.validate()['candidate_sha256'])
        for old in ('    return 17\n', '    value = x + 3\n'):
            with self.assertRaises(ValueError):
                deterministic_replacement(self.cto,self.rev,self.ticket,'work',old,'    return 2\n')
        self.target.write_bytes(self.text.replace('    return value\n','    value = x + 1\n    return value\n').encode())
        self.git('add', '.'); self.git('commit', '-qm', 'ambiguous')
        with self.assertRaises(ValueError):
            deterministic_replacement(self.cto,self.git('rev-parse','HEAD').strip(),self.ticket,'work',self.request['old'],self.request['new'])

    def test_duplicate_json_keys_rejected(self):
        with self.assertRaises(ValueError):
            _unique_pairs([('new','one'),('new','two')])
