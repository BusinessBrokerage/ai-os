"""Pure Studio proposal contract regression; no actual governor, Studio, network or model."""
import unittest
from unittest.mock import patch
import json
import subprocess
import tempfile
from pathlib import Path
from dataclasses import replace
from tools.ai_forge.cto.core import CTO
from tools.ai_forge.queue import TaskTicket
from scripts import eaa_studio_proposal as c

D = 'a'*64
B = 'b'*64

class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.raw = b'{"candidate":"synthetic-only"}'
        self.scope = c.Scope('c'*40, D, 'ticket', D, B, 'tools/ai_forge/r4_shadow.py',
            'shadow_metrics', D, D, D, B, 'cpu_router', D, 'req', 4096, 256)
        shared = dict(request_id='req', manifest_sha256=D, input_sha256=B,
            route='cpu_router', runtime_sha256=D, reservation_id=D, claim_id=B, owner_sha256=D)
        self.admit = shared | dict(source='protected_atomic_controller', admitted_ms=1000,
            expires_ms=5000, inventory_sha256=D, telemetry_sha256=B)
        self.observed = shared | dict(source='studio_authenticated_controller', started_ms=1100,
            finished_ms=2000, input_tokens=100, output_tokens=20, external_requests=0,
            cost_microunits=0, attempts=1, applied=False, fallback=False, inference_executed=True,
            output_sha256=c.sha(self.raw), release_sha256=D)
    def test_exact_shape_only(self):
        self.assertIsNone(c.validate_receipts(self.scope,self.admit,self.observed,self.raw))
    def test_missing_governor_and_fields(self):
        for bad in (None, {}, self.admit | {'source':'shadow_preview'}):
            with self.assertRaises((ValueError,TypeError)):
                c.validate_receipts(self.scope,bad,self.observed,self.raw)
        for key in self.admit:
            with self.subTest(key=key), self.assertRaises(ValueError):
                c.validate_receipts(self.scope,{k:v for k,v in self.admit.items() if k!=key},self.observed,self.raw)
        for key in self.observed:
            with self.subTest(key=key), self.assertRaises(ValueError):
                c.validate_receipts(self.scope,self.admit,{k:v for k,v in self.observed.items() if k!=key},self.raw)
    def test_substitution_and_forbidden(self):
        for key,val in dict(request_id='other',manifest_sha256=B,input_sha256=D,
            runtime_sha256=B,route='gpu_gateway',reservation_id=B,claim_id=D,owner_sha256=B,
            started_ms=999,finished_ms=5001,input_tokens=True,output_tokens=0,external_requests=1,
            cost_microunits=1,attempts=2,applied=True,fallback=True,inference_executed=False,
            release_sha256=None,output_sha256=D).items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                c.validate_receipts(self.scope,self.admit,self.observed|{key:val},self.raw)
        with self.assertRaises(ValueError):
            c.validate_receipts(self.scope,self.admit,self.observed,self.raw+b' ')
        with self.assertRaises(ValueError):
            c.validate_receipts(self.scope,self.admit|{'expires_ms':999999},self.observed,self.raw)
    def test_closed_json(self):
        for bad in (b'{"a":1,"a":2}',b'{"a":NaN}',b'\xff',b''):
            with self.assertRaises((ValueError,UnicodeError)):
                c.load(bad,1024)
class ActualFixtureTests(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory(prefix="studio-proposal-fixture-")))
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "core.autocrlf", "false")
        self.git("config", "commit.gpgsign", "false")
        hooks = self.root / ".git" / "fixture-empty-hooks"
        hooks.mkdir()
        self.git("config", "core.hooksPath", str(hooks))
        self.path="tools/ai_forge/r4_shadow.py"
        (self.root/self.path).parent.mkdir(parents=True)
        (self.root/self.path).write_bytes(b"def work():\n    return 40\n")
        (self.root/"tasks").mkdir()
        (self.root/"AGENTS.md").write_bytes(b"Local scoped proposals only.\n")
        (self.root/"llms.txt").write_bytes(b"Do not execute.\n")
        self.row=TaskTicket("ticket","Example","tier2_builder",[self.path],"Improve work",constraints=["Preserve signature"],verify_cmd="PRIVATE_VERIFIER_SENTINEL",max_attempts=1).to_dict()
        self.commit()
        self.cto=CTO(self.root)
    def git(self,*args):
        return subprocess.check_output(["git","-C",str(self.root),*args],text=True).strip()
    def commit(self):
        (self.root/"tasks/queue.json").write_bytes(c.canonical({"tickets":[self.row]}))
        self.git("add",".")
        self.git("commit","-qm","fixture")
        self.rev=self.git("rev-parse","HEAD")
        self.manifest=c.canonical({"schema_version":1,"revision":self.rev,"tasks":[{"ticket_id":"ticket","required_symbols":["work"],"depends_on":[],"evidence_ids":[]}]})
    def prepare(self):
        return c.prepare(self.cto,self.manifest,"cpu_router",D,"req",4096,256)
    def result(self,scope):
        raw=c.canonical(dict(commit=scope.revision,path=scope.path,base_sha256=scope.base_sha256,first_line=2,last_line=2,old="    return 40\n",new="    return 41\n"))
        shared=dict(request_id=scope.request_id,manifest_sha256=scope.manifest_sha256,input_sha256=scope.input_sha256,route=scope.route,runtime_sha256=scope.runtime_sha256,reservation_id=D,claim_id=B,owner_sha256=D)
        admit=shared|dict(source="protected_atomic_controller",admitted_ms=1000,expires_ms=5000,inventory_sha256=D,telemetry_sha256=B)
        observed=shared|dict(source="studio_authenticated_controller",started_ms=1100,finished_ms=2000,input_tokens=100,output_tokens=20,external_requests=0,cost_microunits=0,attempts=1,applied=False,fallback=False,inference_executed=True,output_sha256=c.sha(raw),release_sha256=D)
        return admit,observed,raw
    def test_actual_prepare_finish_no_verifier_leak_no_apply(self):
        # Run the existing actual fixture with a transparent Git call counter;
        # do not change output, skip any assertions, or mock a Git result.
        with patch.object(self.cto, "_git", wraps=self.cto._git) as calls:
            scope,prompt=self.prepare()
        for path in (self.path, "AGENTS.md", "llms.txt"):
            reads = [call for call in calls.call_args_list
                     if "ls-tree" in call.args and call.args[-1] == path]
            self.assertEqual(len(reads), 1, path)
        # The independent strict queue read remains intact.
        reads = [call for call in calls.call_args_list
                 if "ls-tree" in call.args and call.args[-1] == "tasks/queue.json"]
        self.assertEqual(len(reads), 2)
        self.assertNotIn(b"PRIVATE_VERIFIER_SENTINEL",prompt)
        self.assertNotIn(b"verify_cmd",prompt)
        self.assertEqual(c.sha(prompt),scope.input_sha256)
        self.assertEqual(self.prepare(),(scope,prompt))
        result=c.finish(self.cto,scope,self.manifest,*self.result(scope))
        self.assertEqual(result["decision"],"HOLD")
        for key in ("native_authenticated","dispatch_authorized","applied","release_authorized"):
            self.assertIs(result[key],False)
        self.assertIsNone(result["verified_success"])
        self.assertIn("+    return 41",result["candidate"]["diff"])
        self.assertEqual((self.root/self.path).read_bytes(),b"def work():\n    return 40\n")
        self.assertEqual(self.git("status","--short"),"")
    def test_scope_and_queue_mutation_rejected(self):
        scope,_=self.prepare()
        for bad in (replace(scope,ticket_sha256=D),replace(scope,queue_sha256=B),replace(scope,input_sha256=B)):
            with self.assertRaises(ValueError):
                c.finish(self.cto,bad,self.manifest,*self.result(bad))
        self.row["goal"]="different goal"
        self.commit()
        with self.assertRaises(ValueError):
            c.finish(self.cto,scope,self.manifest,*self.result(scope))
    def test_receipt_digest_cannot_rebind_exact_edit_scope(self):
        scope, _ = self.prepare()
        admit, observed, raw = self.result(scope)
        edit = json.loads(raw)
        # A self-consistent synthetic output digest must not excuse a different
        # target, base, old text or function signature. Nothing is ever applied.
        for changes in (
            {"commit": "0" * 40},
            {"path": "tools/ai_forge/model_manager.py"},
            {"base_sha256": "0" * 64},
            {"old": "    return 99\n"},
            {"first_line": 1, "last_line": 1, "old": "def work():\n", "new": "def changed():\n"},
            {"new": "    return 41\n\ndef second():\n    return 0\n"},
        ):
            with self.subTest(changes=changes):
                candidate = c.canonical(edit | changes)
                with self.assertRaises(ValueError):
                    c.finish(self.cto, scope, self.manifest, admit,
                             observed | {"output_sha256": c.sha(candidate)}, candidate)
        # The exact manifest byte pin is independent of semantic JSON equality.
        with self.assertRaises(ValueError):
            c.finish(self.cto, scope, self.manifest + b"\n", admit, observed, raw)
        self.assertEqual((self.root / self.path).read_bytes(), b"def work():\n    return 40\n")
        self.assertEqual(self.git("status", "--short"), "")
        self.assertEqual(self.git("rev-parse", "HEAD"), scope.revision)

    def test_strict_queue_numeric_types(self):
        for field,value in (("attempts",False),("max_attempts",True),("vram_req_mb",False),("estimated_tokens","0")):
            original=self.row[field]
            self.row[field]=value
            self.commit()
            with self.assertRaises(ValueError): self.prepare()
            self.row[field]=original

if __name__ == '__main__':
    unittest.main()
