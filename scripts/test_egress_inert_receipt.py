"""Pure supplied inert receipt shape tests; never observe a real process."""
from dataclasses import replace
import json
import unittest

from scripts import egress_inert_receipt as e


class InertReceiptTest(unittest.TestCase):
    def setUp(self):
        self.scope = e.Scope("a"*32, "a6181e5ae1d9172a203f1dcfe9e53704928475eca4f809758bd8de915f87ec00", "c"*64, "d"*64, "C:")
        row = {"status": "ARTIFACTS_READ_ONLY", "scope": "EGRESS_INERT_V1", "run": self.scope.run,
               "manifest_sha256": self.scope.manifest_sha256, "bootstrap_sha256": self.scope.bootstrap_sha256,
               "ticket_sha256": e.TICKET, "purpose": e.PURPOSE, "authorizes_dispatch": False,
               "network_allowed": False, "native_transport_verified": False, "inventory_verified": False,
               "pins": [{"name": "root", "volume": 1, "index_high": 0, "index_low": 1},
                        {"name": "approved-run.txt", "volume": 1, "index_high": 0, "index_low": 2, "links": 1},
                        {"name": "egress-bootstrap.exe", "volume": 1, "index_high": 0, "index_low": 3, "links": 1}]}
        raw = json.dumps(row).encode("ascii")
        pre = e.ArtifactReadback(raw, "d"*64, 0, 0, 20)
        post = e.ArtifactReadback(raw, "d"*64, 0, 1120, 1150)
        parent = e.RetainedExit(11, 100, 1, "S-1-5-21-1-2-3-4", self.scope.image(), "c"*64, (1, 0, 3),
                                100, 101, 1000, 46, True, True)
        high = replace(parent, pid=22, birth=200, started_ms=200, retained_ms=210, exit_observed_ms=900)
        line = " ".join(("EGRESS_INERT_V2", self.scope.run, self.scope.manifest_sha256, e.TICKET, e.PURPOSE,
                         "11", "100", "22", "200", "46", "800", "HOLD", "1", "0", "0")).encode("ascii") + b"\n"
        self.args = dict(scope=self.scope, pre_artifact=pre, post_artifact=post, parent=parent, high=high,
                         pre_absence=e.Absence(self.scope.run, 30, 50, True, True, True, True, True),
                         post_absence=e.Absence(self.scope.run, 1010, 1100, True, True, True, True, True),
                         offline=e.Offline(self.scope.run, 0, 1160, True, True, True, True), source_line=line)

    def compare(self, **changes):
        result = e.compare_supplied(**{**self.args, **changes})
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["trust"], "CALLER_SUPPLIED_UNVERIFIED")
        self.assertEqual(result["timing_trust"], "CALLER_SUPPLIED_UNVERIFIED")
        for key in ("authorizes_dispatch", "network_allowed", "native_evidence", "inventory_verified"):
            self.assertIs(result[key], False)
        self.assertIn("independently_retained_actual_high_process", result["missing_actual_prerequisites"])
        return result

    def reject(self, **changes):
        self.assertFalse(self.compare(**changes)["matches_supplied_inert_observations"])

    def test_exact_supplied_positive_remains_hold(self):
        result = self.compare()
        self.assertTrue(result["matches_supplied_inert_observations"])
        self.assertEqual(result["parent_elapsed_ms"], 800)

    def test_exact_manifest_and_retained_executable_pin(self):
        for change in (dict(manifest_sha256="b"*64), dict(run="f"*32), dict(bootstrap_sha256="e"*64)):
            self.assertEqual(self.compare(scope=replace(self.scope, **change))["reason"], "scope_invalid")
        for role in ("parent", "high"):
            for pin in ((2, 0, 3), (1, 1, 3), (1, 0, 4), (True, 0, 3), [1, 0, 3]):
                with self.subTest(role=role, pin=pin):
                    self.reject(**{role: replace(self.args[role], image_file_pin=pin)})
        # Even two matching artifact receipts cannot authorize substitution
        # of an executable identity unlike both retained process observations.
        pre, post = self.args["pre_artifact"], self.args["post_artifact"]
        self.reject(pre_artifact=replace(pre, raw=pre.raw.replace(b'"index_low": 3', b'"index_low": 9')),
                    post_artifact=replace(post, raw=post.raw.replace(b'"index_low": 3', b'"index_low": 9')))

    def test_artifact_mutation_duplicate_alias_and_exit(self):
        item = self.args["post_artifact"]
        for change in (dict(exit_code=1), dict(observer_sha256="e"*64), dict(start_ms=900),
                       dict(raw=item.raw.replace(b'"status":', b'"status":"ARTIFACTS_READ_ONLY","status":', 1)),
                       dict(raw=item.raw.replace(b'"index_low": 3', b'"index_low": 1')),
                       dict(raw=item.raw.replace(b'"index_low": 3', b'"index_low": 9')),
                       dict(raw=item.raw.replace(b'"volume": 1', b'"volume": 2', 1)),
                       dict(raw=item.raw.replace(b'"links": 1', b'"links": true', 1)),
                       dict(raw=item.raw.replace(b'"authorizes_dispatch": false', b'"authorizes_dispatch": 0')),
                       dict(raw=item.raw.replace(e.PURPOSE.encode(), b"REAL-PROVIDER")),
                       dict(raw=item.raw+b"x")):
            with self.subTest(change=change):
                self.reject(post_artifact=replace(item, **change))

    def test_independent_retained_exit_and_order_required(self):
        high = self.args["high"]
        for change in (dict(exact_original_handle_retained=False), dict(independent_collector=False),
                       dict(retained_ms=900), dict(pid=11), dict(birth=201), dict(session=2),
                       dict(exit_code=47), dict(image_sha256="e"*64), dict(started_ms=50)):
            with self.subTest(change=change):
                self.reject(high=replace(high, **change))
        self.reject(parent=replace(self.args["parent"], exit_code=0))

    def test_isolation_absence_replay_and_source_shape(self):
        self.reject(prior_runs=(self.scope.run,))
        self.reject(offline=replace(self.args["offline"], disconnected_disposable_windows=False))
        self.reject(offline=replace(self.args["offline"], no_model=False))
        self.reject(offline=replace(self.args["offline"], no_credentials=False))
        self.reject(offline=replace(self.args["offline"], end_ms=1000))
        self.reject(post_absence=replace(self.args["post_absence"], pipe_absent=False))
        self.reject(post_absence=replace(self.args["post_absence"], independent_collector=False))
        line = self.args["source_line"]
        for raw in (line[:-1], line+b"extra", line.replace(b" 800 ", b" 240000 "),
                    line.replace(b" 800 ", b" 999 "),
                    line.replace(b" 46 ", b" 47 "), line.replace(b" HOLD ", b" READY "),
                    line.replace(b" HOLD 1 0 0", b" HOLD 1 0 1")):
            with self.subTest(raw=raw):
                self.reject(source_line=raw)


class RetainedObserverReceiptTest(unittest.TestCase):
    def setUp(self):
        InertReceiptTest.setUp(self)
        def binding(role,label):
            r=self.args[role]
            return e.ObserverBinding(label*64,r.pid,r.birth,r.session,r.sid,r.image,
                                     r.image_sha256,r.image_file_pin)
        self.medium,self.high=binding("parent","e"),binding("high","f")
        self.clock="b"*64
        m,h=self.medium,self.high
        phases=(("medium_launch_begin",90,()),("medium_original_launch_handle",100,(m,)),
                ("medium_authenticated",100,(m,)),("medium_retained",101,(m,)),
                ("high_launch_begin",190,()),("high_original_peer_handle",200,(h,)),
                ("high_authenticated",205,(h,)),("high_retained",210,(h,)),
                ("before_exchange",220,(m,h)),("high_exit",900,(h,)),
                ("medium_exit",1000,(m,)),("closed",1005,(m,h)))
        self.steps=tuple(e.ObserverEvent(name,t,self.scope.run,self.scope.manifest_sha256,
                                      self.scope.observer_sha256,self.clock,b)
                         for name,t,b in phases)

    def observer(self,steps=None,**kw):
        args=dict(born_ms=0,deadline_ms=e.MAX_RUN_MS,clock_sha256=self.clock,
                  steps=self.steps if steps is None else steps,**self.args)
        args.update(kw)
        out=e.compare_retained_observer_supplied(**args)
        self.assertEqual(out["status"],"HOLD")
        self.assertEqual(out["observer_chain_trust"],"CALLER_SUPPLIED_UNVERIFIED")
        for key in ("authorizes_dispatch","native_evidence","network_allowed","inventory_verified"):
            self.assertIs(out[key],False)
        return out

    def test_exact_supplied_observer_shape_only(self):
        self.assertTrue(self.observer()["matches_supplied_observer_chain"])

    def test_missing_auth_replay_deadline_and_clock_block(self):
        for steps in (self.steps[:6]+self.steps[7:],
                      self.steps[:6]+(self.steps[5],)+self.steps[7:],
                      self.steps[:6]+(replace(self.steps[6],tick_ms=900),)+self.steps[7:],
                      self.steps[:8]+(replace(self.steps[8],clock_sha256="1"*64),)+self.steps[9:],
                      self.steps[:8]+(replace(self.steps[8],run="1"*32),)+self.steps[9:]):
            self.assertFalse(self.observer(steps)["matches_supplied_observer_chain"])
        self.assertFalse(self.observer(deadline_ms=e.MAX_RUN_MS+1)["matches_supplied_observer_chain"])
        self.assertFalse(self.observer(born_ms=1,deadline_ms=e.MAX_RUN_MS+1)["matches_supplied_observer_chain"])

    def test_original_handle_identity_and_scope_never_rebound(self):
        for field,value in (("handle_sha256","1"*64),("pid",23),("birth",201),
                            ("session",2),("sid","S-1-5-21-1-2-3-5"),
                            ("image_file_pin",(1,0,9)),("image_sha256","1"*64)):
            altered=replace(self.high,**{field:value})
            steps=self.steps[:9]+(replace(self.steps[9],bindings=(altered,)),)+self.steps[10:]
            self.assertFalse(self.observer(steps)["matches_supplied_observer_chain"])
        alias=replace(self.high,handle_sha256=self.medium.handle_sha256)
        steps=tuple(replace(step,bindings=tuple(alias if b==self.high else b for b in step.bindings))
                    for step in self.steps)
        self.assertFalse(self.observer(steps)["matches_supplied_observer_chain"])


    def test_swapped_ids_scope_and_false_native_authority_rejected(self):
        for idx, change in ((1, {"bindings": (self.high,)}),
                            (5, {"bindings": (self.medium,)}),
                            (8, {"bindings": (self.high, self.medium)}),
                            (9, {"bindings": (self.medium,)}),
                            (10, {"bindings": (self.high,)}),
                            (8, {"manifest_sha256": "1"*64}),
                            (8, {"observer_sha256": "1"*64}),
                            (8, {"tick_ms": e.MAX_RUN_MS})):
            with self.subTest(idx=idx, change=change):
                steps = self.steps[:idx] + (replace(self.steps[idx], **change),) + self.steps[idx+1:]
                self.assertFalse(self.observer(steps)["matches_supplied_observer_chain"])
        for flag in ("native_evidence", "authorizes_dispatch", "network_allowed", "inventory_verified"):
            self.assertFalse(self.observer(**{flag: True})["matches_supplied_observer_chain"])
        self.assertFalse(self.observer(prior_runs=(self.scope.run,))["matches_supplied_observer_chain"])

    def test_acquisition_time_is_not_process_birth_and_expiry_rejects(self):
        # The real high peer acquisition may occur after its recorded start.
        late_peer = self.steps[:5] + (replace(self.steps[5], tick_ms=204),) + self.steps[6:]
        self.assertTrue(self.observer(late_peer)["matches_supplied_observer_chain"])
        for idx, tick in ((0, 49), (5, 199), (6, 211), (9, 901), (11, 1011)):
            with self.subTest(idx=idx, tick=tick):
                steps = self.steps[:idx] + (replace(self.steps[idx], tick_ms=tick),) + self.steps[idx+1:]
                self.assertFalse(self.observer(steps)["matches_supplied_observer_chain"])
        self.assertFalse(self.observer(offline=replace(self.args["offline"], end_ms=e.MAX_RUN_MS))["matches_supplied_observer_chain"])

if __name__ == "__main__":
    unittest.main()
