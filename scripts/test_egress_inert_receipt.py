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


if __name__ == "__main__":
    unittest.main()
