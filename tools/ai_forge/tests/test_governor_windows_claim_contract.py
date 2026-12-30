"""Pure v4 protected-claim storage rehearsal; no native broker or workload."""

import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path

from tools.ai_forge.governor import Snapshot
from tools.ai_forge.governor_inventory import HostScan, Job, Report, SOURCES
from tools.ai_forge.governor_jobs import ProcessIdentity
from tools.ai_forge.governor_windows_claim_contract import (
    InventoryEvidence,
    ProtectedClaimRehearsal,
    WorkerBinding,
    WorkerExit,
    WorkerReady,
)


class ProtectedClaimContractTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = ProtectedClaimRehearsal.create_rehearsal(
            Path(tmp.name) / "fixture.sqlite"
        )
        self.generation = "a" * 32
        self.request = "b" * 64
        self.source = "studio"
        self.job = "job-a"
        self.pins = {
            source: ProcessIdentity("windows", i + 10, "windows-filetime-v1", "100")
            for i, source in enumerate(SOURCES)
        }
        self.owner = self.pins[self.source]
        self.worker = replace(self.owner, pid=100, birth="200")
        self.binding = WorkerBinding(self.worker, self.generation, "c" * 32, True, True)

    def evidence(self):
        now = time.time()
        return InventoryEvidence(
            self.generation,
            now - 1,
            tuple(Report(s, self.generation, now, True, ()) for s in SOURCES),
            HostScan(self.generation, now, True, (), ()),
            Snapshot(now, 8000, 7000, 6000, 1000, "external", True),
            {},
            self.pins,
        )

    def common(self):
        return dict(
            expected_store_id=self.store.store_id,
            job_id=self.job,
            generation=self.generation,
            request_sha256=self.request,
            owner=self.owner,
            verify_owner=lambda: self.owner,
        )

    def check(self, result, decision):
        self.assertEqual(result["decision"], decision, result)
        for field in ("authorizes_dispatch", "inventory_verified", "releases_resources"):
            self.assertIs(result[field], False)
        if decision == "HOLD":
            self.assertNotIn("token", result)
        return result

    def claim(self, **changes):
        kwargs = dict(
            **self.common(),
            source=self.source,
            evidence=self.evidence(),
            ram_mib=1,
            vram_mib=0,
            gpu=False,
        )
        return self.store.claim_rehearsal(**{**kwargs, **changes})

    def bind(self, token, **changes):
        kwargs = dict(**self.common(), token=token, observe_worker=lambda: self.binding)
        return self.store.bind_rehearsal(**{**kwargs, **changes})

    def ready(self):
        return WorkerReady(
            self.worker, self.generation, self.binding.binding_id, True, True, True
        )

    def consume(self, token, **changes):
        evidence = self.evidence()
        job = Job(self.job, self.owner, self.worker, False)
        reports = tuple(
            replace(r, jobs=(job,)) if r.source == self.source else r
            for r in evidence.reports
        )
        evidence = replace(
            evidence,
            reports=reports,
            scan=replace(evidence.scan, processes=(self.owner, self.worker)),
            source_pins={self.job: self.source},
        )
        kwargs = dict(**self.common(), token=token, observe_ready=self.ready, evidence=evidence)
        return self.store.consume_request_rehearsal(**{**kwargs, **changes})

    def exit(self):
        return WorkerExit(
            self.worker,
            self.generation,
            self.binding.binding_id,
            time.time(),
            True,
            True,
            True,
            True,
        )

    def release(self, token, **changes):
        kwargs = dict(**self.common(), token=token, observe_exit=self.exit, evidence=self.evidence())
        return self.store.release_rehearsal(**{**kwargs, **changes})

    def rows(self):
        with closing(sqlite3.connect(self.store.path)) as db:
            return (
                db.execute("SELECT job_id,state FROM managed_jobs ORDER BY job_id").fetchall(),
                db.execute("SELECT job_id FROM released_jobs ORDER BY job_id").fetchall(),
            )

    def test_exact_claim_bind_release_and_replay(self):
        token = self.check(self.claim(), "SHADOW_RESERVED")["token"]
        # Stale complete inventory must not claim twice even with headroom.
        self.check(self.claim(job_id="another"), "HOLD")
        self.check(self.bind("d" * 32), "HOLD")
        self.check(
            self.bind(token, observe_worker=lambda: replace(self.binding, suspended=False)),
            "HOLD",
        )
        # Identity loss after both initial reads and the UPDATE rolls back the bind.
        worker_checks = iter((self.binding, self.binding, replace(self.binding, contained=False)))
        self.check(self.bind(token, observe_worker=lambda: next(worker_checks)), "HOLD")
        self.assertEqual(self.rows(), ([("job-a", "PENDING")], []))
        self.check(self.bind(token), "SHADOW_BOUND")
        self.check(self.bind(token), "HOLD")
        self.check(self.consume(token, evidence=self.evidence()), "HOLD")
        self.check(
            self.consume(token, observe_ready=lambda: replace(self.ready(), runtime_ready=False)),
            "HOLD",
        )
        ready_checks = iter((self.ready(), replace(self.ready(), contained=False)))
        self.check(self.consume(token, observe_ready=lambda: next(ready_checks)), "HOLD")
        self.check(self.consume(token), "SHADOW_REQUEST_CONSUMED")
        self.check(self.consume(token), "HOLD")
        for change in (
            {"job_empty": False},
            {"retained_handle_signaled": False},
            {"identity": replace(self.worker, birth="201")},
            {"runtime_idle": False},
            {"captured_at": time.time() - 10},
        ):
            self.check(self.release(token, observe_exit=lambda: replace(self.exit(), **change)), "HOLD")
        self.check(self.release(token, evidence=replace(self.evidence(), reports=())), "HOLD")
        self.assertEqual(self.rows(), ([("job-a", "OBSERVED")], []))
        # The second exit observation runs after terminal insertion/deletions;
        # a failure there must restore the entire active reservation and history.
        exit_checks = iter((self.exit(), replace(self.exit(), job_empty=False)))
        self.check(self.release(token, observe_exit=lambda: next(exit_checks)), "HOLD")
        self.assertEqual(self.rows(), ([("job-a", "OBSERVED")], []))
        self.check(self.release(token), "SHADOW_RELEASED")
        self.assertEqual(self.rows(), ([], [("job-a",)]))
        self.check(self.release(token), "HOLD")
        self.check(self.claim(), "HOLD")
        # A different job ID cannot replay a consumed request digest.
        self.check(self.claim(job_id="new"), "HOLD")
        self.check(self.claim(job_id="new", request_sha256="e" * 64), "SHADOW_RESERVED")

    def test_terminal_failure_atomic_and_restart_keeps_uncertain(self):
        token = self.check(self.claim(), "SHADOW_RESERVED")["token"]
        self.check(self.bind(token), "SHADOW_BOUND")
        self.check(self.consume(token), "SHADOW_REQUEST_CONSUMED")
        with closing(sqlite3.connect(self.store.path)) as db, db:
            db.execute("""CREATE TRIGGER reject_terminal BEFORE INSERT ON released_jobs
                BEGIN SELECT RAISE(ABORT,'synthetic'); END""")
        self.check(self.release(token), "HOLD")
        self.assertEqual(self.rows(), ([("job-a", "OBSERVED")], []))
        with closing(sqlite3.connect(self.store.path)) as db, db:
            db.execute("DROP TRIGGER reject_terminal")
        reopened = ProtectedClaimRehearsal(self.store.path, expected_store_id=self.store.store_id)
        # Matching PID is not sufficient after the broker's retained handles are lost.
        self.assertEqual(reopened.reconcile_fixture(probe=lambda _: self.worker)[0]["state"], "UNCERTAIN")
        self.assertEqual(self.rows(), ([("job-a", "UNCERTAIN")], []))
        self.check(self.release(token), "HOLD")
        self.check(self.consume(token), "HOLD")
        self.check(self.claim(job_id="new"), "HOLD")

    def test_gpu_release_and_changed_owner(self):
        token = self.check(self.claim(gpu=True, vram_mib=1), "SHADOW_RESERVED")["token"]
        self.check(
            self.bind(token, verify_owner=lambda: replace(self.owner, birth="999")), "HOLD"
        )
        self.check(self.bind(token), "SHADOW_BOUND")
        self.check(
            self.release(token, observe_exit=lambda: replace(self.exit(), no_resident_gpu_model=False)),
            "HOLD",
        )
        self.check(self.release(token), "SHADOW_RELEASED")

    def test_claim_pin_write_failure_rolls_back(self):
        with self.assertRaises(ValueError):
            ProtectedClaimRehearsal(self.store.path, expected_store_id="not-a-pin")
        with self.assertRaises(ValueError):
            ProtectedClaimRehearsal.create_fixture(self.store.path.parent / "ignored.sqlite")
        self.assertFalse((self.store.path.parent / "ignored.sqlite").exists())
        with closing(sqlite3.connect(self.store.path)) as db, db:
            db.execute("""CREATE TRIGGER reject_claim BEFORE INSERT ON protected_claims
                BEGIN SELECT RAISE(ABORT,'synthetic'); END""")
        self.check(self.claim(), "HOLD")
        self.assertEqual(self.rows(), ([], []))
        with closing(sqlite3.connect(self.store.path)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
