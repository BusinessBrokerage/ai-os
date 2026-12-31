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

    def test_old_v4_schema_rejected_without_migration(self):
        path=self.store.path; identity=self.store.store_id
        with closing(sqlite3.connect(path)) as db:
            db.execute("DROP TABLE collector_round_claims")
            db.commit()
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0],4)
        before=path.read_bytes()
        with self.assertRaises((ValueError,RuntimeError,sqlite3.Error)):
            ProtectedClaimRehearsal(path,expected_store_id=identity)
        self.assertEqual(path.read_bytes(),before)

    def _occupied_evidence(self):
        facts=self.evidence(); job=Job(self.job,self.owner,self.worker,False)
        reports=tuple(replace(r,jobs=(job,)) if r.source==self.source else r for r in facts.reports)
        return replace(facts,reports=reports,scan=replace(facts.scan,processes=(self.owner,self.worker)),source_pins={self.job:self.source})

    def test_round_pin_expiry_replay_and_atomic_rollback(self):
        from tools.ai_forge.governor_collectors import FixtureRound
        facts=self.evidence()
        round_evidence=FixtureRound(self.store.store_id,self.generation,facts.started_at,time.monotonic()+5,
            facts.reports,facts.scan,facts.snapshot,tuple(facts.source_pins.items()),tuple(facts.source_owner_pins.items()),
            tuple((source,format(i,"032x"),format(i,"064x")) for i,source in enumerate(SOURCES,1)))
        def claim_round(**changes):
            kwargs=dict(**self.common(),source=self.source,round_evidence=round_evidence,
                        expected_round_sha256=round_evidence.digest(),ram_mib=1,vram_mib=0,gpu=False)
            return self.store.claim_round_rehearsal(**{**kwargs,**changes})
        def count_rounds():
            with closing(sqlite3.connect(self.store.path)) as db:
                return db.execute("SELECT COUNT(*) FROM collector_round_claims").fetchone()[0]
        self.check(claim_round(expected_round_sha256="d"*64),"HOLD")
        expired=replace(round_evidence,deadline=time.monotonic()-1)
        self.check(claim_round(round_evidence=expired,expected_round_sha256=expired.digest()),"HOLD")
        bad=replace(round_evidence,store_id="f"*32)
        self.check(claim_round(round_evidence=bad,expected_round_sha256=bad.digest()),"HOLD")
        self.assertEqual(count_rounds(),0)
        owners=iter((self.owner,replace(self.owner,birth="999")))
        self.check(claim_round(verify_owner=lambda:next(owners)),"HOLD")
        self.assertEqual(count_rounds(),0);self.assertEqual(self.rows(),([],[]))
        from unittest.mock import patch
        # First deadline accepted; expiration is observed under the atomic lock.
        with patch("tools.ai_forge.governor_windows_claim_contract.time.monotonic",side_effect=[round_evidence.deadline-1,round_evidence.deadline+1]):
            self.check(claim_round(),"HOLD")
        self.assertEqual(count_rounds(),0);self.assertEqual(self.rows(),([],[]))
        token=self.check(claim_round(),"SHADOW_RESERVED")["token"]
        self.assertEqual(count_rounds(),1)
        self.check(self.bind(token),"SHADOW_BOUND")
        self.check(self.claim(job_id="legacy-active",request_sha256="f"*64,evidence=self._occupied_evidence()),"HOLD")
        self.check(self.consume(token),"SHADOW_REQUEST_CONSUMED")
        self.check(self.release(token),"SHADOW_RELEASED")
        self.store=ProtectedClaimRehearsal(self.store.path,expected_store_id=self.store.store_id)
        # Same exact round + different request and job is still a durable replay.
        self.check(claim_round(job_id="different",request_sha256="d"*64),"HOLD")
        changed=replace(round_evidence,frame_pins=tuple((s,n,"f"*64) for s,n,_ in round_evidence.frame_pins))
        self.assertNotEqual(changed.digest(),round_evidence.digest())
        self.check(claim_round(job_id="different2",request_sha256="e"*64,round_evidence=changed,
                               expected_round_sha256=changed.digest()),"HOLD")
        self.check(self.claim(job_id="legacy-after-round",request_sha256="f"*64),"HOLD")
        self.assertEqual(count_rounds(),1);self.assertEqual(self.rows(),([],[(self.job,)]))

    def test_round_noncanonical_pin_shape_rejected_before_hash_or_claim(self):
        from tools.ai_forge.governor_collectors import FixtureRound
        from unittest.mock import patch
        facts=self.evidence()
        round_evidence=FixtureRound(self.store.store_id,self.generation,facts.started_at,time.monotonic()+5,
            facts.reports,facts.scan,facts.snapshot,tuple(facts.source_pins.items()),tuple(facts.source_owner_pins.items()),
            tuple((source,format(i,"032x"),format(i,"064x")) for i,source in enumerate(SOURCES,1)))
        self.assertTrue(round_evidence.valid_pin_shape())
        owners=round_evidence.source_owner_pins
        frames=round_evidence.frame_pins
        for malformed in (
                replace(round_evidence,source_owner_pins=owners+(owners[0],)),
                replace(round_evidence,source_owner_pins=((owners[0][0],replace(owners[0][1],birth="999")),)+owners),
                replace(round_evidence,source_owner_pins=tuple(reversed(owners))),
                replace(round_evidence,source_owner_pins=list(owners)),
                replace(round_evidence,source_pins=(("same","forge"),("same","studio"))),
                replace(round_evidence,source_pins=[]),
                replace(round_evidence,frame_pins=tuple((s,n,frames[0][2]) for s,n,_ in frames)),
                replace(round_evidence,frame_pins=((frames[0][0],"0"*32,frames[0][2]),)+frames[1:]),
                replace(round_evidence,frame_pins=((frames[0][0],frames[1][1],frames[0][2]),)+frames[1:]),
                replace(round_evidence,frame_pins=list(frames)),
                replace(round_evidence,reports=tuple(reversed(round_evidence.reports))),
                replace(round_evidence,scan=replace(facts.scan,processes=(self.owner,)*8193))):
            with self.subTest(malformed=type(malformed.source_owner_pins).__name__):
                self.assertFalse(malformed.valid_pin_shape())
                digest=malformed.digest()  # even a matching external digest is insufficient
                with patch.object(FixtureRound,"digest",side_effect=AssertionError("invalid shape must not be hashed")),\
                     patch.object(self.store,"_claim_rehearsal",side_effect=AssertionError("invalid shape must not start a transaction")):
                    self.check(self.store.claim_round_rehearsal(**self.common(),source=self.source,
                        round_evidence=malformed,expected_round_sha256=digest,ram_mib=1,vram_mib=0,gpu=False),"HOLD")
                self.assertEqual(self.rows(),([],[]))
        self.check(self.store.claim_round_rehearsal(**self.common(),source=self.source,
            round_evidence=round_evidence,expected_round_sha256=round_evidence.digest(),ram_mib=1,vram_mib=0,gpu=False),"SHADOW_RESERVED")

    def test_round_expiry_after_final_store_verification_rolls_back(self):
        from tools.ai_forge.governor_collectors import FixtureRound
        from unittest.mock import patch
        facts=self.evidence(); now=time.monotonic(); deadline=now+5
        round_evidence=FixtureRound(self.store.store_id,self.generation,facts.started_at,deadline,
            facts.reports,facts.scan,facts.snapshot,tuple(facts.source_pins.items()),tuple(facts.source_owner_pins.items()),
            tuple((source,format(i,"032x"),format(i,"064x")) for i,source in enumerate(SOURCES,1)))
        checks=[0]; original=self.store._check_store
        def checked(db):
            original(db)
            if db.execute("SELECT 1 FROM collector_round_claims").fetchone():checks[0]+=1
        def clock():
            return deadline+1 if checks[0]>=2 else now
        with patch.object(self.store,"_check_store",side_effect=checked),patch("tools.ai_forge.governor_windows_claim_contract.time.monotonic",side_effect=clock):
            result=self.store.claim_round_rehearsal(**self.common(),source=self.source,
                round_evidence=round_evidence,expected_round_sha256=round_evidence.digest(),ram_mib=1,vram_mib=0,gpu=False)
        self.check(result,"HOLD");self.assertEqual(checks[0],2);self.assertEqual(self.rows(),([],[]))
        with closing(sqlite3.connect(self.store.path)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM collector_round_claims").fetchone()[0],0)

    def test_legacy_generation_cannot_mix_with_round_and_trigger_rejected(self):
        from tools.ai_forge.governor_collectors import FixtureRound
        token=self.check(self.claim(),"SHADOW_RESERVED")["token"]
        self.check(self.bind(token),"SHADOW_BOUND")
        active_facts=self._occupied_evidence()
        active_round=FixtureRound(self.store.store_id,self.generation,active_facts.started_at,time.monotonic()+5,
            active_facts.reports,active_facts.scan,active_facts.snapshot,tuple(active_facts.source_pins.items()),tuple(active_facts.source_owner_pins.items()),
            tuple((source,format(i,"032x"),format(i,"064x")) for i,source in enumerate(SOURCES,1)))
        self.check(self.store.claim_round_rehearsal(**{**self.common(),"job_id":"active-round","request_sha256":"d"*64},
            source=self.source,round_evidence=active_round,expected_round_sha256=active_round.digest(),ram_mib=1,vram_mib=0,gpu=False),"HOLD")
        self.check(self.consume(token),"SHADOW_REQUEST_CONSUMED")
        self.check(self.release(token),"SHADOW_RELEASED")
        self.store=ProtectedClaimRehearsal(self.store.path,expected_store_id=self.store.store_id)
        facts=self.evidence()
        round_evidence=FixtureRound(self.store.store_id,self.generation,facts.started_at,time.monotonic()+5,
            facts.reports,facts.scan,facts.snapshot,tuple(facts.source_pins.items()),tuple(facts.source_owner_pins.items()),
            tuple((source,format(i,"032x"),format(i,"064x")) for i,source in enumerate(SOURCES,1)))
        self.check(self.store.claim_round_rehearsal(**{**self.common(),"job_id":"new-round","request_sha256":"d"*64},
            source=self.source,round_evidence=round_evidence,expected_round_sha256=round_evidence.digest(),ram_mib=1,vram_mib=0,gpu=False),"HOLD")
        # Same generation remains valid for legacy-only claims.
        self.check(self.claim(job_id="legacy-next",request_sha256="e"*64),"SHADOW_RESERVED")
        with closing(sqlite3.connect(self.store.path)) as db:
            db.execute("CREATE TRIGGER unexpected_delete AFTER INSERT ON collector_round_claims BEGIN DELETE FROM collector_round_claims WHERE round_sha256=NEW.round_sha256; END")
            db.commit()
            before=db.execute("SELECT job_id,state FROM managed_jobs").fetchall()
        self.check(self.claim(job_id="legacy-trigger",request_sha256="f"*64),"HOLD")
        with closing(sqlite3.connect(self.store.path)) as db:
            self.assertEqual(db.execute("SELECT job_id,state FROM managed_jobs").fetchall(),before)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM collector_round_claims").fetchone()[0],0)

    def test_consume_and_release_expiry_after_final_row_check_rolls_back(self):
        from unittest.mock import patch
        from tools.ai_forge import governor_windows_claim_contract as contract
        token=self.check(self.claim(),"SHADOW_RESERVED")["token"]
        self.check(self.bind(token),"SHADOW_BOUND")
        original=contract._inventory_rows
        def run_late(call):
            at=time.time(); checks=[0]
            def rows(db):
                value=original(db);checks[0]+=1;return value
            def clock():
                return at+6 if checks[0]>=2 else at
            with patch.object(contract,"_inventory_rows",side_effect=rows),patch.object(contract.time,"time",side_effect=clock):
                result=call(token)
            self.check(result,"HOLD");self.assertEqual(checks[0],2)
        def stored():
            with closing(sqlite3.connect(self.store.path)) as db:
                return (db.execute("SELECT request_consumed FROM protected_claims WHERE job_id=?",(self.job,)).fetchall(),
                        db.execute("SELECT state,reason,ts FROM events WHERE job_id=? ORDER BY id",(self.job,)).fetchall())
        before=stored();run_late(self.consume)
        self.assertEqual(stored(),before);self.assertEqual(self.rows(),([(self.job,"OBSERVED")],[]))
        self.check(self.consume(token),"SHADOW_REQUEST_CONSUMED")
        before=stored();run_late(self.release)
        self.assertEqual(stored(),before);self.assertEqual(self.rows(),([(self.job,"OBSERVED")],[]))
        # Fresh fixture evidence can complete the still-owned rehearsal exactly once.
        self.check(self.release(token),"SHADOW_RELEASED")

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

    def test_restart_cutpoints_preserve_claim_capacity_and_never_replay(self):
        """All committed pre-dispatch cutpoints lose retained handle authority."""
        from unittest.mock import patch

        def state():
            with closing(sqlite3.connect(self.store.path)) as db:
                return (
                    db.execute("SELECT job_id,state,ram_mib,vram_mib,gpu FROM managed_jobs").fetchall(),
                    db.execute("SELECT * FROM protected_claims").fetchall(),
                    db.execute("SELECT * FROM released_jobs").fetchall(),
                    db.execute("SELECT state,reason FROM events ORDER BY id").fetchall(),
                )

        for stage in ("pending", "bound", "consumed"):
            with self.subTest(stage=stage):
                self.store = ProtectedClaimRehearsal.create_rehearsal(
                    self.store.path.parent / (stage + ".sqlite")
                )
                token = self.check(self.claim(ram_mib=256, vram_mib=64, gpu=True), "SHADOW_RESERVED")["token"]
                if stage != "pending":
                    self.check(self.bind(token), "SHADOW_BOUND")
                if stage == "consumed":
                    evidence = self._occupied_evidence()
                    evidence = replace(evidence, scan=replace(evidence.scan, gpu_owners=(self.worker,)), reports=tuple(
                        replace(r, jobs=(replace(r.jobs[0], gpu=True),))
                        if r.source == self.source else r for r in evidence.reports
                    ))
                    self.check(self.consume(token, evidence=evidence), "SHADOW_REQUEST_CONSUMED")
                before = state()
                self.assertEqual(before[0][0][2:], (256, 64, 1))
                self.assertEqual(before[1][0][-1], int(stage == "consumed"))
                self.store = ProtectedClaimRehearsal(self.store.path, expected_store_id=self.store.store_id)
                original_check = self.store._check_store

                def reject_final(db):
                    original_check(db)
                    if db.execute("SELECT state FROM managed_jobs").fetchone()[0] == "UNCERTAIN":
                        raise sqlite3.DatabaseError("injected final restart check failure")

                with patch.object(self.store, "_check_store", side_effect=reject_final):
                    with self.assertRaises(sqlite3.DatabaseError):
                        self.store.reconcile_fixture()
                self.assertEqual(state(), before)  # Atomic rollback, including events.

                def forbidden_pid_probe(_pid):
                    self.fail("restart must not recover native handle trust from a PID probe")

                expected = [{"job_id": self.job, "state": "UNCERTAIN", "authorizes_dispatch": False,
                             "releases_resources": False, "inventory_verified": False}]
                self.assertEqual(self.store.reconcile_fixture(probe=forbidden_pid_probe), expected)
                reconciled = state()
                self.assertEqual(reconciled[0], [(self.job, "UNCERTAIN", 256, 64, 1)])
                self.assertEqual(reconciled[1], before[1])  # Consumption/binding durable.
                self.assertEqual(reconciled[2], [])
                self.assertEqual(reconciled[3], before[3] + [("UNCERTAIN", "restart_or_identity_unverified")])
                self.assertEqual(self.store.reconcile_fixture(probe=forbidden_pid_probe), expected)
                self.assertEqual(state(), reconciled)  # Repeated restart is idempotent.
                self.check(self.bind(token), "HOLD")
                self.check(self.consume(token), "HOLD")
                self.check(self.release(token), "HOLD")
                self.check(self.claim(job_id="different", request_sha256="f" * 64), "HOLD")
                self.assertEqual(state(), reconciled)

    def test_retained_restart_rehearsal_binds_clean_dirty_and_readback(self):
        from tools.ai_forge.governor_windows_store_lease import LeaseObservation
        from unittest.mock import patch

        token = self.check(self.claim(), "SHADOW_RESERVED")["token"]
        self.check(self.bind(token), "SHADOW_BOUND")
        self.check(self.consume(token), "SHADOW_REQUEST_CONSUMED")
        info = self.store.path.lstat()
        ids = tuple(f"12345678:{n:016x}:{n+10:016x}" for n in (1, 2, 3))
        journal_id = "12345678:0000000000000004:000000000000000e"
        journal = Path(str(self.store.path) + "-journal")
        phases = []

        def observe(phase):
            phases.append(phase)
            self.assertEqual(journal.exists(), phase == "dirty")
            return LeaseObservation(self.store.store_id, *ids,
                                    journal_id if phase == "dirty" else None, phase)

        def reconcile(callback=observe, **changes):
            kwargs = dict(expected_store_id=self.store.store_id, expected_file_id=(info.st_dev, info.st_ino),
                          expected_lease_ids=ids, observe_lease=callback)
            return ProtectedClaimRehearsal._reconcile_retained_rehearsal(self.store.path, **(kwargs | changes))

        # Any pre-existing sidecar must block before opening SQLite, including
        # a journal that SQLite would otherwise attempt to recover.
        for suffix in ("-journal", "-wal", "-shm"):
            sidecar = Path(str(self.store.path) + suffix)
            sidecar.write_bytes(b"not a recovery authorization")
            try:
                with patch("tools.ai_forge.governor_windows_claim_contract.sqlite3.connect") as connect:
                    with self.assertRaises(sqlite3.DatabaseError):
                        reconcile()
                    connect.assert_not_called()
                self.assertEqual(sidecar.read_bytes(), b"not a recovery authorization")
            finally:
                sidecar.unlink()
        self.assertEqual(phases, [])
        with self.assertRaises(sqlite3.DatabaseError):
            reconcile(expected_file_id=(info.st_dev, info.st_ino + 1))
        self.assertEqual(self.rows(), ([(self.job, "OBSERVED")], []))

        def wrong_dirty(phase):
            obs = observe(phase)
            return replace(obs, database_id=ids[0]) if phase == "dirty" else obs

        with self.assertRaises(sqlite3.DatabaseError):
            reconcile(wrong_dirty)
        self.assertEqual(phases, ["preopen", "preopen", "preopen", "dirty"])
        self.assertEqual(self.rows(), ([(self.job, "OBSERVED")], []))
        self.assertFalse(journal.exists()); phases.clear()
        expected = [{"job_id": self.job, "state": "UNCERTAIN", "authorizes_dispatch": False,
                     "releases_resources": False, "inventory_verified": False}]
        # Simulate a journal replacement/change at the observer seam without
        # altering SQLite's actual rollback journal or open file handles.
        from types import SimpleNamespace
        original_lstat = Path.lstat
        for field in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_birthtime_ns", "st_file_attributes"):
            swapped = False

            def after_observe(phase):
                nonlocal swapped
                obs = observe(phase)
                if phase == "dirty":
                    swapped = True
                return obs

            def fake_lstat(target, *args, **kwargs):
                real = original_lstat(target, *args, **kwargs)
                if not swapped or target != journal:
                    return real
                fields = {k:getattr(real,k,0) for k in ("st_mode","st_nlink","st_dev","st_ino","st_size",
                          "st_mtime_ns","st_birthtime_ns","st_file_attributes")}
                fields[field] = 0x400 if field == "st_file_attributes" else fields[field] + 1
                return SimpleNamespace(**fields)

            with self.subTest(field=field), patch.object(Path,"lstat",fake_lstat):
                with self.assertRaises(sqlite3.DatabaseError):
                    reconcile(after_observe)
            self.assertEqual(self.rows(), ([(self.job, "OBSERVED")], []))
            self.assertFalse(journal.exists()); phases.clear()

        # Failure after commit does not pretend success or reverse uncertainty.
        def wrong_clean(phase):
            obs = observe(phase)
            return replace(obs, lock_id=ids[0]) if phase == "clean" else obs

        with self.assertRaises(sqlite3.DatabaseError):
            reconcile(wrong_clean)
        self.assertEqual(phases, ["preopen", "preopen", "preopen", "dirty", "clean"])
        self.assertEqual(self.rows(), ([(self.job, "UNCERTAIN")], []))
        self.assertFalse(journal.exists())
        # A separate synthetic observation of already-uncertain state is readback
        # only; it creates no dirty journal and does not restore authorization.
        phases.clear()
        self.assertEqual(reconcile(), expected)
        self.assertEqual(phases, ["preopen", "preopen", "preopen", "clean", "clean", "clean"])
        self.check(self.consume(token), "HOLD")
        self.check(self.release(token), "HOLD")

        self.store = ProtectedClaimRehearsal.create_rehearsal(self.store.path.parent / "clean-restart.sqlite")
        info = self.store.path.lstat()
        journal = Path(str(self.store.path) + "-journal")
        self.check(self.claim(), "SHADOW_RESERVED")
        phases.clear()
        self.assertEqual(reconcile(), expected)
        self.assertEqual(phases, ["preopen", "preopen", "preopen", "dirty", "clean", "clean"])
        self.assertEqual(self.rows(), ([(self.job, "UNCERTAIN")], []))

    def test_retained_restart_rejects_valid_looking_ownership_and_replay_rewrites(self):
        from tools.ai_forge.governor_windows_store_lease import LeaseObservation
        from unittest.mock import patch

        token = self.check(self.claim(), "SHADOW_RESERVED")["token"]
        self.check(self.bind(token), "SHADOW_BOUND")
        self.check(self.consume(token), "SHADOW_REQUEST_CONSUMED")
        self.check(self.release(token), "SHADOW_RELEASED")
        self.check(self.claim(job_id="next", request_sha256="e"*64), "SHADOW_RESERVED")
        info=self.store.path.lstat()
        ids=tuple(f"12345678:{n:016x}:{n+10:016x}" for n in (1,2,3))
        journal="12345678:0000000000000004:000000000000000e"
        journal_path=Path(str(self.store.path)+"-journal")
        phases=[]
        def observe(phase):
            phases.append(phase)
            self.assertEqual(journal_path.exists(),phase=="dirty")
            return LeaseObservation(self.store.store_id,*ids,journal if phase=="dirty" else None,phase)
        def reconcile():
            return ProtectedClaimRehearsal._reconcile_retained_rehearsal(self.store.path,
                expected_store_id=self.store.store_id,expected_file_id=(info.st_dev,info.st_ino),
                expected_lease_ids=ids,observe_lease=observe)
        def snapshot():
            with closing(sqlite3.connect(self.store.path)) as db:
                return tuple(db.execute(sql).fetchall() for sql in (
                    "SELECT * FROM managed_jobs ORDER BY job_id","SELECT * FROM protected_claims ORDER BY job_id",
                    "SELECT * FROM released_jobs ORDER BY job_id","SELECT * FROM collector_round_claims ORDER BY round_sha256",
                    "SELECT * FROM events ORDER BY id"))
        original=self.store._reconcile_rows
        before=snapshot()
        # Each injected write can leave a semantically valid-looking UNCERTAIN
        # row set. It must still be rejected because restart releases nothing
        # and cannot rewrite ownership, request or terminal replay evidence.
        for sql in ("UPDATE managed_jobs SET ram_mib=0 WHERE job_id='next'",
                    "UPDATE managed_jobs SET token='replacement-token' WHERE job_id='next'",
                    "UPDATE protected_claims SET generation='dddddddddddddddddddddddddddddddd' WHERE job_id='next'",
                    "DELETE FROM released_jobs WHERE job_id='job-a'"):
            with self.subTest(sql=sql):
                def rewrite(db,probe):
                    result=original(db,probe)
                    db.execute(sql)
                    return result
                with patch.object(ProtectedClaimRehearsal,"_reconcile_rows",side_effect=rewrite):
                    with self.assertRaises(sqlite3.DatabaseError):reconcile()
                self.assertEqual(snapshot(),before)
                self.assertFalse(journal_path.exists())
                self.assertEqual(phases,["preopen","preopen","preopen"])
                phases.clear()
        self.assertEqual(reconcile(),[{"job_id":"next","state":"UNCERTAIN","authorizes_dispatch":False,
            "releases_resources":False,"inventory_verified":False}])
        after=snapshot()
        self.assertEqual(after[1:4],before[1:4])
        self.assertEqual(after[0][0][:2],before[0][0][:2])
        self.assertEqual(after[0][0][3:-1],before[0][0][3:-1])
        self.assertEqual(after[4][:-1],before[4])
        self.assertEqual(phases,["preopen","preopen","preopen","dirty","clean","clean"])
        self.check(self.claim(job_id="new",request_sha256="b"*64),"HOLD")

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
