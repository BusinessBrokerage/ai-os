import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ProcessPoolExecutor
from contextlib import closing
from pathlib import Path

from tools.ai_forge.governor import Snapshot
from tools.ai_forge.governor_jobs import ProcessIdentity
from tools.ai_forge.governor_managed import ShadowManagedStore


def snapshot():
    return Snapshot(time.time(), 11000, 3000, 3000, 1000, "internal", True)


def competing_client(path, job):
    return ShadowManagedStore(Path(path)).begin_fixture(
        job_id=job, ram_mib=1500, vram_mib=0, gpu=False, sample=snapshot)


class ManagedStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "managed.sqlite"
        self.store = ShadowManagedStore.create_fixture(self.path)

    def begin(self, name="job", **kwargs):
        values = dict(job_id=name, ram_mib=1500, vram_mib=0, gpu=False, sample=snapshot)
        values.update(kwargs)
        return self.store.begin_fixture(**values)

    def rows(self):
        with closing(sqlite3.connect(self.path)) as db:
            return (db.execute("SELECT job_id,state,ram_mib,vram_mib,gpu FROM managed_jobs ORDER BY job_id").fetchall(),
                    db.execute("SELECT job_id,state FROM events ORDER BY id").fetchall())

    def test_owner_identity_is_atomic_and_rechecked(self):
        from unittest.mock import Mock
        owner = ProcessIdentity("windows", 42, "windows-filetime-v1", "100")
        changed = ProcessIdentity("windows", 42, "windows-filetime-v1", "101")
        sample = Mock(side_effect=snapshot)
        with self.assertRaises(PermissionError):
            self.begin(owner=owner, verify_owner=lambda: changed, sample=sample)
        sample.assert_not_called()
        checks = iter((owner, changed))
        with self.assertRaises(PermissionError):
            self.begin(owner=owner, verify_owner=lambda: next(checks), sample=sample)
        self.assertEqual(self.rows(), ([], []))
        self.assertEqual(self.begin(owner=owner, verify_owner=lambda: owner)["decision"], "SHADOW_RESERVED")
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT owner_platform,owner_pid,owner_epoch,owner_birth FROM managed_jobs").fetchall(),
                             [(owner.platform, owner.pid, owner.epoch, owner.birth)])
            self.assertRegex(db.execute("SELECT reason FROM events").fetchone()[0], r"^owned_created:[0-9a-f]{64}$")
        with self.assertRaises(PermissionError):
            self.store.bind_fixture("job", 43, probe=lambda _: ProcessIdentity("windows", 43, "windows-filetime-v1", "200"))
        worker = ProcessIdentity("windows", 43, "windows-filetime-v1", "200")
        self.assertEqual(self.store.bind_fixture("job", 43, probe=lambda _: worker,
                         verify_owner=lambda: owner)["state"], "OBSERVED")
        self.assertEqual(self.store.reconcile_fixture(probe=lambda pid: worker if pid == 43 else changed)[0]["state"], "UNCERTAIN")
        self.assertEqual(self.begin("blocked")["decision"], "HOLD")

    def test_owner_history_mismatch_blocks_before_sampling(self):
        from unittest.mock import Mock
        owner = ProcessIdentity("linux", 42, "boot", "100")
        self.begin(owner=owner, verify_owner=lambda: owner)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE managed_jobs SET owner_birth='101'")
        sample = Mock(side_effect=snapshot)
        with self.assertRaises(sqlite3.DatabaseError):
            self.begin("other", sample=sample)
        sample.assert_not_called()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE managed_jobs SET owner_platform=NULL,owner_pid=NULL,owner_epoch=NULL,owner_birth=NULL")
        with self.assertRaises(sqlite3.DatabaseError):
            self.begin("other", sample=sample)
        sample.assert_not_called()

    def test_uncertain_job_blocks_even_tiny_requests_after_reopen(self):
        from unittest.mock import Mock
        self.begin(ram_mib=1)
        self.assertEqual(self.store.reconcile_fixture()[0]["state"], "UNCERTAIN")
        before = self.rows()
        store = ShadowManagedStore(self.path, expected_store_id=self.store.store_id)
        sample = Mock(side_effect=snapshot)
        for gpu in (False, True):
            args = dict(ram_mib=1, vram_mib=0, gpu=gpu, sample=sample)
            for result in (store.preview_fixture(**args), store.begin_fixture(job_id="tiny", **args)):
                self.assertEqual(result["decision"], "HOLD")
                self.assertEqual(result["reason"], "unresolved job")
                self.assertFalse(result["authorizes_dispatch"])
        sample.assert_not_called()
        self.assertEqual(self.rows(), before)

    def test_six_clients_one_combined_reservation(self):
        with ProcessPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(competing_client, [str(self.path)] * 6,
                                    [f"job-{i}" for i in range(6)]))
        accepted = [r for r in results if r["decision"] == "SHADOW_RESERVED"]
        self.assertEqual(len(accepted), 1)
        self.assertTrue(all(not r["authorizes_dispatch"] for r in results))
        jobs, events = self.rows()
        self.assertEqual(len(jobs), 1)
        self.assertEqual(jobs[0][1:], ("PENDING", 1500, 0, 0))
        self.assertEqual(events, [(jobs[0][0], "PENDING")])

    def test_child_crash_before_commit_rolls_back_both(self):
        code = """
import os,sys,time
from pathlib import Path
from tools.ai_forge.governor import Snapshot
import tools.ai_forge.governor_managed as m
original=m._insert_job
def crash(db, values):
    original(db, values)
    os._exit(23)
m._insert_job=crash
m.ShadowManagedStore(Path(sys.argv[1])).begin_fixture(
    job_id='crashed',ram_mib=1500,vram_mib=0,gpu=False,
    sample=lambda:Snapshot(time.time(),11000,3000,3000,1000,'internal',True))
"""
        child = subprocess.run([sys.executable, "-B", "-c", code, str(self.path)], check=False)
        self.assertEqual(child.returncode, 23)
        self.assertEqual(self.rows(), ([], []))
        self.assertEqual(self.begin("after")["decision"], "SHADOW_RESERVED")

    def test_child_crash_after_commit_keeps_both_and_reconciles(self):
        code = """
import os,sys,time
from pathlib import Path
from tools.ai_forge.governor import Snapshot
from tools.ai_forge.governor_managed import ShadowManagedStore
result=ShadowManagedStore(Path(sys.argv[1])).begin_fixture(
    job_id='crashed',ram_mib=1500,vram_mib=0,gpu=False,
    sample=lambda:Snapshot(time.time(),11000,3000,3000,1000,'internal',True))
os._exit(23 if result['decision']=='SHADOW_RESERVED' else 24)
"""
        child = subprocess.run([sys.executable, "-B", "-c", code, str(self.path)], check=False)
        self.assertEqual(child.returncode, 23)
        reopened = ShadowManagedStore(self.path)
        result = reopened.reconcile_fixture()
        self.assertEqual(result[0]["state"], "UNCERTAIN")
        self.assertFalse(result[0]["releases_resources"])
        self.assertEqual(self.rows(), ([("crashed", "UNCERTAIN", 1500, 0, 0)],
                                       [("crashed", "PENDING"), ("crashed", "UNCERTAIN")]))
        self.assertEqual(self.begin("blocked")["decision"], "HOLD")

    def test_event_write_failure_rolls_back_job_and_reservation(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""CREATE TRIGGER reject_event BEFORE INSERT ON events
                       BEGIN SELECT RAISE(ABORT, 'simulated failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.begin()
        self.assertEqual(self.rows(), ([], []))

    def test_bind_write_failure_preserves_pending_reservation(self):
        self.begin()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""CREATE TRIGGER reject_binding BEFORE INSERT ON events
                       WHEN NEW.state='OBSERVED'
                       BEGIN SELECT RAISE(ABORT, 'simulated failure'); END""")
        ident = ProcessIdentity("linux", 42, "boot", "100")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.bind_fixture("job", 42, probe=lambda _: ident)
        self.assertEqual(self.rows(), ([("job", "PENDING", 1500, 0, 0)], [("job", "PENDING")]))
        self.assertEqual(self.begin("blocked")["decision"], "HOLD")

    def test_pid_reuse_retains_same_reservation(self):
        self.begin()
        ident = ProcessIdentity("linux", 42, "boot", "100")
        self.assertEqual(self.store.bind_fixture("job", 42, probe=lambda _: ident)["state"], "OBSERVED")
        reused = ProcessIdentity("linux", 42, "boot", "101")
        self.assertEqual(self.store.reconcile_fixture(probe=lambda _: reused)[0]["state"], "UNCERTAIN")
        self.assertEqual(self.store.reconcile_fixture(probe=lambda _: ident)[0]["state"], "UNCERTAIN")
        self.assertEqual(self.rows()[0], [("job", "UNCERTAIN", 1500, 0, 0)])
        self.assertEqual(self.begin("another")["decision"], "HOLD")

    def test_missing_telemetry_duplicate_and_gpu_exclusion(self):
        bad = Snapshot(time.time(), 100, 1000, None, 100, "internal", True)
        self.assertEqual(self.begin("missing", sample=lambda: bad)["decision"], "HOLD")
        self.assertEqual(self.rows(), ([], []))
        self.assertEqual(self.begin("first", ram_mib=10, vram_mib=10, gpu=True)["decision"], "SHADOW_RESERVED")
        self.assertEqual(self.begin("first", ram_mib=10)["reason"], "duplicate job")
        self.assertEqual(self.begin("second", ram_mib=10, vram_mib=10, gpu=True)["decision"], "HOLD")

    def test_shared_budget_checks_hold_consistently_with_retained_reservations(self):
        self.assertEqual(self.begin("existing", ram_mib=1000, vram_mib=0)["decision"], "SHADOW_RESERVED")
        before = self.rows()
        for used, available, commit, vram, display, known, age, reason in (
            (11000.1, 3000, 3000, 1000, "internal", True, 0, "insufficient budget or GPU slot"),
            (11000, 2499.9, 3000, 1000, "internal", True, 0, "insufficient budget or GPU slot"),
            (11000, 3000, 2499.9, 1000, "internal", True, 0, "insufficient budget or GPU slot"),
            (11000, 3000, 3000, 4800.1, "external", True, 0, "insufficient budget or GPU slot"),
            (11000, 3000, 3000, 1000, [], True, 0, "telemetry unavailable or stale"),
            (11000, 3000, None, 1000, "internal", True, 0, "telemetry unavailable or stale"),
            (11000, 3000, 3000, 1000, "internal", False, 0, "telemetry unavailable or stale"),
            (11000, 3000, 3000, 1000, "internal", True, 6, "telemetry unavailable or stale"),
        ):
            with self.subTest(display=display, reason=reason, age=age, used=used, available=available, commit=commit):
                def sample():
                    return Snapshot(time.time() - age, used, available, commit, vram, display, known)
                args = dict(ram_mib=1500, vram_mib=0, gpu=False, sample=sample)
                for result in (self.store.preview_fixture(**args), self.begin("candidate", **args)):
                    self.assertEqual((result["decision"], result["reason"]), ("HOLD", reason))
                    self.assertFalse(result["authorizes_dispatch"])
                self.assertEqual(self.rows(), before)
        args = dict(ram_mib=1500, vram_mib=0, gpu=False, sample=snapshot)
        self.assertEqual(self.store.preview_fixture(**args)["decision"], "WOULD_FIT")
        self.assertEqual(self.rows(), before)
        result = self.begin("candidate", **args)
        self.assertEqual(result["decision"], "SHADOW_RESERVED")
        self.assertFalse(result["authorizes_dispatch"])

    def test_invalid_journal_rejected_without_sampling_or_mutation(self):
        mutations = (
            "DELETE FROM events",
            "UPDATE events SET state='OBSERVED'",
            "UPDATE events SET reason='unknown'",
            "UPDATE events SET ts=0",
            "UPDATE managed_jobs SET ram_mib=0.5",
            "UPDATE managed_jobs SET vram_mib=1",
            "UPDATE managed_jobs SET pid=42",
            "INSERT INTO events(job_id,state,reason,ts) VALUES('orphan','PENDING','created',1)",
            "INSERT INTO events(job_id,state,reason,ts) SELECT job_id,state,reason,ts FROM events",
        )
        for index, mutation in enumerate(mutations):
            with self.subTest(mutation=mutation):
                path = self.path.parent / f"corrupt-{index}.sqlite"
                store = ShadowManagedStore.create_fixture(path)
                store.begin_fixture(job_id="job", ram_mib=1500, vram_mib=0, gpu=False, sample=snapshot)
                with closing(sqlite3.connect(path)) as db, db:
                    db.execute(mutation)
                    before = (db.execute("SELECT * FROM managed_jobs").fetchall(),
                              db.execute("SELECT * FROM events").fetchall())
                    self.assertEqual(db.execute("PRAGMA integrity_check").fetchall(), [("ok",)])

                def unexpected(*args):
                    self.fail("invalid journal must not sample or probe")

                operations = (
                    lambda: store.preview_fixture(ram_mib=1, vram_mib=0, gpu=False, sample=unexpected),
                    lambda: store.begin_fixture(job_id="new", ram_mib=1, vram_mib=0,
                                                gpu=False, sample=unexpected),
                    lambda: store.bind_fixture("job", 42, probe=unexpected),
                    lambda: store.reconcile_fixture(probe=unexpected),
                )
                for operation in operations:
                    with self.assertRaises(sqlite3.DatabaseError):
                        operation()
                with closing(sqlite3.connect(path)) as db:
                    self.assertEqual(before, (db.execute("SELECT * FROM managed_jobs").fetchall(),
                                              db.execute("SELECT * FROM events").fetchall()))

    def test_valid_journal_remains_read_only_and_retains_uncertain_budget(self):
        self.begin()
        ident = ProcessIdentity("linux", 42, "boot", "100")
        self.store.bind_fixture("job", 42, probe=lambda _: ident)
        self.store.reconcile_fixture(probe=lambda _: None)
        before = self.rows()
        result = self.store.preview_fixture(ram_mib=1001, vram_mib=0, gpu=False, sample=snapshot)
        self.assertEqual(result["decision"], "HOLD")
        self.assertFalse(result["authorizes_dispatch"])
        self.assertEqual(self.rows(), before)

    def test_substituted_valid_store_rejected_before_sampling(self):
        self.begin("prior")
        self.assertEqual(self.store.preview_fixture(ram_mib=1500, vram_mib=0,
                         gpu=False, sample=snapshot)["decision"], "HOLD")
        original = self.path.with_suffix(".original")
        self.path.rename(original)
        replacement = ShadowManagedStore.create_fixture(self.path)

        def unexpected(*args):
            self.fail("substituted database must not sample or probe")

        for run in (
            lambda: self.store.preview_fixture(ram_mib=1, vram_mib=0,
                                               gpu=False, sample=unexpected),
            lambda: self.store.begin_fixture(job_id="new", ram_mib=1, vram_mib=0,
                                             gpu=False, sample=unexpected),
            lambda: self.store.bind_fixture("prior", 42, probe=unexpected),
            lambda: self.store.reconcile_fixture(probe=unexpected),
        ):
            with self.assertRaises(sqlite3.DatabaseError):
                run()
        self.assertEqual(self.rows(), ([], []))
        with closing(sqlite3.connect(original)) as db:
            self.assertEqual(db.execute("SELECT state FROM managed_jobs").fetchall(),
                             [("PENDING",)])
        # A controller must carry the original pin across restart rather than
        # learn the identity of whatever happens to be at the path.
        with self.assertRaises(sqlite3.DatabaseError):
            ShadowManagedStore(self.path, expected_store_id=self.store.store_id)
        self.assertEqual(ShadowManagedStore(self.path,
                         expected_store_id=replacement.store_id).store_id,
                         replacement.store_id)

    def test_tampered_identity_rejected_before_sampling(self):
        self.begin("prior")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE fixture_identity SET store_id=?", ("0" * 32,))
        with self.assertRaises(sqlite3.DatabaseError):
            self.store.preview_fixture(ram_mib=1, vram_mib=0, gpu=False,
                                       sample=lambda: self.fail("must not sample"))
        with self.assertRaises(sqlite3.DatabaseError):
            self.store.reconcile_fixture()
        self.assertEqual(self.rows()[0][0][1], "PENDING")

    def test_missing_store_not_recreated(self):
        path = self.path.parent / "missing.sqlite"
        with self.assertRaises(sqlite3.OperationalError):
            ShadowManagedStore(path).reconcile_fixture()
        self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
