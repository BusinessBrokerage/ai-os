import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ProcessPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch

from tools.ai_forge.governor import Snapshot
from tools.ai_forge.governor_reservations import ShadowReservations


def snapshot():
    return Snapshot(time.time(), 11000, 3000, 3000, 1000, "internal", True)


def competing_client(path, job):
    return ShadowReservations(Path(path)).try_reserve(
        job_id=job, ram_mib=1500, vram_mib=0, gpu=False, sample=snapshot)


class ShadowReservationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "reservations.sqlite"
        self.store = ShadowReservations.create_fixture(self.path)

    def reserve(self, job="one", **kwargs):
        values = dict(job_id=job, ram_mib=100, vram_mib=0, gpu=False, sample=snapshot)
        values.update(kwargs)
        return self.store.try_reserve(**values)

    def test_concurrent_processes_do_not_double_book(self):
        with ProcessPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(competing_client, [str(self.path)] * 6,
                                    [f"job-{i}" for i in range(6)]))
        self.assertEqual(sum(r["decision"] == "SHADOW_RESERVED" for r in results), 1)
        self.assertTrue(all(not r["authorizes_dispatch"] for r in results))

    def test_reservations_persist_and_gpu_exclusion(self):
        first = self.reserve(gpu=True, vram_mib=200)
        self.assertEqual(first["decision"], "SHADOW_RESERVED")
        self.assertEqual(self.reserve("two", gpu=True, vram_mib=100)["decision"], "HOLD")
        reopened = ShadowReservations(self.path)
        self.assertEqual(reopened.try_reserve(job_id="three", ram_mib=1, vram_mib=1,
                                             gpu=True, sample=snapshot)["decision"], "HOLD")
        self.assertFalse(reopened.release_fixture("wrong"))
        self.assertTrue(reopened.release_fixture(first["token"]))
        self.assertEqual(self.reserve("two", gpu=True, vram_mib=100)["decision"], "SHADOW_RESERVED")

    def test_missing_and_stale_sensors_and_duplicate_hold(self):
        first = self.reserve()
        self.assertEqual(self.reserve()["reason"], "duplicate job")
        bad = Snapshot(time.time(), 100, 100, None, 100, "internal", True)
        self.assertEqual(self.reserve("bad", sample=lambda: bad)["decision"], "HOLD")
        stale = Snapshot(time.time() - 10, 100, 100, 100, 100, "internal", True)
        self.assertEqual(self.reserve("stale", sample=lambda: stale)["decision"], "HOLD")
        self.assertTrue(self.store.release_fixture(first["token"]))

    def test_crashed_transaction_rolls_back_but_committed_hold_survives(self):
        first = self.reserve(ram_mib=1500)
        code = (
            "import os,sys; from pathlib import Path; "
            "from tools.ai_forge.governor_reservations import ShadowReservations; "
            "ShadowReservations(Path(sys.argv[1])).try_reserve("
            "job_id='crashed',ram_mib=1,vram_mib=0,gpu=False,sample=lambda:os._exit(23))"
        )
        child = subprocess.run([sys.executable, "-B", "-c", code, str(self.path)], check=False)
        self.assertEqual(child.returncode, 23)
        self.assertEqual(self.reserve("after-crash", ram_mib=1500)["decision"], "HOLD")
        self.assertTrue(self.store.release_fixture(first["token"]))
        self.assertEqual(self.reserve("crashed")["decision"], "SHADOW_RESERVED")

    def test_missing_database_does_not_recreate(self):
        missing = Path(self.tmp.name) / "missing.sqlite"
        with self.assertRaises(sqlite3.OperationalError):
            ShadowReservations(missing).try_reserve(job_id="x", ram_mib=1,
                                                     vram_mib=0, gpu=False, sample=snapshot)
        self.assertFalse(missing.exists())

    def test_committed_child_crash_remains_reserved(self):
        code = (
            "import os,sys,time; from pathlib import Path; "
            "from tools.ai_forge.governor import Snapshot; "
            "from tools.ai_forge.governor_reservations import ShadowReservations; "
            "s=ShadowReservations(Path(sys.argv[1])); "
            "r=s.try_reserve(job_id='child',ram_mib=1500,vram_mib=0,gpu=False,"
            "sample=lambda:Snapshot(time.time(),11000,3000,3000,1000,'internal',True)); "
            "os._exit(23 if r['decision']=='SHADOW_RESERVED' else 24)"
        )
        child = subprocess.run([sys.executable, "-B", "-c", code, str(self.path)], check=False)
        self.assertEqual(child.returncode, 23)
        self.assertEqual(self.reserve("another", ram_mib=1500)["decision"], "HOLD")

    def test_uncommitted_insert_is_rolled_back_after_crash(self):
        code = (
            "import os,sqlite3,sys; c=sqlite3.connect(sys.argv[1],isolation_level=None); "
            "c.execute('BEGIN IMMEDIATE'); "
            "c.execute(\"INSERT INTO reservations VALUES('token','crash',1500,0,0,1)\"); "
            "os._exit(23)"
        )
        child = subprocess.run([sys.executable, "-B", "-c", code, str(self.path)], check=False)
        self.assertEqual(child.returncode, 23)
        self.assertEqual(self.reserve("after", ram_mib=1500)["decision"], "SHADOW_RESERVED")

    def test_persistence_failure_preserves_existing_reservation(self):
        first = self.reserve("prior", ram_mib=1500)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""CREATE TRIGGER simulated_disk_failure BEFORE INSERT ON reservations
                       BEGIN SELECT RAISE(ABORT, 'simulated persistence failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.reserve("failed", ram_mib=1)
        with closing(sqlite3.connect(self.path)) as db, db:
            rows = db.execute("SELECT job_id FROM reservations").fetchall()
            self.assertEqual(rows, [("prior",)])
            db.execute("DROP TRIGGER simulated_disk_failure")
        self.assertEqual(self.reserve("later", ram_mib=1500)["decision"], "HOLD")
        self.assertTrue(self.store.release_fixture(first["token"]))

    def test_connection_closes_if_initial_pragma_fails(self):
        connection = Mock()
        connection.execute.side_effect = sqlite3.DatabaseError("simulated failure")
        with patch("tools.ai_forge.governor_reservations.sqlite3.connect", return_value=connection):
            with self.assertRaises(sqlite3.DatabaseError):
                self.store._connect()
        connection.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
