import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from tools.ai_forge.governor_jobs import (
    ProcessIdentity, ShadowJobJournal, linux_identity, windows_identity,
)


class JobJournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.path = self.root / "jobs.sqlite"
        self.journal = ShadowJobJournal.create_fixture(self.path)
        self.identity = ProcessIdentity("linux", 42, "boot-1", "123")

    def test_persistent_identity_and_pid_reuse_is_uncertain(self):
        self.journal.begin_fixture("job", "reservation")
        observed = self.journal.bind_fixture("job", 42, probe=lambda _: self.identity)
        self.assertEqual(observed, {"state": "OBSERVED", "authorizes_dispatch": False, "releases_resources": False})
        reopened = ShadowJobJournal(self.path)
        self.assertEqual(reopened.reconcile_fixture(probe=lambda _: self.identity)[0]["state"], "OBSERVED")
        reused = ProcessIdentity("linux", 42, "boot-1", "124")
        self.assertEqual(reopened.reconcile_fixture(probe=lambda _: reused)[0]["state"], "UNCERTAIN")
        self.assertEqual(reopened.reconcile_fixture(probe=lambda _: self.identity)[0]["state"], "UNCERTAIN")
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT reservation FROM jobs").fetchall(), [("reservation",)])
            self.assertEqual(db.execute("SELECT state FROM events ORDER BY id").fetchall(),
                             [("PENDING",), ("OBSERVED",), ("UNCERTAIN",)])

    def test_inaccessible_and_boot_change_never_release(self):
        for job in ("missing", "reboot"):
            self.journal.begin_fixture(job, "reservation-" + job)
            self.journal.bind_fixture(job, 42, probe=lambda _: self.identity)
        changed = ProcessIdentity("linux", 42, "boot-2", "123")
        self.assertTrue(all(row["state"] == "UNCERTAIN" and not row["releases_resources"]
                            for row in self.journal.reconcile_fixture(probe=lambda _: changed)))
        self.assertTrue(all(row["state"] == "UNCERTAIN"
                            for row in self.journal.reconcile_fixture(probe=lambda _: None)))

    def test_pending_crash_survives_and_becomes_uncertain(self):
        code = ("import os,sys; from pathlib import Path; "
                "from tools.ai_forge.governor_jobs import ShadowJobJournal; "
                "ShadowJobJournal(Path(sys.argv[1])).begin_fixture('crashed','reservation'); os._exit(23)")
        child = subprocess.run([sys.executable, "-B", "-c", code, str(self.path)], check=False)
        self.assertEqual(child.returncode, 23)
        result = ShadowJobJournal(self.path).reconcile_fixture()
        self.assertEqual(result[0]["state"], "UNCERTAIN")
        self.assertFalse(result[0]["authorizes_dispatch"])
        self.assertFalse(result[0]["releases_resources"])

    def test_unstable_identity_and_duplicate_reservation_fail_closed(self):
        self.journal.begin_fixture("one", "same")
        with self.assertRaises(sqlite3.IntegrityError):
            self.journal.begin_fixture("two", "same")
        values = iter([self.identity, ProcessIdentity("linux", 42, "boot-1", "124")])
        self.assertEqual(self.journal.bind_fixture("one", 42, probe=lambda _: next(values))["state"], "UNCERTAIN")
        with self.assertRaises(ValueError):
            self.journal.bind_fixture("one", 42, probe=lambda _: self.identity)

    def test_missing_journal_never_recreated(self):
        missing = self.root / "missing.sqlite"
        with self.assertRaises(sqlite3.OperationalError):
            ShadowJobJournal(missing).reconcile_fixture()
        self.assertFalse(missing.exists())

    def test_linux_stat_identity_and_bad_inputs(self):
        boot = self.root / "sys/kernel/random"
        boot.mkdir(parents=True)
        (boot / "boot_id").write_text("12345678-1234-1234-1234-123456789abc", encoding="ascii")
        proc = self.root / "42"
        proc.mkdir()
        stat = proc / "stat"
        stat.write_text("42 (name ) with spaces) " + " ".join(["S"] + ["0"] * 18 + ["123"]), encoding="utf-8")
        result = linux_identity(42, self.root)
        self.assertEqual(result, ProcessIdentity("linux", 42, "12345678-1234-1234-1234-123456789abc", "123"))
        stat.write_text("42 (test) " + " ".join(["Z"] + ["0"] * 18 + ["123"]), encoding="utf-8")
        self.assertIsNone(linux_identity(42, self.root))
        stat.write_text("42 (test) " + " ".join(["?"] + ["0"] * 18 + ["123"]), encoding="utf-8")
        self.assertIsNone(linux_identity(42, self.root))
        stat.write_text("42 (bad) S", encoding="utf-8")
        self.assertIsNone(linux_identity(42, self.root))
        self.assertIsNone(linux_identity(0, self.root))

    def test_linux_boot_changes_during_probe_are_unknown(self):
        boot = self.root / "sys/kernel/random"
        boot.mkdir(parents=True)
        (boot / "boot_id").write_text("12345678-1234-1234-1234-123456789abc", encoding="ascii")
        proc = self.root / "42"
        proc.mkdir()
        (proc / "stat").write_text("42 (x) " + " ".join(["S"] + ["0"] * 18 + ["123"]), encoding="utf-8")
        original = Path.read_text
        boot_ids = iter(["12345678-1234-1234-1234-123456789abc", "12345678-1234-1234-1234-123456789abd"])
        def changing(path, *args, **kwargs):
            return next(boot_ids) if path.name == "boot_id" else original(path, *args, **kwargs)
        with patch.object(Path, "read_text", changing):
            self.assertIsNone(linux_identity(42, self.root))

    def test_journal_write_failure_preserves_pending_and_reservation(self):
        self.journal.begin_fixture("job", "reservation")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""CREATE TRIGGER reject_event BEFORE INSERT ON events
                       BEGIN SELECT RAISE(ABORT, 'simulated failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.journal.bind_fixture("job", 42, probe=lambda _: self.identity)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT state,reservation FROM jobs").fetchall(),
                             [("PENDING", "reservation")])
            self.assertEqual(db.execute("SELECT state FROM events").fetchall(), [("PENDING",)])

    @unittest.skipUnless(os.name == "nt", "Windows process handles required")
    def test_live_windows_process_identity(self):
        first = windows_identity(os.getpid())
        second = windows_identity(os.getpid())
        self.assertIsNotNone(first)
        self.assertEqual(first, second)
        self.assertEqual(first.pid, os.getpid())
        self.assertTrue(int(first.birth) > 0)
        self.journal.begin_fixture("self", "reservation")
        self.assertEqual(self.journal.bind_fixture("self", os.getpid())["state"], "OBSERVED")
        self.assertEqual(self.journal.reconcile_fixture()[0]["state"], "OBSERVED")


if __name__ == "__main__":
    unittest.main()
