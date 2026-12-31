import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
import stat
from pathlib import Path

from tools.ai_forge.governor_windows_claim_contract import ProtectedClaimRehearsal as C
from tools.ai_forge import governor_windows_store_lease as m

class Empty(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
        self.path=self.root/'managed.sqlite'; self.path.touch();info=self.path.lstat();self.ident=(info.st_dev,info.st_ino);self.phases=[]
    def call(self,observer=None,ident=None):
        def observe(phase):self.phases.append(phase);return True
        return C._initialize_pinned_empty_rehearsal(self.path, expected_store_id='a'*32, expected_file_id=self.ident if ident is None else ident, observe_lease=observe if observer is None else observer)
    def test_exact_fresh_and_no_replay(self):
        store=self.call();self.assertEqual(store.store_id,'a'*32);self.assertEqual(store._file_id,self.ident)
        self.assertEqual(self.phases,['preopen','opened_empty','dirty_precommit','committed_clean','readback_clean'])
        self.assertEqual(store.inventory_rows_fixture(),[])
        with self.assertRaises(sqlite3.DatabaseError):self.call()
    def test_wrong_pin_sidecar_nonempty(self):
        with self.assertRaises(sqlite3.DatabaseError):self.call(ident=(self.ident[0],self.ident[1]+1))
        self.assertEqual(self.path.stat().st_size,0)
        sidecar=Path(str(self.path)+'-journal');sidecar.write_bytes(b'unknown')
        with self.assertRaises(sqlite3.DatabaseError):self.call()
        self.assertEqual(sidecar.read_bytes(),b'unknown');sidecar.unlink()
        self.path.write_bytes(b'other')
        with self.assertRaises(sqlite3.DatabaseError):self.call()
        self.assertEqual(self.path.read_bytes(),b'other')
    def test_before_commit_rejection_and_postcommit_no_retry(self):
        with self.assertRaises(sqlite3.DatabaseError):self.call(lambda phase:phase!='dirty_precommit')
        # Separate fresh file for postcommit test; never auto-adopt failed run.
        self.path=self.root/'second.sqlite';self.path.touch();i=self.path.stat();self.ident=(i.st_dev,i.st_ino)
        with self.assertRaises(sqlite3.DatabaseError):self.call(lambda phase:phase!='committed_clean')
        self.assertGreater(self.path.stat().st_size,0)
        with self.assertRaises(sqlite3.DatabaseError):self.call()
    def test_dirty_init_rejects_journal_identity_or_metadata_change(self):
        from contextlib import closing
        # Simulate observation substitution only; never modify a live journal.
        original_lstat = Path.lstat
        for field in (None, "st_dev", "st_ino", "st_size", "st_mtime_ns", "st_birthtime_ns", "st_file_attributes"):
            with self.subTest(field=field):
                self.path = self.root / (str(field) + ".sqlite")
                self.path.touch()
                info = self.path.lstat()
                self.ident = (info.st_dev, info.st_ino)
                journal = Path(str(self.path) + "-journal")
                changed = False

                def observe(phase):
                    nonlocal changed
                    changed = phase == "dirty_precommit"
                    return True

                def read_stat(target, *args, **kwargs):
                    real = original_lstat(target, *args, **kwargs)
                    if target != journal or not changed:
                        return real
                    fields = {k: getattr(real, k) for k in (
                        "st_mode", "st_nlink", "st_dev", "st_ino", "st_size", "st_mtime_ns",
                        "st_birthtime_ns", "st_file_attributes") if hasattr(real, k)}
                    if field is not None:
                        fields[field] = 0x400 if field == "st_file_attributes" else fields.get(field, 0) + 1
                    return SimpleNamespace(**fields)

                with patch.object(Path, "lstat", read_stat):
                    if field is None:
                        store = self.call(observe)
                        self.assertEqual(store.inventory_rows_fixture(), [])
                    else:
                        with self.assertRaises(sqlite3.DatabaseError):
                            self.call(observe)
                self.assertFalse(journal.exists())
                if field is None:
                    continue
                # Transaction was rolled back; the v4 schema cannot be adopted.
                with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)) as db:
                    self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 0)
                    self.assertEqual(db.execute("SELECT name FROM sqlite_master").fetchall(), [])

    def test_existing_create_collision(self):
        with self.assertRaises(FileExistsError):C.create_rehearsal(self.path)
        fresh=self.root/'ordinary.sqlite';self.assertEqual(C.create_rehearsal(fresh).inventory_rows_fixture(),[])
class LeasePhases(unittest.TestCase):
    def lease(self):
        x=object.__new__(m.WindowsProtectedStoreLease)
        x.closed=False;x.poisoned=False;x._empty_init_state=0;x._empty_init_file_id=(123,456)
        x.pins=SimpleNamespace(root=r"C:\ProgramData\fixture")
        return x
    def test_exact_phase_order_and_sizes(self):
        x=self.lease();calls=[]
        def observe(phase,*,database_size):
            calls.append((phase,database_size));return SimpleNamespace(journal_id='journal' if phase=='dirty' else None)
        x._observe_once=observe
        info=SimpleNamespace(st_mode=stat.S_IFREG,st_nlink=1,st_dev=123,st_ino=456)
        with patch.object(m.os,'lstat',return_value=info):
            for phase in ('preopen','opened_empty','dirty_precommit','committed_clean','readback_clean'):
                self.assertIs(x._observe_empty_init(phase,(123,456)),True)
        self.assertEqual(calls,[('clean','empty'),('clean','empty'),('dirty','either'),('clean','positive'),('clean','positive')])
        self.assertEqual(x._empty_init_state,5)
    def test_wrong_order_pin_and_journal_poison(self):
        info=SimpleNamespace(st_mode=stat.S_IFREG,st_nlink=1,st_dev=123,st_ino=456)
        with patch.object(m.os,'lstat',return_value=info):
            for phase,pin,journal in (('opened_empty',(123,456),None),('preopen',(123,999),None),('preopen',(123,456),'unexpected')):
                x=self.lease();x._observe_once=lambda *a,**k:SimpleNamespace(journal_id=journal)
                with self.assertRaises(PermissionError):x._observe_empty_init(phase,pin)
                self.assertTrue(x.poisoned)
                with self.assertRaises(PermissionError):x._observe_empty_init('preopen',(123,456))
    def test_ordinary_observation_cannot_interrupt_initialization(self):
        x=self.lease()
        with self.assertRaises(PermissionError):x.observe_clean()
        self.assertTrue(x.poisoned)

if __name__=='__main__':unittest.main()
