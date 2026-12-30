"""Pure metadata/lease-observation regressions. Never invoke native API/open."""
import unittest
from dataclasses import replace
from unittest.mock import patch

from tools.ai_forge.governor_jobs import ProcessIdentity
from tools.ai_forge.governor_windows_fixture import _Api
from tools.ai_forge import governor_windows_store_lease as m


class LeasePredicates(unittest.TestCase):
    def setUp(self):
        run = "a" * 32
        self.sid = m.service_sid(run)
        self.root = r"C:\ProgramData\AIOSGovernorFixture-" + run + r"\protected"
        self.ids = tuple(f"12345678:{n:016x}:0100000000000000" for n in range(1, 5))
        self.pins = m.StorePins(
            run, self.sid, "b" * 32, self.root, *self.ids[:3],
            ProcessIdentity("windows", 123, "windows-filetime-v1", "456"),
        )
        self.root_meta = m.Metadata(self.root, self.ids[0], 16, 1, 0, self.sid, True,
                                    (m.Ace(0, 3, 0x1F01FF, self.sid),))
        self.db = m.Metadata(self.root + r"\managed.sqlite", self.ids[1], 0, 1, 256,
                             self.sid, False, (m.Ace(0,16,0x1F01FF,self.sid),))
        self.journal = replace(self.db, final_path=self.root + r"\managed.sqlite-journal", identity=self.ids[3])

    def test_native_binding_reuse_and_opt_in_without_opening(self):
        self.assertIs(m._LeaseApi.user_sid, _Api.user_sid)
        self.assertIs(m._LeaseApi.token_user_sid, _Api.token_user_sid)
        self.assertIs(m._LeaseApi.check, _Api.check)
        with patch.object(m, "_LeaseApi") as native, patch.object(m.os, "environ", {}):
            with self.assertRaises(PermissionError):
                m.WindowsProtectedStoreLease.open_existing_rehearsal(self.pins)
            native.assert_not_called()

    def test_exact_pins_and_metadata(self):
        m.validate_member(self.root_meta, self.root, self.sid, self.ids[0], directory=True)
        m.validate_member(self.db, self.db.final_path, self.sid, self.ids[1], positive=True)
        for change in (
            {"service_sid": m.service_sid("c" * 32)}, {"store_id": "0" * 32},
            {"root": self.root.replace("ProgramData", "Other")}, {"root": self.root + ":stream"},
            {"database_id": self.ids[0]}, {"lock_id": "bad"},
            {"broker": replace(self.pins.broker, birth="0")}, {"broker": replace(self.pins.broker, epoch="other")},
        ):
            with self.assertRaises(PermissionError): replace(self.pins, **change)
        for change in (
            {"identity": self.ids[2]}, {"attributes": 0x400}, {"links": 2}, {"size": 0},
            {"owner": "S-1-5-18"}, {"protected": True}, {"final_path": self.root + r"\wrong.sqlite"},
            {"aces": (m.Ace(0,16,0x1F01FF,self.sid),m.Ace(0,16,0x1F01FF,"S-1-5-32-544"))},
            {"aces": (m.Ace(0,0,0x1F01FF,self.sid),)},
        ):
            with self.assertRaises(PermissionError):
                m.validate_member(replace(self.db, **change), self.db.final_path, self.sid, self.ids[1], positive=True)

    def test_ancestor_and_exact_inventory(self):
        path = r"C:\ProgramData"
        ancestor = m.Metadata(path,self.ids[0],16,1,0,"S-1-5-18",False,
                              (m.Ace(0,0,0x6,"S-1-5-32-545"),))
        m.validate_ancestor(ancestor,path)
        for access in (0x40,0x100,0x10,0x10000,0x40000,0x80000,0x10000000,0x40000000):
            with self.assertRaises(PermissionError):
                m.validate_ancestor(replace(ancestor,aces=(m.Ace(0,0,access,"S-1-5-32-545"),)),path)
        self.assertFalse(m.validate_inventory(("broker.lock","managed.sqlite")))
        self.assertTrue(m.validate_inventory(("broker.lock","managed.sqlite","managed.sqlite-journal")))
        for names in (("managed.sqlite",), ("broker.lock","managed.sqlite","managed.sqlite-wal"),
                      ("broker.lock","managed.sqlite","managed.sqlite-shm"), ("broker.lock","managed.sqlite","broker.lock"),
                      ("broker.lock","managed.sqlite","unexpected")):
            with self.assertRaises(PermissionError):m.validate_inventory(names)
        self.assertTrue(m.exact_absent(0xFFFFFFFF,2))
        for error in (0,3,5,32,123):self.assertFalse(m.exact_absent(0xFFFFFFFF,error))
        self.assertFalse(m.exact_absent(0,2))

    def test_hot_journal_observation_never_recovery(self):
        class Fake:
            def __init__(self,meta):self.meta=meta;self.opens=[];self.closed=[]
            def open(self,path,**flags):self.opens.append((path,flags));return len(self.opens)
            def metadata(self,_):return self.meta
            def CloseHandle(self,handle):self.closed.append(handle);return True
            def check(self,ok):assert ok
        lease=object.__new__(m.WindowsProtectedStoreLease)
        lease.pins=self.pins;lease._api=Fake(self.journal)
        lease.closed=False;lease.poisoned=False;lease.handles=[99]
        lease._fixed=lambda:None
        lease._names=lambda:("broker.lock","managed.sqlite","managed.sqlite-journal")
        result=lease.observe_preopen()
        self.assertEqual(result.journal_id,self.ids[3])
        for field in ("database_store_id_verified","journal_contents_verified","native_recovery_verified","authorizes_dispatch","releases_resources","inventory_verified"):
            self.assertIs(getattr(result,field),False)
        self.assertEqual(lease._api.opens,[(self.journal.final_path,{"journal":True})]*2)
        self.assertEqual(lease._api.closed,[1,2])
        with self.assertRaises(PermissionError):lease.observe_clean()
        # A now-valid observation must not resurrect the failed lease.
        self.assertTrue(lease.poisoned)
        with self.assertRaisesRegex(PermissionError,"poisoned"):lease.observe_preopen()
        self.assertEqual(len(lease._api.opens),3)
        lease.close()
        self.assertTrue(lease.closed)
        self.assertIn(99,lease._api.closed)

    def test_transient_observation_failure_poisoned_until_close(self):
        lease=object.__new__(m.WindowsProtectedStoreLease)
        lease.closed=False;lease.poisoned=False;lease.handles=[99]
        calls=[]
        def observe(phase):
            calls.append(phase)
            if len(calls)==1:raise OSError("temporary metadata failure")
            return "would-have-succeeded"
        lease._observe_once=observe
        class Fake:
            def CloseHandle(self,handle):return handle==99
        lease._api=Fake()
        with self.assertRaises(OSError):lease.observe_preopen()
        self.assertTrue(lease.poisoned)
        for observe_again in (lease.observe_preopen,lease.observe_dirty,lease.observe_clean):
            with self.assertRaisesRegex(PermissionError,"poisoned"):observe_again()
        self.assertEqual(calls,["preopen"])
        lease.close()
        self.assertTrue(lease.closed)
        self.assertEqual(lease.handles,[])
        with self.assertRaises(PermissionError):lease.observe_preopen()


if __name__ == "__main__":unittest.main()
