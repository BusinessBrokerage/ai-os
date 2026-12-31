import unittest
import sqlite3
import tempfile
from types import SimpleNamespace
import stat
import ctypes
import os
from pathlib import Path
from dataclasses import replace
from unittest.mock import patch

from tools.ai_forge import governor_windows_store_lease as m
from tools.ai_forge import governor_windows_store_provision as p


class Fresh(unittest.TestCase):
    def setUp(self):
        ids=tuple(f'12345678:{n:016x}:0100000000000000' for n in range(10,14))
        self.req=p.FreshStoreRequest('a'*32,'b'*32,m.ProcessIdentity('windows',123,'windows-filetime-v1','456'),ids[0])
        self.root=self.req.root(r'C:\ProgramData'); sid=m.service_sid(self.req.run)
        self.stage=m.Metadata(self.root.rsplit('\\',1)[0],ids[0],16,1,0,'S-1-5-18',False,(m.Ace(0,0,6,sid),))
        self.dir=m.Metadata(self.root,ids[1],16,1,0,sid,True,(m.Ace(0,3,0x1f01ff,sid),))
        self.db=m.Metadata(self.root+r'\managed.sqlite',ids[2],0,1,0,sid,False,(m.Ace(0,16,0x1f01ff,sid),))
        self.lock=replace(self.db,final_path=self.root+r'\broker.lock',identity=ids[3])
        self.names=('broker.lock','managed.sqlite')
    def pins(self,**changes):
        args=dict(request=self.req,root=self.root,stage=self.stage,directory=self.dir,database=self.db,lock=self.lock,names=self.names);args.update(changes)
        return p.pin_fresh(**args)
    def test_exact_fresh(self):
        pins=self.pins()
        self.assertEqual((pins.root_id,pins.database_id,pins.lock_id),(self.dir.identity,self.db.identity,self.lock.identity))
        self.assertEqual(pins.store_id,self.req.store_id)
        for change in (dict(stage=replace(self.stage,identity=self.dir.identity)),dict(database=replace(self.db,size=1)),dict(lock=replace(self.lock,identity=self.db.identity)),dict(names=self.names+('managed.sqlite-journal',)),dict(directory=replace(self.dir,owner='S-1-5-18')),dict(database=replace(self.db,links=2)),dict(database=replace(self.db,identity='87654321'+self.db.identity[8:]))):
            with self.assertRaises(PermissionError):self.pins(**change)
    def test_disabled_native_entrypoints(self):
        with patch.object(p,'_ProvisionApi') as native:
            for call in (p.prepare_empty_source_only,p._provision_reviewed_future):
                with self.assertRaises(PermissionError):call(self.req)
            native.assert_not_called()

    def test_retained_duplicate_stat_binding(self):
        pins=self.pins();info=SimpleNamespace(st_mode=stat.S_IFREG,st_nlink=1,st_size=0,st_dev=17,st_ino=123)
        class Api:
            def metadata(_,handle):
                assert handle==42
                return self.db
            def stat_duplicate(_,handle):
                assert handle==42
                return info
        with patch.object(p.os,'lstat',return_value=info):
            self.assertEqual(p._bind_existing_handle(Api(),42,pins),(17,123))
        with patch.object(p.os,'lstat',return_value=SimpleNamespace(**{**vars(info),'st_ino':124})):
            with self.assertRaises(PermissionError):p._bind_existing_handle(Api(),42,pins)

    def test_inplace_handoff_success_and_poisoned_failure(self):
        class Lease:
            def __init__(self):
                self.closed=False;self.poisoned=False;self._empty_init_state=None;self.pins=self_pins;self.calls=[];self.clean_count=0
            def _observe_empty_init(self,phase,file_id):
                self.calls.append(phase)
                if phase==self.fail:raise PermissionError('synthetic observation failed')
                assert self._empty_init_file_id==file_id
                self._empty_init_state+=1
                return True
            def observe_clean(self):
                self.clean_count += 1
                phase = f'clean-{self.clean_count}'
                self.calls.append(phase)
                if phase==self.fail:raise PermissionError('synthetic clean observation failed')
                if self.fail=='poison-before-read' and self.clean_count==1:self.poisoned=True
                if self.fail==f'state-reset-{self.clean_count}':self._empty_init_state=None
                if self.fail=='pin-after-read' and self.clean_count==2:
                    self.pins=replace(self.pins,store_id='d'*32)
                pins=self.pins
                return m.LeaseObservation(pins.store_id,pins.root_id,pins.database_id,pins.lock_id,None,'clean')
            def close(self):self.closed=True
        self_pins=self.pins()
        inventory = p.ProtectedClaimRehearsal.inventory_rows_fixture
        for fault in (None,'dirty_precommit','committed_clean','clean-1','clean-2','poison-before-read','pin-after-read','state-reset-1','state-reset-2'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as td:
                path=Path(td)/'managed.sqlite';path.touch();identity=p._stat_pin(path.lstat(),empty=True)
                lease=Lease();lease.fail=fault
                readback_calls=[]
                def readback(store):
                    readback_calls.append(lease.clean_count)
                    return inventory(store)
                with patch.object(p.ProtectedClaimRehearsal,'inventory_rows_fixture',readback):
                    if fault is None:
                        observation=p._initialize_retained_empty(lease,identity,path)
                        self.assertEqual(observation,m.LeaseObservation(self_pins.store_id,self_pins.root_id,
                            self_pins.database_id,self_pins.lock_id,None,'clean'))
                        self.assertFalse(observation.authorizes_dispatch)
                        self.assertFalse(observation.releases_resources)
                        self.assertEqual(lease._empty_init_state,5)
                        self.assertFalse(lease.closed);self.assertFalse(lease.poisoned)
                        self.assertEqual(readback_calls,[1]);self.assertEqual(lease.clean_count,2)
                    else:
                        with self.assertRaises(PermissionError):p._initialize_retained_empty(lease,identity,path)
                        self.assertTrue(lease.closed);self.assertTrue(lease.poisoned);self.assertTrue(path.exists())
                        if fault!='dirty_precommit':self.assertGreater(path.stat().st_size,0)
                        self.assertEqual(readback_calls,[1] if fault in ('clean-2','pin-after-read','state-reset-2') else [])
                        with self.assertRaises(PermissionError):p._initialize_retained_empty(lease,identity,path)
                        self.assertEqual(readback_calls,[1] if fault in ('clean-2','pin-after-read','state-reset-2') else [])


@unittest.skipUnless(os.name == "nt", "Windows duplicate handle unit test")
class NativeDuplicateStat(unittest.TestCase):
    def test_readonly_disposable_handle_stat_and_ownership(self):
        """Ordinary temp file only; no protected roots or provisioning."""
        import msvcrt
        from ctypes import wintypes as w

        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "ordinary-empty.bin"
            path.touch(exist_ok=False)
            api = p._ProvisionApi()
            original = api.open(str(path))  # OPEN_EXISTING, read-only, no delete sharing
            try:
                before = p._stat_pin(path.lstat(), empty=True)
                original_info = m._FI()
                api.check(api.GetFileInformationByHandle(original, ctypes.byref(original_info)))
                real_open = msvcrt.open_osfhandle
                for _ in range(2):
                    # Observe the actual duplicate handed to CRT without replacing
                    # DuplicateHandle, fstat, or close behavior.
                    with patch.object(msvcrt, "open_osfhandle", wraps=real_open) as transfer:
                        duplicate_info = api.stat_duplicate(original)
                    transfer.assert_called_once()
                    duplicate = transfer.call_args.args[0]
                    self.assertNotEqual(duplicate, original)
                    flags = w.DWORD()
                    self.assertFalse(api.GetHandleInformation(duplicate, ctypes.byref(flags)))
                    self.assertEqual(ctypes.get_last_error(), 6)  # ERROR_INVALID_HANDLE
                    api.check(api.GetHandleInformation(original, ctypes.byref(flags)))
                    self.assertEqual(flags.value & 1, 0)  # still noninheritable
                    self.assertEqual(p._stat_pin(duplicate_info, empty=True), before)
                    self.assertEqual(p._stat_pin(path.lstat(), empty=True), before)
                    current_info = m._FI()
                    api.check(api.GetFileInformationByHandle(original, ctypes.byref(current_info)))
                    self.assertEqual((current_info.volume, current_info.index_high, current_info.index_low),
                                     (original_info.volume, original_info.index_high, original_info.index_low))
            finally:
                api.check(api.CloseHandle(original))


if __name__=='__main__':unittest.main()
