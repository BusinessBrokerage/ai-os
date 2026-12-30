import unittest
import sqlite3
import tempfile
from types import SimpleNamespace
import stat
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
                self.closed=False;self.poisoned=False;self._empty_init_state=None;self.pins=self_pins;self.calls=[]
            def _observe_empty_init(self,phase,file_id):
                self.calls.append(phase)
                if phase==self.fail:raise PermissionError('synthetic observation failed')
                assert self._empty_init_file_id==file_id
                self._empty_init_state+=1
                return True
            def close(self):self.closed=True
        self_pins=self.pins()
        for fault in (None,'dirty_precommit','committed_clean'):
            with tempfile.TemporaryDirectory() as td:
                path=Path(td)/'managed.sqlite';path.touch();identity=p._stat_pin(path.lstat(),empty=True)
                lease=Lease();lease.fail=fault
                if fault is None:
                    store=p._initialize_retained_empty(lease,identity,path)
                    self.assertEqual(store.store_id,self_pins.store_id);self.assertEqual(store.inventory_rows_fixture(),[])
                    self.assertEqual(lease._empty_init_state,5);self.assertFalse(lease.closed);self.assertFalse(lease.poisoned)
                else:
                    with self.assertRaises(PermissionError):p._initialize_retained_empty(lease,identity,path)
                    self.assertTrue(lease.closed);self.assertTrue(lease.poisoned);self.assertTrue(path.exists())
                    if fault=='committed_clean':self.assertGreater(path.stat().st_size,0)

if __name__=='__main__':unittest.main()
