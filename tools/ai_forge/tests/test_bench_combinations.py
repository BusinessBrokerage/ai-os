import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from tools.ai_forge.bench_combinations import plan_replay,schedule_modes

class PlannerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.db=self.root/"ledger.db"
        self.c=sqlite3.connect(self.db)
        self.c.execute("CREATE TABLE plan_episodes(id INTEGER PRIMARY KEY,ticket_id TEXT,goal TEXT,steps_json TEXT)")
        self.entries={}
        for i in range(20):
            steps=[dict(step=1,status="ready",detail="LOCAL_SAFE (tier2_builder, targets=a.py)"),dict(step=4,detail="python test_a.py")]
            self.c.execute("INSERT INTO plan_episodes VALUES(?,?,?,?)",(i+1,f"L-{i+1}","task",json.dumps(steps)))
            self.entries[str(i+1)]=dict(ticket_id=f"L-{i+1}",git_rev="a"*40,target_file="a.py",verify_cmd="python test_a.py",
                source_files={"a.py":hashlib.sha256(b"a").hexdigest()},fixture_files={"test_a.py":hashlib.sha256(b"b").hexdigest()})
        self.c.commit();self.c.close()
    def tearDown(self):
        self.tmp.cleanup()
    def fakegit(self,repo,*args):
        if args[0]=="cat-file":
            return b"commit\n"
        return b"a" if args[-1].endswith(":a.py") else b"b"
    def test_120_unique(self):
        with patch("tools.ai_forge.bench_combinations._git",side_effect=self.fakegit):
            r=plan_replay(self.db,self.root,self.entries)
        self.assertEqual(r["status"],"PLAN_ONLY")
        self.assertEqual(len(r["runs"]),120)
        self.assertEqual(len({(v["episode_id"],v["trial_num"],v["mode"]) for v in r["runs"]}),120)
    def test_no_provenance(self):
        r=plan_replay(self.db,self.root)
        self.assertEqual(r["status"],"HOLD");self.assertEqual(len(r["runs"]),0)
    def test_missing_one(self):
        del self.entries["1"]
        with patch("tools.ai_forge.bench_combinations._git",side_effect=self.fakegit):
            r=plan_replay(self.db,self.root,self.entries)
        self.assertEqual(r["status"],"HOLD");self.assertEqual(r["eligible_episodes"],19)
    def test_bad_hash(self):
        self.entries["1"]["source_files"]["a.py"]="0"*64
        with patch("tools.ai_forge.bench_combinations._git",side_effect=self.fakegit):
            r=plan_replay(self.db,self.root,self.entries)
        self.assertEqual(r["status"],"HOLD")
        self.assertIn("hash mismatch",r["skipped"][0]["reason"])
    def test_no_db_creation(self):
        absent=self.root/"absent.db"
        self.assertEqual(plan_replay(absent,self.root)["status"],"HOLD")
        self.assertFalse(absent.exists())
    def test_protected(self):
        self.entries["1"]["target_file"]=".github/workflows/ci.yml"
        with patch("tools.ai_forge.bench_combinations._git",side_effect=self.fakegit):
            r=plan_replay(self.db,self.root,self.entries)
        self.assertEqual(r["status"],"HOLD")
    def test_rotation(self):
        self.assertEqual(schedule_modes(0,2),schedule_modes(0,1)[::-1])
        self.assertNotEqual(schedule_modes(0,1),schedule_modes(1,1))
    def test_too_few(self):
        self.assertEqual(plan_replay(self.db,self.root,self.entries,limit=19)["status"],"HOLD")
