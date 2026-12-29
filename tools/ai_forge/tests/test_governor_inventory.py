import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
import threading
from unittest.mock import patch
from dataclasses import replace
from pathlib import Path

from tools.ai_forge.governor import Snapshot
from tools.ai_forge.governor_inventory import HostScan, Job, Report, SOURCES, reconcile_inventory
from tools.ai_forge.governor_jobs import ProcessIdentity
from tools.ai_forge.governor_managed import ShadowManagedStore


class InventoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = ShadowManagedStore.create_fixture(Path(tmp.name) / "managed.sqlite")
        self.now = time.time()
        self.snapshot = Snapshot(self.now, 8000, 7000, 6000, 1200, "external", True)
        self.gen = "a" * 32
        self.reports = tuple(Report(source, self.gen, self.now, True, ()) for source in SOURCES)
        self.scan = HostScan(self.gen, self.now, True, (), ())
        self.pins = {}

    def register(self, index, gpu=False, bind=True):
        owner = ProcessIdentity("windows", 10 + index, "windows-filetime-v1", "100")
        worker = replace(owner, pid=100 + index)
        job = Job(f"job-{index}", owner, worker, gpu)
        result = self.store.begin_fixture(job_id=job.job_id, ram_mib=10, vram_mib=10 if gpu else 0,
                                          gpu=gpu, sample=lambda: self.snapshot, owner=owner,
                                          verify_owner=lambda: owner)
        self.assertEqual(result["decision"], "SHADOW_RESERVED")
        if bind:
            self.store.bind_fixture(job.job_id, worker.pid, probe=lambda _: worker, verify_owner=lambda: owner)
        self.pins[job.job_id] = SOURCES[index]
        self.reports = tuple(replace(r, jobs=(job,)) if i == index else r for i, r in enumerate(self.reports))
        self.scan = replace(self.scan, processes=self.scan.processes + (owner, worker),
                            gpu_owners=(worker,) if gpu else self.scan.gpu_owners)
        return job

    def check(self, reason="", **changes):
        args = dict(store=self.store, expected_store_id=self.store.store_id, reports=self.reports,
                    scan=self.scan, snapshot=self.snapshot, generation=self.gen,
                    started_at=self.now - 10, source_pins=self.pins)
        result = reconcile_inventory(**{**args, **changes})
        self.assertEqual(result["reason"], reason)
        self.assertIs(result["consistent"], not reason)
        self.assertEqual(result["decision"], "HOLD")
        for field in ("inventory_verified", "authorizes_dispatch", "releases_resources"):
            self.assertIs(result[field], False)

    def test_idle_and_all_six_active_read_only(self):
        self.assertEqual(SOURCES, ("forge", "studio", "cline", "opencode", "lm-studio", "ollama"))
        self.check()
        for i in range(6):
            self.register(i, gpu=i == 4)
        before = self.store.path.read_bytes()
        self.check()
        self.assertEqual(self.store.path.read_bytes(), before)
        self.check("job source mismatch", source_pins={**self.pins, "job-4": "ollama"})

    def test_each_source_must_explicitly_report(self):
        for i, report in enumerate(self.reports):
            with self.subTest(source=report.source):
                self.check("missing or duplicate source", reports=self.reports[:i] + self.reports[i+1:])
                for change in (dict(complete=1), dict(captured_at=self.now - 6),
                               dict(captured_at=self.now + 60), dict(generation="b" * 32)):
                    reports = list(self.reports)
                    reports[i] = replace(report, **change)
                    self.check("incomplete or stale source", reports=tuple(reports))
        self.check("missing or duplicate source", reports=self.reports[:-1] + self.reports[:1])

    def test_unknown_process_missing_worker_and_reused_pid(self):
        job = self.register(1)
        for processes in ((job.owner,), self.scan.processes + (replace(job.worker, pid=999),),
                          (job.owner, replace(job.worker, birth="101"))):
            self.check("unknown or missing process", scan=replace(self.scan, processes=processes))
        self.check("ambiguous process identity", scan=replace(self.scan, processes=(job.owner, job.owner)))
        changed = replace(job.worker, birth="101")
        reports = list(self.reports)
        reports[1] = replace(reports[1], jobs=(replace(job, worker=changed),))
        self.check("reservation identity mismatch", reports=tuple(reports),
                   scan=replace(self.scan, processes=(job.owner, changed)))

    def test_conflicting_gpu_residency_even_in_one_process(self):
        lm = self.register(4, gpu=True)
        ollama = self.register(5)
        for second in (lm.worker, ollama.worker):
            self.check("conflicting GPU ownership", scan=replace(self.scan, gpu_owners=(lm.worker, second)))
        for owners in ((), (ollama.worker,)):
            self.check("GPU owner mismatch", scan=replace(self.scan, gpu_owners=owners))

    def test_missing_stale_and_over_cap_telemetry(self):
        for change in (dict(captured_at=self.now - 6), dict(captured_at=float("nan")),
                       dict(display=None), dict(active_jobs_known=False), dict(commit_headroom_mib=None)):
            self.check("missing or stale telemetry", snapshot=replace(self.snapshot, **change))
        for change in (dict(complete=False), dict(captured_at=self.now - 6), dict(generation="b" * 32)):
            self.check("incomplete host scan", scan=replace(self.scan, **change))
        for change in (dict(ram_used_mib=13501), dict(vram_used_mib=4801),
                       dict(display="internal", vram_used_mib=5301)):
            self.check("resource ceiling exceeded", snapshot=replace(self.snapshot, **change))

    def test_restart_requires_new_evidence_and_retains_uncertain_job(self):
        self.register(0, bind=False)
        self.check("unresolved reservation")
        pin = self.store.store_id
        reopened = ShadowManagedStore(self.store.path, expected_store_id=pin)
        self.check("incomplete host scan", store=reopened, generation="b" * 32)
        self.assertEqual(reopened.reconcile_fixture()[0]["state"], "UNCERTAIN")
        now = time.time()
        self.check("unresolved reservation", store=reopened, generation="b" * 32, started_at=now,
                   scan=replace(self.scan, generation="b" * 32, captured_at=now),
                   reports=tuple(replace(r, generation="b" * 32, captured_at=now) for r in self.reports),
                   snapshot=replace(self.snapshot, captured_at=now))
        self.check("unavailable or unpinned journal", expected_store_id="c" * 32)

    def test_restart_rejects_relabelled_pre_restart_reports(self):
        job = self.register(3)
        store = ShadowManagedStore(self.store.path, expected_store_id=self.store.store_id)
        identities = {p.pid: p for p in (job.owner, job.worker)}
        self.assertEqual(store.reconcile_fixture(probe=identities.get)[0]["state"], "OBSERVED")
        gen = "d" * 32
        now = time.time()
        args = dict(store=store, generation=gen, started_at=now,
                    scan=replace(self.scan, generation=gen, captured_at=now),
                    snapshot=replace(self.snapshot, captured_at=now))
        stale = tuple(replace(r, generation=gen, captured_at=now - 1) for r in self.reports)
        self.check("incomplete or stale source", reports=stale, **args)
        self.check(reports=tuple(replace(r, captured_at=now) for r in stale), **args)

    def test_inconsistent_journal_rejected(self):
        self.register(2)
        with closing(sqlite3.connect(self.store.path)) as db, db:
            db.execute("DELETE FROM events")
        self.check("unavailable or unpinned journal")

    def reserve_inventory(self, **changes):
        owner_pins = {source: ProcessIdentity("windows", 10+i, "windows-filetime-v1", "100")
                      for i, source in enumerate(SOURCES)}
        owner = owner_pins[SOURCES[0]]
        args = dict(job_id="candidate", ram_mib=10, vram_mib=0, gpu=False,
                    expected_store_id=self.store.store_id, reports=self.reports,
                    scan=self.scan, snapshot=self.snapshot, generation=self.gen,
                    started_at=self.now-10, source_pins=self.pins, source_owner_pins=owner_pins,
                    candidate_source=SOURCES[0], owner=owner, verify_owner=lambda: owner)
        result = self.store.begin_inventory_fixture(**{**args, **changes})
        self.assertIs(result["authorizes_dispatch"], False)
        self.assertIs(result["releases_resources"], False)
        self.assertIs(result["inventory_verified"], False)
        if result["decision"] == "HOLD":
            self.assertNotIn("token", result)
        return result

    def reservation_rows(self):
        with closing(sqlite3.connect(self.store.path)) as db:
            return (db.execute("SELECT job_id,state,ram_mib,owner_pid FROM managed_jobs ORDER BY job_id").fetchall(),
                    db.execute("SELECT job_id,state FROM events ORDER BY id").fetchall())

    def test_inventory_reservation_inside_one_transaction(self):
        self.assertEqual(self.reserve_inventory()["decision"], "SHADOW_RESERVED")
        self.assertEqual(self.reservation_rows(), ([("candidate","PENDING",10,10)], [("candidate","PENDING")]))
        self.assertEqual(self.reserve_inventory(job_id="second")["decision"], "HOLD")
        self.assertEqual(self.reservation_rows(), ([("candidate","PENDING",10,10)], [("candidate","PENDING")]))

    def test_same_inventory_two_threads_cannot_both_reserve(self):
        barrier = threading.Barrier(2)
        def reserve(i):
            barrier.wait(timeout=5)
            return self.reserve_inventory(job_id=f"candidate-{i}")
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(reserve, range(2)))
        self.assertEqual(sorted(r["decision"] for r in results), ["HOLD","SHADOW_RESERVED"])
        # Budget-only preview would still fit the second 10 MiB reservation;
        # the admission HOLD therefore comes from stale inventory, not capacity.
        self.assertEqual(self.store.preview_fixture(ram_mib=10,vram_mib=0,gpu=False,
                                                   sample=lambda:self.snapshot)["decision"],"WOULD_FIT")
        jobs, events = self.reservation_rows()
        self.assertEqual(len(jobs),1)
        self.assertEqual(events,[(jobs[0][0],"PENDING")])

    def test_inventory_owner_store_source_and_worker_pins(self):
        wrong = ProcessIdentity("windows",99,"windows-filetime-v1","100")
        for changes in (dict(expected_store_id="b"*32), dict(owner=wrong,verify_owner=lambda:wrong),
                        dict(candidate_source="unknown"), dict(source_owner_pins={}),
                        dict(candidate_source=SOURCES[1]), dict(verify_owner=lambda:None)):
            self.assertEqual(self.reserve_inventory(**changes)["decision"],"HOLD")
            self.assertEqual(self.reservation_rows(),([],[]))
        self.register(1)
        before=self.reservation_rows()
        owners={source:ProcessIdentity("windows",10+i,"windows-filetime-v1","100") for i,source in enumerate(SOURCES)}
        owners[SOURCES[1]]=wrong
        self.assertEqual(self.reserve_inventory(source_owner_pins=owners)["reason"],"collector job owner or worker pin mismatch")
        self.assertEqual(self.reservation_rows(),before)

    def test_inventory_budget_and_gpu_slot_shared_with_existing_rows(self):
        self.register(4,gpu=True)
        before=self.reservation_rows()
        for changes in (dict(gpu=True,vram_mib=1), dict(ram_mib=6000),
                        dict(snapshot=replace(self.snapshot,commit_headroom_mib=19))):
            self.assertEqual(self.reserve_inventory(**changes)["reason"],"insufficient budget or GPU slot")
            self.assertEqual(self.reservation_rows(),before)
        self.assertEqual(self.reserve_inventory()["decision"],"SHADOW_RESERVED")

    def test_inventory_stale_or_changed_evidence_does_not_mutate(self):
        for changes in (dict(snapshot=replace(self.snapshot,captured_at=self.now-6)),
                        dict(scan=replace(self.scan,captured_at=self.now-6)),
                        dict(reports=self.reports[:-1]), dict(scan=replace(self.scan,complete=False))):
            self.assertEqual(self.reserve_inventory(**changes)["decision"],"HOLD")
            self.assertEqual(self.reservation_rows(),([],[]))
        self.register(1)
        before=self.reservation_rows()
        stale_reports=tuple(replace(r,jobs=()) for r in self.reports)
        self.assertEqual(self.reserve_inventory(reports=stale_reports)["decision"],"HOLD")
        self.assertEqual(self.reservation_rows(),before)

    def test_inventory_freshness_and_owner_rechecked_after_insert(self):
        owner=ProcessIdentity("windows",10,"windows-filetime-v1","100")
        # Simulate the controller clock advancing during the final owner check.
        clock=[self.now]
        calls=[]
        def verify():
            calls.append(1)
            if len(calls)==2:
                clock[0]=self.now+6
            return owner
        with patch("tools.ai_forge.governor_managed.time.time", side_effect=lambda:clock[0]):
            self.assertEqual(self.reserve_inventory(verify_owner=verify)["decision"],"HOLD")
        self.assertEqual(len(calls),2)
        self.assertEqual(self.reservation_rows(),([],[]))
        calls.clear()
        def lost_owner():
            calls.append(1)
            return owner if len(calls)==1 else None
        self.assertEqual(self.reserve_inventory(verify_owner=lost_owner)["decision"],"HOLD")
        self.assertEqual(len(calls),2)
        self.assertEqual(self.reservation_rows(),([],[]))
        for failure in (KeyError("fixture"), AttributeError("fixture")):
            with self.subTest(failure=type(failure).__name__):
                calls.clear()
                def broken_probe():
                    calls.append(1)
                    if len(calls) == 2:
                        raise failure
                    return owner
                self.assertEqual(self.reserve_inventory(verify_owner=broken_probe)["decision"], "HOLD")
                self.assertEqual(len(calls), 2)
                self.assertEqual(self.reservation_rows(), ([], []))

    def test_inventory_corrupt_journal_and_event_failure_hold(self):
        with closing(sqlite3.connect(self.store.path)) as db, db:
            db.execute("CREATE TRIGGER reject_event BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'fixture'); END")
        self.assertEqual(self.reserve_inventory()["decision"],"HOLD")
        self.assertEqual(self.reservation_rows(),([],[]))
        with closing(sqlite3.connect(self.store.path)) as db, db:
            db.execute("DROP TRIGGER reject_event")
        self.register(1)
        with closing(sqlite3.connect(self.store.path)) as db, db:
            db.execute("DELETE FROM events")
        before=self.reservation_rows()
        self.assertEqual(self.reserve_inventory()["decision"],"HOLD")
        self.assertEqual(self.reservation_rows(),before)
