import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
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
