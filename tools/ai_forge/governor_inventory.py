"""Read-only shadow reconciliation. No result grants admission or releases a job."""
from dataclasses import dataclass
import re
import sqlite3
import time

from .governor import RAM_CAP_MIB, VRAM_CAPS_MIB, Snapshot, _number
from .governor_jobs import ProcessIdentity
from .governor_managed import ShadowManagedStore, _valid_owner

SOURCES = ("forge", "studio", "cline", "opencode", "lm-studio", "ollama")
# Local collectors may truncate wall time to whole milliseconds in another
# process. Allow only a tiny future-side offset; staleness limits stay exact.
CLOCK_SKEW_SECONDS = 0.05


@dataclass(frozen=True)
class Job:
    job_id: str
    owner: ProcessIdentity
    worker: ProcessIdentity
    gpu: bool


@dataclass(frozen=True)
class Report:
    source: str
    generation: str
    captured_at: float
    complete: bool
    jobs: tuple[Job, ...]


@dataclass(frozen=True)
class HostScan:
    generation: str
    captured_at: float
    complete: bool
    processes: tuple[ProcessIdentity, ...]
    gpu_owners: tuple[ProcessIdentity, ...]  # one entry per resident model


def _identity(p):
    return (type(p) is ProcessIdentity and _valid_owner(p) and not p.birth.startswith("0")
            and (p.platform != "windows" or p.epoch == "windows-filetime-v1"))


def _compare(rows, reports, scan, snap, generation, started, now, source_pins):
    if (type(generation) is not str or not re.fullmatch("[0-9a-f]{32}", generation)
            or not _number(started) or not _number(now) or not 0 < started <= now):
        return "invalid broker generation"

    def fresh(stamp):
        return (_number(stamp) and started <= stamp <= now + CLOCK_SKEW_SECONDS
                and now - stamp <= 5)

    if (type(snap) is not Snapshot or not fresh(snap.captured_at)
            or snap.active_jobs_known is not True or type(snap.display) is not str
            or snap.display not in VRAM_CAPS_MIB
            or not all(_number(v) for v in (snap.ram_used_mib, snap.ram_available_mib,
                                            snap.commit_headroom_mib, snap.vram_used_mib))):
        return "missing or stale telemetry"
    if snap.ram_used_mib > RAM_CAP_MIB or snap.vram_used_mib > VRAM_CAPS_MIB[snap.display]:
        return "resource ceiling exceeded"
    if (type(scan) is not HostScan or scan.complete is not True or scan.generation != generation
            or not fresh(scan.captured_at) or type(scan.processes) is not tuple
            or type(scan.gpu_owners) is not tuple or len(scan.processes) > 8192):
        return "incomplete host scan"
    if len(scan.gpu_owners) > 1:
        return "conflicting GPU ownership"
    if (not all(_identity(p) for p in scan.processes + scan.gpu_owners)
            or len({p.pid for p in scan.processes}) != len(scan.processes)
            or len({(p.platform, p.epoch) for p in scan.processes}) > 1):
        return "ambiguous process identity"
    if type(reports) is not tuple or len(reports) != len(SOURCES):
        return "missing or duplicate source"
    if type(source_pins) is not dict or len(source_pins) != len(rows):
        return "missing job source pins"
    seen, jobs, workers = set(), {}, set()
    for report in reports:
        if (type(report) is not Report or type(report.source) is not str
                or report.source not in SOURCES or report.source in seen):
            return "missing or duplicate source"
        seen.add(report.source)
        if (report.complete is not True or report.generation != generation
                or not fresh(report.captured_at) or type(report.jobs) is not tuple
                or len(report.jobs) + len(jobs) > 4096):
            return "incomplete or stale source"
        for job in report.jobs:
            if (type(job) is not Job or type(job.job_id) is not str
                    or not 0 < len(job.job_id) <= 200 or not job.job_id.strip()
                    or not _identity(job.owner) or not _identity(job.worker)
                    or type(job.gpu) is not bool or job.job_id in jobs or job.worker in workers):
                return "ambiguous job"
            if source_pins.get(job.job_id) != report.source:
                return "job source mismatch"
            jobs[job.job_id] = job
            workers.add(job.worker)
    if set(scan.processes) != workers | {j.owner for j in jobs.values()}:
        return "unknown or missing process"
    if tuple(j.worker for j in jobs.values() if j.gpu) != scan.gpu_owners:
        return "GPU owner mismatch"
    if len(rows) != len(jobs):
        return "reservation coverage mismatch"
    for job_id, state, gpu, *identity in rows:
        if state != "OBSERVED":
            return "unresolved reservation"
        owner, worker = ProcessIdentity(*identity[:4]), ProcessIdentity(*identity[4:])
        if (not _identity(owner) or not _identity(worker)
                or jobs.get(job_id) != Job(job_id, owner, worker, bool(gpu))):
            return "reservation identity mismatch"
    return ""


def _compare_owner_pins(reports, source_owner_pins, candidate_source, candidate_owner):
    """Controller-supplied source identities, not authentication or live inventory."""
    if (type(source_owner_pins) is not dict or set(source_owner_pins) != set(SOURCES)
            or not all(_identity(pin) for pin in source_owner_pins.values())
            or len({pin.pid for pin in source_owner_pins.values()}) != len(SOURCES)
            or len({(pin.platform, pin.epoch) for pin in source_owner_pins.values()}) != 1
            or type(candidate_source) is not str or candidate_source not in SOURCES
            or not _identity(candidate_owner) or source_owner_pins[candidate_source] != candidate_owner):
        return "candidate or collector owner pin mismatch"
    collector_pids = {pin.pid for pin in source_owner_pins.values()}
    for report in reports:
        for job in report.jobs:
            if job.owner != source_owner_pins[report.source] or job.worker.pid in collector_pids:
                return "collector job owner or worker pin mismatch"
    return ""

def reconcile_inventory(store, *, expected_store_id, reports, scan, snapshot,
                        generation, started_at, source_pins):
    """Compare one bounded fixture snapshot. Controller pins must survive separately."""
    reason = "unavailable or unpinned journal"
    try:
        if (type(store) is ShadowManagedStore and type(expected_store_id) is str
                and store.store_id == expected_store_id):
            rows = store.inventory_rows_fixture()
            reason = _compare(rows, reports, scan, snapshot, generation, started_at, time.time(), source_pins)
    except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError):
        pass
    return {"mode": "shadow_inventory", "consistent": not reason, "reason": reason,
            "inventory_verified": False, "decision": "HOLD",
            "authorizes_dispatch": False, "releases_resources": False}
