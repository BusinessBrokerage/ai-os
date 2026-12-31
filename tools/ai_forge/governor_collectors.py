"""Read-only, one-shot collector rounds. No listener, key storage or admission."""
from dataclasses import asdict, dataclass, field
import hashlib
import hmac
import json
import re
import secrets
import threading
import time

from .governor import Snapshot, VRAM_CAPS_MIB, _number
from .governor_inventory import (
    CLOCK_SKEW_SECONDS, HostScan, Job, Report, SOURCES, _compare, _identity, reconcile_inventory,
)
from .governor_ipc import MAX_FRAME, _object_no_duplicates
from .governor_jobs import ProcessIdentity


@dataclass(frozen=True)
class Pin:
    process: ProcessIdentity
    key: bytes = field(repr=False)


def _json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _tag(pin, source, generation, challenge, payload):
    context = _json(["aios.collector.v1", source, generation, challenge, asdict(pin.process)])
    return hmac.digest(pin.key, context + b"\n" + payload, "sha256")


def encode_report(pin, challenge, report):
    """Collector side. The first 32 bytes authenticate the exact JSON payload."""
    payload = _json(asdict(report))
    if len(payload) + 32 > MAX_FRAME:
        raise ValueError("collector frame too large")
    return _tag(pin, report.source, report.generation, challenge, payload) + payload


def _decode(frame, pin, source, generation, challenge, issued):
    if type(frame) is not bytes or not 32 < len(frame) <= MAX_FRAME:
        raise ValueError("invalid collector frame")
    payload = frame[32:]
    if not hmac.compare_digest(frame[:32], _tag(pin, source, generation, challenge, payload)):
        raise ValueError("invalid collector authentication")
    data = json.loads(payload.decode("ascii"), object_pairs_hook=_object_no_duplicates)
    if (type(data) is not dict or set(data) != {"source", "generation", "complete", "captured_at", "jobs"}
            or data["source"] != source or data["generation"] != generation
            or data["complete"] is not True or type(data["jobs"]) is not list
            or not _number(data["captured_at"])
            or not issued <= data["captured_at"] <= time.time() + CLOCK_SKEW_SECONDS):
        raise ValueError("invalid collector observation")
    jobs = []
    for row in data["jobs"]:
        if type(row) is not dict or set(row) != {"job_id", "owner", "worker", "gpu"}:
            raise ValueError("invalid job")
        job = Job(row["job_id"], ProcessIdentity(**row["owner"]), ProcessIdentity(**row["worker"]), row["gpu"])
        if (type(job.job_id) is not str or not job.job_id.strip() or len(job.job_id) > 200
                or not _identity(job.owner) or not _identity(job.worker) or type(job.gpu) is not bool
                or job.owner != pin.process or job.worker.pid == pin.process.pid):
            raise ValueError("invalid job fields")
        jobs.append(job)
    return Report(source, generation, data["captured_at"], True, tuple(jobs))


@dataclass(frozen=True)
class FixtureRound:
    """Immutable rehearsal evidence only; no native/authenticated authority.

    No keys, channel handles or raw frames are retained. Digest binding is
    checked by a separate explicitly pinned consumer, never a request parser.
    """
    store_id: str
    generation: str
    started_at: float
    deadline: float
    reports: tuple
    scan: object
    snapshot: object
    source_pins: tuple
    source_owner_pins: tuple
    frame_pins: tuple

    def valid_pin_shape(self):
        """Closed canonical retained-round shape, before hashing or map conversion.

        Digest equality cannot establish native provenance or cure ambiguous
        duplicate keys. Actual broker emits these exact ordered tuples. Bounds
        also avoid serializing oversized synthetic fixture inputs.
        """
        def hex_pin(value,length):
            return type(value) is str and len(value)==length and re.fullmatch("[0-9a-f]+",value) is not None and value!="0"*length
        def identity(value):
            return (type(value) is ProcessIdentity and type(value.platform) is str and
                    type(value.epoch) is str and type(value.birth) is str and _identity(value))
        def job_id(value):
            return type(value) is str and 0<len(value)<=200 and bool(value.strip())
        if (not hex_pin(self.store_id,32) or not hex_pin(self.generation,32) or
                not _number(self.started_at) or self.started_at<=0 or not _number(self.deadline) or self.deadline<=0 or
                type(self.reports) is not tuple or len(self.reports)!=len(SOURCES) or
                type(self.source_pins) is not tuple or len(self.source_pins)>4096 or
                type(self.source_owner_pins) is not tuple or len(self.source_owner_pins)!=len(SOURCES) or
                type(self.frame_pins) is not tuple or len(self.frame_pins)!=len(SOURCES)):
            return False
        owner_pids=set(); epochs=set(); nonces=set(); digests=set(); reported={}
        for source,owner_pin,frame_pin,report in zip(SOURCES,self.source_owner_pins,self.frame_pins,self.reports):
            if (type(owner_pin) is not tuple or len(owner_pin)!=2 or type(owner_pin[0]) is not str or owner_pin[0]!=source or
                    not identity(owner_pin[1]) or owner_pin[1].pid in owner_pids or
                    type(frame_pin) is not tuple or len(frame_pin)!=3 or type(frame_pin[0]) is not str or frame_pin[0]!=source or
                    not hex_pin(frame_pin[1],32) or not hex_pin(frame_pin[2],64) or frame_pin[1] in nonces or frame_pin[2] in digests or
                    type(report) is not Report or type(report.source) is not str or report.source!=source or
                    type(report.generation) is not str or report.generation!=self.generation or report.complete is not True or
                    not _number(report.captured_at) or type(report.jobs) is not tuple or len(reported)+len(report.jobs)>4096):
                return False
            owner=owner_pin[1];owner_pids.add(owner.pid);epochs.add((owner.platform,owner.epoch))
            nonces.add(frame_pin[1]);digests.add(frame_pin[2])
            for job in report.jobs:
                if (type(job) is not Job or not job_id(job.job_id) or job.job_id in reported or
                        not identity(job.owner) or job.owner!=owner or not identity(job.worker) or type(job.gpu) is not bool):
                    return False
                reported[job.job_id]=source
        if len(epochs)!=1 or any(job.worker.pid in owner_pids for report in self.reports for job in report.jobs):
            return False
        # Compare tuples directly, never dict() normalization. Exactly one pin
        # per reported job, sorted in the same canonical order emitted by broker.
        if (any(type(pin) is not tuple or len(pin)!=2 or not job_id(pin[0]) or
                type(pin[1]) is not str or pin[1] not in SOURCES for pin in self.source_pins) or
                self.source_pins!=tuple(sorted(reported.items()))):
            return False
        scan=self.scan;snapshot=self.snapshot
        return (type(scan) is HostScan and type(scan.generation) is str and scan.generation==self.generation and
                scan.complete is True and _number(scan.captured_at) and type(scan.processes) is tuple and len(scan.processes)<=8192 and
                type(scan.gpu_owners) is tuple and len(scan.gpu_owners)<=1 and
                all(identity(p) for p in scan.processes+scan.gpu_owners) and type(snapshot) is Snapshot and
                snapshot.active_jobs_known is True and type(snapshot.display) is str and snapshot.display in VRAM_CAPS_MIB and
                all(_number(v) for v in (snapshot.captured_at,snapshot.ram_used_mib,snapshot.ram_available_mib,
                                         snapshot.commit_headroom_mib,snapshot.vram_used_mib)))

    def digest(self):
        return hashlib.sha256(_json(asdict(self))).hexdigest()



class CollectorBroker:
    """Fixture broker. Controller supplies independent pins and trusted IPC adapters.

    Each adapter's peer() queries the connected OS handle, never the frame.
    exchange(generation, challenge, deadline) must enforce the monotonic deadline.
    """
    def __init__(self, pins):
        if type(pins) is not dict or set(pins) != set(SOURCES):
            raise ValueError("one pin required per source")
        self._pins = pins.copy()
        values = self._pins.values()
        if (any(type(p) is not Pin or not _identity(p.process)
                or type(p.key) is not bytes or len(p.key) != 32 for p in values)
                or len({p.key for p in values}) != len(SOURCES)
                or len({p.process.pid for p in values}) != len(SOURCES)
                or len({(p.process.platform, p.process.epoch) for p in values}) != 1):
            raise ValueError("invalid or shared collector pins")
        self._generation = secrets.token_hex(16)
        self._started_at = time.time()
        self._lock = threading.Lock()
        self._round_retained = False

    @property
    def generation(self):
        return self._generation

    @property
    def started_at(self):
        return self._started_at

    def observe(self, channels, *, store, expected_store_id, source_pins, snapshot, scan):
        return self._observe(channels, store=store, expected_store_id=expected_store_id,
                             source_pins=source_pins, snapshot=snapshot, scan=scan)[0]

    def collect_fixture_round(self, channels, *, store, expected_store_id, source_pins, snapshot, scan):
        """Separate retained rehearsal path; never expose this as a live endpoint."""
        return self._observe(channels, store=store, expected_store_id=expected_store_id,
                             source_pins=source_pins, snapshot=snapshot, scan=scan, retain=True)

    def _observe(self, channels, *, store, expected_store_id, source_pins, snapshot, scan, retain=False):
        hold = {"mode": "shadow_collectors", "decision": "HOLD", "consistent": False,
                "inventory_verified": False, "authorizes_dispatch": False, "releases_resources": False}
        if not self._lock.acquire(blocking=False):
            return {**hold, "reason": "round already active"}, None
        try:
            if retain and self._round_retained:
                return {**hold,"reason":"generation already retained"},None
            if type(channels) is not dict or set(channels) != set(SOURCES):
                return {**hold, "reason": "missing or unexpected collector"}, None
            channels = channels.copy()
            if type(source_pins) is not dict or len(source_pins)>4096:
                raise ValueError("invalid source map")
            source_pins=source_pins.copy()
            deadline = time.monotonic() + 5
            reports = []
            frame_pins = []
            collector_pids = {pin.process.pid for pin in self._pins.values()}
            for source in SOURCES:
                channel, pin = channels[source], self._pins[source]
                _check_peer(channel, pin, deadline)
                challenge = secrets.token_hex(16)
                issued = time.time()
                frame = channel.exchange(self.generation, challenge, deadline)
                _check_peer(channel, pin, deadline)
                report = _decode(frame, pin, source, self.generation, challenge, issued)
                if any(job.worker.pid in collector_pids for job in report.jobs):
                    raise ValueError("collector cannot also be a worker")
                reports.append(report)
                frame_pins.append((source, challenge, hashlib.sha256(frame).hexdigest()))
            if retain:
                # Explicit v4 rehearsal only; ordinary advisory observe API is unchanged.
                from .governor_windows_claim_contract import ProtectedClaimRehearsal
                if type(store) is not ProtectedClaimRehearsal or store.store_id != expected_store_id:
                    raise ValueError("wrong rehearsal store")
                reason=_compare(store.inventory_rows_fixture(),tuple(reports),scan,snapshot,
                                self.generation,self.started_at,time.time(),source_pins)
                result={**hold,"consistent":not reason,"reason":reason}
            else:
                result = reconcile_inventory(store, expected_store_id=expected_store_id,
                                             reports=tuple(reports), scan=scan, snapshot=snapshot,
                                             generation=self.generation, started_at=self.started_at,
                                             source_pins=source_pins)
            for source in SOURCES:
                _check_peer(channels[source], self._pins[source], deadline)
            now = time.time()
            if any(not -CLOCK_SKEW_SECONDS <= now - sample.captured_at <= 5
                   for sample in (*reports, snapshot, scan)):
                raise ValueError("expired collector round")
            retained=None
            if retain and result["consistent"]:
                retained=FixtureRound(expected_store_id,self.generation,self.started_at,deadline,
                    tuple(reports),scan,snapshot,tuple(sorted(source_pins.items())),
                    tuple((s,self._pins[s].process) for s in SOURCES),tuple(frame_pins))
                if not retained.valid_pin_shape():
                    raise ValueError("retained round shape rejected")
                retained.digest()  # ensure canonical serializability before returning
                if time.monotonic() >= deadline:
                    raise ValueError("expired retained round")
                self._round_retained=True
            return {**result, "mode": "shadow_collectors"}, retained
        except Exception:
            # Transport errors may contain private payloads. Never return partial reports.
            return {**hold, "reason": "collector round rejected"}, None
        finally:
            self._lock.release()


def _check_peer(channel, pin, deadline):
    peer = channel.peer()
    if not _identity(peer) or peer != pin.process or time.monotonic() >= deadline:
        raise PermissionError("collector identity changed or deadline expired")
