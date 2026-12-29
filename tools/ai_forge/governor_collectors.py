"""Read-only, one-shot collector rounds. No listener, key storage or admission."""
from dataclasses import asdict, dataclass, field
import hmac
import json
import secrets
import threading
import time

from .governor import _number
from .governor_inventory import (
    CLOCK_SKEW_SECONDS, Job, Report, SOURCES, _identity, reconcile_inventory,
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

    @property
    def generation(self):
        return self._generation

    @property
    def started_at(self):
        return self._started_at

    def observe(self, channels, *, store, expected_store_id, source_pins, snapshot, scan):
        hold = {"mode": "shadow_collectors", "decision": "HOLD", "consistent": False,
                "inventory_verified": False, "authorizes_dispatch": False, "releases_resources": False}
        if not self._lock.acquire(blocking=False):
            return {**hold, "reason": "round already active"}
        try:
            if type(channels) is not dict or set(channels) != set(SOURCES):
                return {**hold, "reason": "missing or unexpected collector"}
            channels = channels.copy()
            deadline = time.monotonic() + 5
            reports = []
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
            return {**result, "mode": "shadow_collectors"}
        except Exception:
            # Transport errors may contain private payloads. Never return partial reports.
            return {**hold, "reason": "collector round rejected"}
        finally:
            self._lock.release()


def _check_peer(channel, pin, deadline):
    peer = channel.peer()
    if not _identity(peer) or peer != pin.process or time.monotonic() >= deadline:
        raise PermissionError("collector identity changed or deadline expired")
