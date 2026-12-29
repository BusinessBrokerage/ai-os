"""Offline verification rules for a disposable virtual-account service simulation.

No Windows calls, provisioning, receipt import, or dispatch. A match is only
evidence about a synthetic scenario, never about a running service.
"""
from dataclasses import dataclass
import re

from .governor_windows_principal import _service_sid


@dataclass(frozen=True)
class Principal:
    sid: str
    pid: int
    birth: int  # process creation FILETIME


@dataclass(frozen=True)
class Pins:
    run: str
    store_id: str
    broker: Principal
    client: Principal
    denied: Principal


@dataclass(frozen=True)
class StoreObject:
    kind: str
    owner: str
    dacl: str  # exact normalized DACL; no additional ACEs permitted
    direct_object: bool  # no reparse point or additional hard link


@dataclass(frozen=True)
class Exchange:
    run: str
    phase: str
    server_seen_by_client: Principal
    client_seen_by_server: Principal
    effective_client_sid: str
    response: str


@dataclass(frozen=True)
class Scenario:
    run: str
    service_process: Principal
    store_id: str
    objects: tuple[StoreObject, ...]
    before: Exchange
    denied_process: Principal
    denied_run: str
    pipe_open_error: int
    store_read_error: int
    store_write_error: int
    after: Exchange
    cleanup_run: str
    absent: tuple[str, ...]


_USER = re.compile(r"S-1-5-21-([0-9]+)-([0-9]+)-([0-9]+)-([0-9]+)")
_REMOVED = ("client", "denied", "broker", "pipe", "service", "journal", "sqlite", "directory")


def _valid_identity(peer, *, service=False):
    if (type(peer) is not Principal or type(peer.pid) is not int or not 0 < peer.pid < 2**32
            or type(peer.birth) is not int or not 0 < peer.birth < 2**64
            or type(peer.sid) is not str or len(peer.sid) > 80):
        return False
    if service:
        return _service_sid(peer.sid) and peer.sid != "S-1-5-80-0-0-0-0-0"
    match = _USER.fullmatch(peer.sid)
    return bool(match and all(str(int(n)) == n and int(n) < 2**32 for n in match.groups()))


def _valid_pins(pins):
    if type(pins) is not Pins or not all(
            type(x) is str and re.fullmatch("[0-9a-f]{32}", x) for x in (pins.run, pins.store_id)):
        return False
    peers = (pins.broker, pins.client, pins.denied)
    return (pins.run != pins.store_id and _valid_identity(pins.broker, service=True)
            and _valid_identity(pins.client) and _valid_identity(pins.denied)
            and pins.client.sid != pins.denied.sid and len({p.pid for p in peers}) == 3)


def _matches(peer, pin):
    return _valid_identity(peer, service=pin.sid.startswith("S-1-5-80-")) and peer == pin


def _exchange_matches(event, pins, phase):
    return (type(event) is Exchange and event.run == pins.run and event.phase == phase
            and _matches(event.server_seen_by_client, pins.broker)
            and _matches(event.client_seen_by_server, pins.client)
            and event.effective_client_sid == pins.client.sid and event.response == "HOLD")


def simulate(pins: Pins, observed: Scenario) -> dict:
    """Compare separately supplied controller pins and simulated observations."""
    failures = []
    if not _valid_pins(pins):
        failures.append("controller_pins")
    elif type(observed) is not Scenario or observed.run != pins.run:
        failures.append("scenario")
    else:
        if not _matches(observed.service_process, pins.broker):
            failures.append("service_identity")
        sid = pins.broker.sid
        expected = (
            StoreObject("directory", sid, f"D:P(A;OICI;FA;;;{sid})", True),
            StoreObject("sqlite", sid, f"D:(A;ID;FA;;;{sid})", True),
            StoreObject("journal", sid, f"D:(A;ID;FA;;;{sid})", True),
        )
        if (observed.store_id != pins.store_id or observed.objects != expected
                or any(obj.direct_object is not True for obj in observed.objects)):
            failures.append("protected_store")
        if not _exchange_matches(observed.before, pins, "before"):
            failures.append("positive_before")
        errors = (observed.pipe_open_error, observed.store_read_error, observed.store_write_error)
        if (observed.denied_run != pins.run or not _matches(observed.denied_process, pins.denied)
                or any(type(code) is not int or code != 5 for code in errors)):
            failures.append("denied_control")
        if not _exchange_matches(observed.after, pins, "after"):
            failures.append("positive_after")
        # Always check cleanup, including after a failed identity/access check.
        if observed.cleanup_run != pins.run or observed.absent != _REMOVED:
            failures.append("cleanup")
    return {"scope": "simulation_only", "simulation_passed": not failures, "failures": failures,
            "dedicated_service_verified": False, "inventory_verified": False,
            "authorizes_dispatch": False, "decision": "HOLD"}
