"""Pure inert-egress evidence comparison; no filesystem/process/network calls.

Every observation is supplied and untrusted. A matching shape is never native
evidence, approval, a quota decision, a reservation, or dispatch authority.
"""
from dataclasses import dataclass
import hashlib
import json
import re

TICKET = hashlib.sha256(b"AIOS-EGRESS-INERT-V1\n").hexdigest()
PURPOSE = "SYNTHETIC-EGRESS-INERT"
MAX_ARTIFACT = 4096
MAX_LINE = 512
MAX_WINDOW_MS = 5000
MAX_RUN_MS = 240000
MAX_U32 = 2**32 - 1
MAX_U64 = 2**64 - 1
MISSING_AUTHORITY = (
    "authenticated_artifact_and_exit_collectors",
    "independently_retained_actual_high_process",
    "independent_common_clock_and_alive_retention",
    "verified_offline_isolation_and_no_model",
    "durable_single_use_human_approval",
    "trusted_reservation_and_provider_egress",
)


_REASONS = frozenset({'ascii', 'artifact_pin_invalid', 'index_low', 'source_line_elapsed', 'scope_invalid', 'absence_unproven', 'artifact_pin_alias', 'offline_boundary_unproven', 'artifact_observation_invalid', 'artifact_scope_invalid', 'artifact_duplicate_key', 'source_line_invalid', 'role_or_run_order_invalid', 'parent_retained_exit_unproven', 'artifact_json_invalid', 'artifact_or_absence_order_stale', 'artifact_pin_shape', 'source_line_scope', 'high_retained_exit_unproven', 'run_replayed_or_history_invalid', 'artifact_pins_changed'})


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _hex(value, size):
    return type(value) is str and len(value) == size and value != "0" * size and re.fullmatch(r"[0-9a-f]+", value) is not None


def _uint(value, maximum=MAX_U64, *, positive=False):
    return type(value) is int and int(positive) <= value <= maximum


def _sid(value):
    if type(value) is not str or len(value) > 80 or not re.fullmatch(r"S-1-5-21-(?:[1-9][0-9]*-){3}[1-9][0-9]*", value):
        return False
    return all(int(x) <= MAX_U32 for x in value[9:].split("-"))


def _window(start, end):
    return _uint(start) and _uint(end) and 0 <= end - start < MAX_WINDOW_MS


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "artifact_duplicate_key")
        result[key] = value
    return result


@dataclass(frozen=True)
class Scope:
    run: str
    manifest_sha256: str
    bootstrap_sha256: str
    observer_sha256: str
    drive: str

    def valid(self):
        return (_hex(self.run, 32) and all(_hex(v, 64) for v in
                (self.manifest_sha256, self.bootstrap_sha256, self.observer_sha256)) and
                len({self.manifest_sha256, self.bootstrap_sha256, self.observer_sha256}) == 3 and
                type(self.drive) is str and re.fullmatch(r"[A-Z]:", self.drive) is not None
                and self.manifest_sha256 == hashlib.sha256(
                    (f"AIOS_GOVERNOR_EGRESS_INERT_V1\nrun {self.run}\n"
                     f"bootstrap_sha256 {self.bootstrap_sha256}\n"
                     f"ticket_sha256 {TICKET}\npurpose {PURPOSE}\n").encode("ascii")
                ).hexdigest())

    def image(self):
        return self.drive + r"\Program Files\AIOSGovernorEgressInert-" + self.run + r"\egress-bootstrap.exe"


@dataclass(frozen=True)
class ArtifactReadback:
    raw: bytes
    observer_sha256: str
    exit_code: int
    start_ms: int
    end_ms: int


@dataclass(frozen=True)
class RetainedExit:
    pid: int
    birth: int
    session: int
    sid: str
    image: str
    image_sha256: str
    image_file_pin: tuple[int, int, int]  # volume, index_high, index_low
    started_ms: int
    retained_ms: int
    exit_observed_ms: int
    exit_code: int
    exact_original_handle_retained: bool
    independent_collector: bool


@dataclass(frozen=True)
class Absence:
    run: str
    start_ms: int
    end_ms: int
    pipe_absent: bool
    processes_absent: bool
    account_absent: bool
    service_absent: bool
    independent_collector: bool


@dataclass(frozen=True)
class Offline:
    run: str
    start_ms: int
    end_ms: int
    disconnected_disposable_windows: bool
    no_model: bool
    no_credentials: bool
    independent_collector: bool


def _artifact(scope, supplied):
    _require(type(supplied) is ArtifactReadback and type(supplied.raw) is bytes and
             0 < len(supplied.raw) <= MAX_ARTIFACT and supplied.observer_sha256 == scope.observer_sha256 and
             type(supplied.exit_code) is int and supplied.exit_code == 0 and
             _window(supplied.start_ms, supplied.end_ms), "artifact_observation_invalid")
    try:
        row = json.loads(supplied.raw.decode("ascii"), object_pairs_hook=_unique_pairs,
                         parse_constant=lambda _: None)
    except (UnicodeError, ValueError, RecursionError):
        raise ValueError("artifact_json_invalid") from None
    expected = {"status": "ARTIFACTS_READ_ONLY", "scope": "EGRESS_INERT_V1", "run": scope.run,
                "manifest_sha256": scope.manifest_sha256, "bootstrap_sha256": scope.bootstrap_sha256,
                "ticket_sha256": TICKET, "purpose": PURPOSE,
                "authorizes_dispatch": False, "network_allowed": False,
                "native_transport_verified": False, "inventory_verified": False}
    _require(type(row) is dict and set(row) == set(expected) | {"pins"} and
             all(type(row[k]) is type(v) and row[k] == v for k, v in expected.items()),
             "artifact_scope_invalid")
    pins = row["pins"]
    _require(type(pins) is list and len(pins) == 3, "artifact_pin_shape")
    result = []
    for i, (pin, name) in enumerate(zip(pins, ("root", "approved-run.txt", "egress-bootstrap.exe"))):
        keys = {"name", "volume", "index_high", "index_low"} | ({"links"} if i else set())
        _require(type(pin) is dict and set(pin) == keys and type(pin["name"]) is str and pin["name"] == name and
                 all(_uint(pin[k], MAX_U32) for k in ("volume", "index_high", "index_low")) and
                 (pin["index_high"] or pin["index_low"]) and
                 (i == 0 or type(pin["links"]) is int and pin["links"] == 1), "artifact_pin_invalid")
        result.append((pin["volume"], pin["index_high"], pin["index_low"]))
    _require(len(set(result)) == 3 and len({p[0] for p in result}) == 1, "artifact_pin_alias")
    return tuple(result)


def _exit(scope, item, image_file_pin, reason):
    _require(type(item) is RetainedExit and _uint(item.pid, MAX_U32, positive=True) and
             _uint(item.birth, positive=True) and _uint(item.session, MAX_U32, positive=True) and
             _sid(item.sid) and type(item.image) is str and item.image.casefold() == scope.image().casefold() and
             item.image_sha256 == scope.bootstrap_sha256 and
             type(item.image_file_pin) is tuple and len(item.image_file_pin) == 3 and
             all(_uint(v, MAX_U32) for v in item.image_file_pin) and
             item.image_file_pin == image_file_pin and
             all(_uint(v) for v in (item.started_ms, item.retained_ms, item.exit_observed_ms)) and
             item.started_ms <= item.retained_ms < item.exit_observed_ms and
             type(item.exit_code) is int and item.exit_code == 46 and
             item.exact_original_handle_retained is True and item.independent_collector is True, reason)


def _absence(scope, item):
    _require(type(item) is Absence and item.run == scope.run and _window(item.start_ms, item.end_ms) and
             all(v is True for v in (item.pipe_absent, item.processes_absent, item.account_absent,
                                     item.service_absent, item.independent_collector)), "absence_unproven")


def _line(scope, parent, high, raw):
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_LINE and raw.endswith(b"\n"), "source_line_invalid")
    try:
        tokens = raw[:-1].decode("ascii").split(" ")
    except UnicodeError:
        raise ValueError("source_line_invalid") from None
    expected = ["EGRESS_INERT_V2", scope.run, scope.manifest_sha256, TICKET, PURPOSE,
                str(parent.pid), str(parent.birth), str(high.pid), str(high.birth), "46"]
    _require(len(tokens) == 15 and tokens[:10] == expected and tokens[11:] == ["HOLD", "1", "0", "0"] and
             re.fullmatch(r"[1-9][0-9]{0,5}", tokens[10]) is not None, "source_line_scope")
    elapsed = int(tokens[10])
    _require(0 < elapsed < MAX_RUN_MS and elapsed <= parent.exit_observed_ms - parent.started_ms + 1,
             "source_line_elapsed")
    return elapsed


def compare_supplied(*, scope, pre_artifact, post_artifact, parent, high, pre_absence,
                     post_absence, offline, source_line, prior_runs=()):
    """Reconcile exact supplied observations, keeping every actual gate HOLD.

    prior_runs is only caller-supplied replay history, not a durable lease.
    Collectors must independently prove their own exit/identity/clock and
    retain actual process handles while alive. In particular a source line
    or after-exit PID scan cannot establish the actual high process handle.
    Timing comparisons are arithmetic on supplied values only; no common
    monotonic clock or alive-at-retention observation is established here.
    """
    base = {"schema": 1, "kind": "INERT_EGRESS_COMPARISON", "status": "HOLD",
            "trust": "CALLER_SUPPLIED_UNVERIFIED", "matches_supplied_inert_observations": False,
            "timing_trust": "CALLER_SUPPLIED_UNVERIFIED",
            "authorizes_dispatch": False, "network_allowed": False, "native_evidence": False,
            "inventory_verified": False, "missing_actual_prerequisites": list(MISSING_AUTHORITY)}
    try:
        _require(type(scope) is Scope and scope.valid(), "scope_invalid")
        _require(type(prior_runs) is tuple and len(prior_runs) <= 8192 and
                 all(_hex(x, 32) for x in prior_runs) and len(set(prior_runs)) == len(prior_runs) and
                 scope.run not in prior_runs, "run_replayed_or_history_invalid")
        artifact_pins = _artifact(scope, pre_artifact)
        _require(artifact_pins == _artifact(scope, post_artifact), "artifact_pins_changed")
        _exit(scope, parent, artifact_pins[2], "parent_retained_exit_unproven")
        _exit(scope, high, artifact_pins[2], "high_retained_exit_unproven")
        _require(parent.pid != high.pid and parent.birth <= high.birth and parent.session == high.session and
                 parent.sid == high.sid and parent.retained_ms <= high.started_ms <= high.retained_ms <
                 high.exit_observed_ms <= parent.exit_observed_ms and
                 0 < parent.exit_observed_ms - parent.started_ms < MAX_RUN_MS, "role_or_run_order_invalid")
        _absence(scope, pre_absence)
        _absence(scope, post_absence)
        _require(pre_artifact.end_ms <= pre_absence.start_ms <= pre_absence.end_ms <= parent.started_ms and
                 parent.exit_observed_ms <= post_absence.start_ms <= post_absence.end_ms <= post_artifact.start_ms and
                 parent.started_ms - pre_artifact.end_ms < MAX_WINDOW_MS and
                 post_artifact.end_ms - parent.exit_observed_ms < MAX_WINDOW_MS, "artifact_or_absence_order_stale")
        _require(type(offline) is Offline and offline.run == scope.run and
                 _uint(offline.start_ms) and _uint(offline.end_ms) and
                 offline.start_ms <= pre_artifact.start_ms and offline.end_ms >= post_artifact.end_ms and
                 0 < offline.end_ms - offline.start_ms < MAX_RUN_MS + 2 * MAX_WINDOW_MS and
                 all(v is True for v in (offline.disconnected_disposable_windows, offline.no_model,
                                         offline.no_credentials, offline.independent_collector)), "offline_boundary_unproven")
        elapsed = _line(scope, parent, high, source_line)
        return {**base, "matches_supplied_inert_observations": True,
                "reason": "supplied_shapes_match_only", "run": scope.run, "parent_elapsed_ms": elapsed,
                "source_line_sha256": hashlib.sha256(source_line).hexdigest(),
                "pre_artifact_sha256": hashlib.sha256(pre_artifact.raw).hexdigest(),
                "post_artifact_sha256": hashlib.sha256(post_artifact.raw).hexdigest()}
    except (ValueError, TypeError, RecursionError) as error:
        # Fixed reasons from our checks only; do not retain raw data or secrets.
        reason = error.args[0] if type(error) is ValueError and error.args and isinstance(error.args[0], str) and error.args[0] in _REASONS else "malformed_supplied_observation"
        return {**base, "reason": reason}


@dataclass(frozen=True)
class ObserverBinding:
    """Opaque observer correlation, not an actual or usable Windows handle."""
    handle_sha256: str
    pid: int
    birth: int
    session: int
    sid: str
    image: str
    image_sha256: str
    image_file_pin: tuple[int, int, int]


@dataclass(frozen=True)
class ObserverEvent:
    phase: str
    tick_ms: int
    run: str
    manifest_sha256: str
    observer_sha256: str
    clock_sha256: str
    bindings: tuple[ObserverBinding, ...]


def compare_retained_observer_supplied(*, born_ms, deadline_ms, clock_sha256,
                                       steps, **receipt):
    """Compare a closed supplied pre-exit identity chain, not authentic evidence.

    Each origin is a distinct event: medium from its original launch handle,
    high from the actual authenticated peer while alive. The same opaque handle
    correlation and original identity must survive auth, retain, exchange, exit
    and close records. Caller assertions never prove these events occurred.
    """
    # Reject unsolicited authority fields without invoking the base comparator.
    expected = frozenset(("scope", "pre_artifact", "post_artifact", "parent", "high",
                          "pre_absence", "post_absence", "offline", "source_line"))
    if not expected <= receipt.keys() or not receipt.keys() <= expected | {"prior_runs"}:
        base = compare_supplied(scope=None, pre_artifact=None, post_artifact=None,
                                parent=None, high=None, pre_absence=None,
                                post_absence=None, offline=None, source_line=None)
    else:
        base = compare_supplied(**receipt)
    result = {**base, "observer_chain_trust": "CALLER_SUPPLIED_UNVERIFIED",
              "matches_supplied_observer_chain": False,
              "observer_chain_reason": "base_observation_rejected"}
    if not base["matches_supplied_inert_observations"]:
        return result
    scope, parent, high = (receipt[k] for k in ("scope", "parent", "high"))
    reason = "observer_scope_invalid"
    try:
        _require(_uint(born_ms) and _uint(deadline_ms)
                 and deadline_ms - born_ms == MAX_RUN_MS
                 and receipt["offline"].start_ms <= born_ms <= receipt["pre_artifact"].start_ms
                 and receipt["offline"].end_ms < deadline_ms
                 and _hex(clock_sha256, 64), reason)
        phases = ("medium_launch_begin", "medium_original_launch_handle", "medium_authenticated",
                  "medium_retained", "high_launch_begin", "high_original_peer_handle",
                  "high_authenticated", "high_retained", "before_exchange", "high_exit",
                  "medium_exit", "closed")
        _require(type(steps) is tuple and len(steps) == len(phases), reason)
        last = born_ms
        for phase, event in zip(phases, steps):
            _require(type(event) is ObserverEvent and event.phase == phase
                     and event.run == scope.run and event.manifest_sha256 == scope.manifest_sha256
                     and event.observer_sha256 == scope.observer_sha256
                     and event.clock_sha256 == clock_sha256 and _uint(event.tick_ms)
                     and last <= event.tick_ms < deadline_ms
                     and type(event.bindings) is tuple and len(event.bindings) <= 2,
                     reason)
            last = event.tick_ms

        def match(b, r):
            return (type(b) is ObserverBinding and _hex(b.handle_sha256, 64)
                    and all(type(getattr(b,k)) is type(getattr(r,k)) and getattr(b,k)==getattr(r,k)
                            for k in ("pid","birth","session","sid","image","image_sha256","image_file_pin"))
                    and all(type(v) is int for v in b.image_file_pin))
        reason = "observer_binding_invalid"
        _require(len(steps[1].bindings)==len(steps[5].bindings)==1, reason)
        m,h=steps[1].bindings[0],steps[5].bindings[0]
        _require(match(m,parent) and match(h,high) and m.handle_sha256!=h.handle_sha256, reason)
        expected=((),(m,),(m,),(m,),(),(h,),(h,),(h,),(m,h),(h,),(m,),(m,h))
        for event,bindings in zip(steps,expected):
            _require(event.bindings==bindings and all(match(b,parent if b==m else high)
                                                       for b in event.bindings), reason)
        t=[event.tick_ms for event in steps]
        reason="observer_auth_or_time_invalid"
        _require(receipt["pre_absence"].end_ms <= t[0] <= parent.started_ms <= t[1] <= t[2] <= t[3] == parent.retained_ms
                 <= t[4] <= high.started_ms <= t[5] <= t[6] <= t[7] == high.retained_ms
                 <= t[8] < t[9] == high.exit_observed_ms < t[10] == parent.exit_observed_ms
                 <= t[11] <= receipt["post_absence"].start_ms
                 and t[2] < parent.exit_observed_ms and t[6] < high.exit_observed_ms
                 and receipt["post_artifact"].end_ms < deadline_ms,reason)
        return {**result, "matches_supplied_observer_chain": True,
                "observer_chain_reason": "supplied_chain_shape_matches_only"}
    except (ValueError, TypeError, RecursionError, OverflowError):
        return {**result, "observer_chain_reason": reason}
