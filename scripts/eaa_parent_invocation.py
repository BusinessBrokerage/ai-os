"""Pure Windows parent invocation and shutdown preflight checks (L147–L149).

These compare independently reviewed inputs or observations. They neither
create an approval nor start, stop, inspect, or authorize a process. A real
controller must still retain original process objects and recheck all native
gates. Test fixtures never establish native Windows/PowerShell behavior.
"""
from pathlib import PureWindowsPath
import hashlib
import json
import math
import re
import subprocess

MAX_PIN_BYTES = 128 * 1024
MAX_PIN_ROWS = 128
EPOCH = "windows-filetime-v1"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _pin(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _path(value):
    require(type(value) is str and "\0" not in value, "invalid Windows path")
    path = PureWindowsPath(value)
    require(path.is_absolute() and str(path) == value
            and re.fullmatch(r"[A-Z]:", path.drive) is not None
            and all(part not in (".", "..") and not part.endswith((" ", "."))
                    and not any(ch in part for ch in '<>:"|?*%') for part in path.parts[1:]),
            "noncanonical Windows path")
    return path


def _env(mapping):
    require(type(mapping) is dict and 0 < len(mapping) <= 32
            and all(type(k) is str and type(v) is str and k and "=" not in k
                    and "\0" not in k+v for k,v in mapping.items())
            and len({k.upper() for k in mapping}) == len(mapping),
            "invalid closed child environment")
    return dict(mapping)


def exact_plan_dependency(plan_raw, candidate_pin, environment_pin):
    """Check all three exact plan identities before any caller preparation.

    This is a pure byte check, not a complete binder rehearsal or approval.
    The caller must independently verify the source of both expected pins.
    """
    require(type(plan_raw) is bytes and 0 < len(plan_raw) <= 1024*1024
            and _pin(candidate_pin) and _pin(environment_pin)
            and candidate_pin == environment_pin == _digest(plan_raw),
            "launch plan dependency digest differs")
    return {"scope": "pure_parent_plan_binding", "plan_sha256": candidate_pin,
            "authorizes_launch": False, "dispatch_allowed": False}


def exact_invocation(consumer_argv, consumer_env, cwd, proposed, *, parse_command_line):
    """Use the reviewed consumer's exact plan, not hand-maintained argv/env.

    `parse_command_line` is an injected parser: its output is shape only in
    tests. The native caller must use the actual Windows CommandLineToArgvW,
    exact consumer host_optin, independently pinned executable/source/receipt
    and fresh operator event. No shell command is executed here.
    """
    require(type(consumer_argv) is tuple and 1 <= len(consumer_argv) <= 128
            and all(type(arg) is str and "\0" not in arg for arg in consumer_argv)
            and callable(parse_command_line), "exact consumer argv missing")
    _path(consumer_argv[0]);_path(cwd)
    env = _env(consumer_env)
    require(type(proposed) is dict and set(proposed) == {"executable", "argv", "cwd", "shell", "environment"}
            and proposed['executable'] == consumer_argv[0] and type(proposed['argv']) is tuple
            and proposed['argv'] == consumer_argv and proposed['cwd'] == cwd
            and proposed['shell'] is False and _env(proposed['environment']) == env,
            "parent envelope differs from reviewed consumer")
    # The PS5.1 ProcessStartInfo.Arguments suffix must be generated once from
    # the exact sequence; do not use Start-Process array joins.
    suffix = subprocess.list2cmdline(consumer_argv[1:])
    full = subprocess.list2cmdline(consumer_argv[:1]) + (" " + suffix if suffix else "")
    require(tuple(parse_command_line(full)) == consumer_argv, "Windows argv round-trip mismatch")
    return {"scope": "pure_parent_invocation_contract", "executable": consumer_argv[0],
            "arguments": suffix, "argv": consumer_argv, "cwd": cwd, "shell": False,
            "environment": env, "authorizes_launch": False, "dispatch_allowed": False}


def _pairs(items):
    row = {}
    for key, value in items:
        require(key not in row, "duplicate process pin field")
        row[key] = value
    return row


def _constant(_):
    raise ValueError("nonfinite process pin data")


def _identity(row):
    require(type(row) is dict and set(row) == {"id", "epoch", "birth", "path", "role"},
            "process pin schema")
    require(type(row["id"]) is int and 0 < row["id"] <= 0xffffffff
            and row["epoch"] == EPOCH and type(row["birth"]) is str
            and re.fullmatch(r"[1-9][0-9]{0,19}", row["birth"]) is not None
            and 0 < int(row["birth"]) < 2**64 and type(row["role"]) is str
            and re.fullmatch(r"[A-Za-z0-9_-]{1,48}", row["role"]) is not None,
            "invalid scalar process identity or birth epoch")
    _path(row["path"])
    return row["id"], row["epoch"], row["birth"], row["path"], row["role"]


def validate_pin_rows(rows, expected_count):
    """Strict flat scalar row shape, never flatten nested PS5.1 pipeline data."""
    require(type(expected_count) is int and 1 <= expected_count <= MAX_PIN_ROWS
            and type(rows) is list and len(rows) == expected_count,
            "flat process inventory cardinality mismatch")
    values = [_identity(row) for row in rows]
    require(len({v[0] for v in values}) == expected_count, "duplicate process PID")
    return tuple(values)


def exact_pin_inventory(raw, expected_sha, expected_count, observed_rows):
    """Compare a bounded exact JSON inventory with actual interpreter output.

    This is not a PowerShell runtime test: actual PS5.1 parsing must be checked
    before spending an owner event. Historical DateTime ticks must not be
    relabeled raw FILETIME; require a fresh exact epoch-tagged inventory.
    """
    require(type(raw) is bytes and 0 < len(raw) <= MAX_PIN_BYTES and _pin(expected_sha)
            and _digest(raw) == expected_sha, "process pin bytes changed")
    rows = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=_pairs, parse_constant=_constant)
    expected = validate_pin_rows(rows, expected_count)
    require(validate_pin_rows(observed_rows, expected_count) == expected,
            "interpreter changed process inventory shape or identity")
    return expected


def validate_shutdown_preflight(rows, observed):
    """Require exact *whole* approved set before closure; no mutation authority.

    Observations in test are caller-asserted only. A future adapter must derive
    each from the same retained process handle and current exact idle role.
    Unknown/changed rows are not absence and cannot be auto-exempted.
    """
    expected = validate_pin_rows(rows, len(rows) if type(rows) is list else 0)
    require(type(observed) is list and len(observed) == len(expected), "full shutdown census missing")
    seen = []
    for row in observed:
        require(type(row) is dict and set(row) == {"pin", "original_handle_retained",
                    "same_birth_image_role_verified", "idle_required", "idle_confirmed"},
                "shutdown observation schema")
        seen.append(_identity(row['pin']))
        require(row['original_handle_retained'] is True and row['same_birth_image_role_verified'] is True
                and type(row['idle_required']) is bool and type(row['idle_confirmed']) is bool
                and row['idle_required'] is row['pin']['role'].startswith('idle-')
                and (not row['idle_required'] or row['idle_confirmed']),
                "unknown retained identity or idle gate")
    require(len({v[0] for v in seen}) == len(expected) and set(seen) == set(expected),
            "changed/missing/unapproved shutdown identity")
    return {"scope": "caller_asserted_shutdown_preflight", "complete": True,
            "native_authenticated": False, "authorizes_close": False, "dispatch_allowed": False}


def closure_receipt(rows, events):
    """Summarize an exact observed prefix; partial/unknown never grants GO.

    No actual shutdown operation is performed. Confirmed outcomes require an
    original retained-handle exit observation, not a later process-name scan.
    """
    expected = validate_pin_rows(rows, len(rows) if type(rows) is list else 0)
    require(type(events) is list and len(events) <= len(expected), "shutdown receipt count")
    seen = set();closed = [];blocked = None
    for event in events:
        require(blocked is None and type(event) is dict
                and set(event) == {"pin", "state", "original_handle_exit_verified"},
                "event after terminal HOLD or malformed receipt")
        ident = _identity(event['pin'])
        require(ident == expected[len(seen)] and ident not in seen and type(event['original_handle_exit_verified']) is bool,
                "unknown/duplicate shutdown identity")
        seen.add(ident)
        state = event['state']
        if state in ("closed_confirmed", "natural_exit_confirmed"):
            require(event['original_handle_exit_verified'] is True, "exit not observed on original handle")
            closed.append(ident[0])
        else:
            require(state in ("identity_changed", "unknown", "expired", "active", "exit_unverified")
                    and event['original_handle_exit_verified'] is False, "unverified shutdown state")
            blocked = ident[0]
    return {"scope": "caller_asserted_shutdown_receipt", "closed_pids": closed,
            "blocked_pid": blocked, "unattempted_pids": [v[0] for v in expected if v not in seen],
            "complete": len(closed) == len(expected) and blocked is None,
            "native_authenticated": False, "authorizes_close": False,
            "authorizes_launch": False, "dispatch_allowed": False, "decision": "HOLD"}


# Strict R2 fixture readiness only. Never reinterpret its exclusivity contract
# as the safety requirements of every Studio task.
def _census_identity(value):
    return (type(value) is tuple and len(value) == 2
            and type(value[0]) is int and 0 < value[0] <= 0xffffffff
            and type(value[1]) is str and re.fullmatch(r"[1-9][0-9]{0,19}", value[1]) is not None
            and int(value[1]) < 2**64)


def _finite_nonnegative(value):
    return type(value) in (int, float) and 0 <= value <= 2**64 and math.isfinite(value)


def _fresh_readiness_sample(tick, now):
    return (_finite_nonnegative(tick) and _finite_nonnegative(now) and 0 <= now-tick < 1)


def _review_image(name, image):
    # Never include environment, command line, arbitrary exception content or
    # an unverified/mismatched path in user-visible readiness diagnostics.
    if type(image) is not str or len(image) > 32767 or any(ord(c) < 32 or ord(c) == 127 for c in image):
        return None
    try:
        path = _path(image)
    except (ValueError, TypeError):
        return None
    return image if path.name.casefold() == name.casefold() else None


def quiet_host_readiness(own, rows, images, *, census_tick, now, resources, resource_tick):
    """Project caller observations, never authority, never a process action.

    rows must be the exact already-reviewed R2 candidate census (not a caller
    allowlist), and images are separately retained-handle observations. A
    complete host inventory or native admission is NOT inferred from that
    heuristic. An identical later census and controller's full independent
    gates are still required. Unknown evidence is not absence or zero.
    """
    process_status = "UNKNOWN"
    blockers = []
    reasons = []
    count = None
    if (not _census_identity(own) or type(rows) is not dict or not 1 <= len(rows) <= MAX_PIN_ROWS
            or not all(_census_identity(key) and type(name) is str
                       and re.fullmatch(r"[A-Za-z0-9_. -]{1,128}", name) is not None
                       for key, name in rows.items())
            or len({key[0] for key in rows}) != len(rows)
            or own not in rows or not _fresh_readiness_sample(census_tick, now)
            or type(images) is not dict or set(images) != set(rows)-{own}):
        reasons.append("strict_candidate_census_unknown_or_stale")
    else:
        count = len(rows)
        for key in sorted(set(rows)-{own}):
            name = rows[key]
            path = _review_image(name, images[key])
            blockers.append({"pid": key[0], "birth_epoch": EPOCH, "birth_filetime": key[1],
                             "name": name, "image_path": path,
                             "image_status": "OBSERVED" if path is not None else "UNKNOWN"})
        process_status = "BLOCKED" if blockers else "CLEAR_AT_OBSERVATION"
        if blockers:
            reasons.append("strict_candidate_processes_present")
    # Exact current R2 resource requirements; no model, VRAM, admission or
    # missing capacity assumption. Values are labeled observed, not reserved.
    specs = {"used_mib": lambda x: x+1536 <= 13500,
             "available_mib": lambda x: x >= 1536,
             "commit_mib": lambda x: x >= 1536,
             "disk_free_bytes": lambda x: type(x) is int and x >= 2*1024**3}
    resource_report = {}
    current = (type(resources) is dict and set(resources) == set(specs)|{"display"}
               and _fresh_readiness_sample(resource_tick, now))
    for name, meets in specs.items():
        value = resources[name] if current else None
        valid = _finite_nonnegative(value) and (name != "disk_free_bytes" or type(value) is int)
        resource_report[name] = {"value": value if valid else None,
                                 "status": ("CLEAR_AT_OBSERVATION" if meets(value) else "BLOCKED") if valid else "UNKNOWN"}
    display = resources["display"] if current else None
    display_known = type(display) is str and display in ("internal", "external")
    resource_report["display"] = {"value": display if display_known else None,
                                  "status": "CLEAR_AT_OBSERVATION" if display_known else "UNKNOWN"}
    status_set = {v["status"] for v in resource_report.values()}
    if "BLOCKED" in status_set:
        reasons.append("strict_resource_capacity_insufficient")
    if "UNKNOWN" in status_set:
        reasons.append("strict_resource_observation_unknown_or_stale")
    statuses = status_set|{process_status}
    status = ("BLOCKED" if "BLOCKED" in statuses else "UNKNOWN" if "UNKNOWN" in statuses
              else "OBSERVED_CLEAR_NATIVE_RECHECK_REQUIRED")
    # Even a green report is a point-in-time prerequisite only, never GO.
    return {"scope": "R2_STRICT_MOUNT_ONLY_PREAPPROVAL_OBSERVATION", "preapproval_status": status,
            "decision": "HOLD", "process_status": process_status, "candidate_count": count,
            "observer_identity": {"pid": own[0], "birth_epoch": EPOCH, "birth_filetime": own[1]} if _census_identity(own) else None,
            "blockers": blockers, "resources": resource_report, "reason_codes": reasons,
            "census_age_ms": (now-census_tick)*1000 if _fresh_readiness_sample(census_tick, now) else None,
            "resource_age_ms": (now-resource_tick)*1000 if _fresh_readiness_sample(resource_tick, now) else None,
            "advisory_only": True, "native_authenticated": False,
            "jobs_complete": False, "inventory_verified": False, "resources_reserved": False,
            "authorizes_approval": False, "authorizes_close": False, "authorizes_launch": False,
            "authorizes_dispatch": False, "dispatch_allowed": False, "controller_rechecks_required": True}


def collect_quiet_observations(api, *, own, image_query, resource_query, clock):
    """Read-only injected observer seam; all adapter failures remain unknown.

    Recheck complete candidate membership after obtaining image paths; no PID
    reclassification, workload exemptions, closure or launch occurs. The
    adapter must obtain exact image identities through original query handles.
    """
    rows = images = tick = resources = resource_tick = None
    try:
        first, _ = api.census()
        if (type(first) is dict and 1 <= len(first) <= MAX_PIN_ROWS
                and all(_census_identity(key) for key in first)
                and len({key[0] for key in first}) == len(first) and own in first):
            observed = {}
            for key in first:
                if key != own:
                    try:
                        observed[key] = image_query(key)
                    except (OSError, ValueError, TypeError):
                        observed[key] = None
            second, tick = api.census()
            if type(second) is dict and second == first:
                rows, images = second, observed
    except (OSError, ValueError, TypeError):
        pass
    try:
        resources = resource_query()
        resource_tick = clock()
    except (OSError, ValueError, TypeError):
        pass
    return quiet_host_readiness(own, rows, images, census_tick=tick,
                                now=clock(), resources=resources, resource_tick=resource_tick)


def preapproval_prompt_advisory(report, *, observed_tick, now, closure_rehearsed,
                                owner_available, same_scope_pending):
    """Only advice for existing prompt producer; never create a prompt or grant.

    Caller must bind all observations and pending status to the same exact
    reviewed scope. No inference from user availability, a previous approval,
    process names, or an arbitrary older green snapshot.
    """
    status = "DO_NOT_ASK"
    if (type(report) is dict
            and report.get("scope") == "R2_STRICT_MOUNT_ONLY_PREAPPROVAL_OBSERVATION"
            and report.get("preapproval_status") == "OBSERVED_CLEAR_NATIVE_RECHECK_REQUIRED"
            and report.get("decision") == "HOLD"
            and report.get("authorizes_approval") is False
            and report.get("authorizes_launch") is False
            and report.get("dispatch_allowed") is False
            and _fresh_readiness_sample(observed_tick, now)
            and closure_rehearsed is True and owner_available is True):
        if same_scope_pending is True:
            status = "SUPPRESS_DUPLICATE"
        elif same_scope_pending is False:
            status = "READY_FOR_SEPARATE_PROMPT_REVIEW"
    return {"scope": "pure_preapproval_prompt_advisory", "status": status,
            "authorizes_approval": False, "authorizes_launch": False,
            "dispatch_allowed": False, "controller_rechecks_required": True}
