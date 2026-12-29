"""Offline PIR-04/05 candidate: quota and availability are separate evidence.

No network, secrets, database writes, reservations, or dispatch. Inputs are
caller-supplied observations, not trusted authorization. Evaluate one proposed
request at a time; shared pools are never summed across model IDs. The existing
Forge tier and data policy must be checked independently.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

MAX_AGE = timedelta(minutes=5)
Unit = Literal["requests", "tokens"]


@dataclass(frozen=True)
class PoolObservation:
    provider: str
    pool_id: str  # opaque non-secret account/pool label
    unit: Unit
    limit: int | None
    remaining: int | None
    observed_at: datetime
    reset_at: datetime | None


@dataclass(frozen=True)
class RouteObservation:
    provider: str
    model: str
    pool_id: str
    observed_at: datetime
    availability: Literal["ready", "degraded", "unknown"]
    cooldown_until: datetime | None
    exact_zero_cost: bool
    paid_fallback_disabled: bool
    data_scope_allowed: bool


@dataclass(frozen=True)
class Advice:
    reason: str
    candidate: bool = False
    # Deliberately never changes, even when candidate=True.
    dispatch_allowed: Literal[False] = False


def _utc(value: object) -> bool:
    return isinstance(value, datetime) and value.utcoffset() == timedelta(0)


def _fresh(observed: datetime, now: datetime) -> bool:
    return _utc(observed) and timedelta(0) <= now - observed <= MAX_AGE


def _count(value: object) -> bool:
    return type(value) is int and value >= 0


def advise(
    route: RouteObservation,
    pools: tuple[PoolObservation, ...],
    *,
    now: datetime,
    request_tokens_upper_bound: int | None,
) -> Advice:
    """Return bounded, non-authorizing advice for a single proposed request.

    Token bounds must include all input/output/reasoning overhead. Unknown
    reset, quota, availability or cost is HOLD. No synthetic evidence can
    be converted into live dispatch authority here.
    """
    if not _utc(now):
        return Advice("invalid_clock")
    if not route.provider or not route.model or not route.pool_id:
        return Advice("missing_identity")
    if not _fresh(route.observed_at, now):
        return Advice("stale_route")
    if route.cooldown_until is not None:
        if not _utc(route.cooldown_until):
            return Advice("invalid_cooldown")
        if route.cooldown_until > now:
            return Advice("cooldown")
    if route.availability != "ready":
        return Advice("route_not_ready")
    if (
        route.exact_zero_cost is not True
        or route.paid_fallback_disabled is not True
    ):
        return Advice("cost_not_proven")
    if route.data_scope_allowed is not True:
        return Advice("data_scope_not_proven")
    matches = [
        pool for pool in pools
        if (pool.provider, pool.pool_id) == (route.provider, route.pool_id)
    ]
    if len(matches) != 1:
        return Advice("missing_or_ambiguous_pool")
    pool = matches[0]
    if not _fresh(pool.observed_at, now):
        return Advice("stale_quota")
    if not _utc(pool.reset_at) or pool.reset_at <= now:
        return Advice("unknown_or_expired_window")
    if (
        not _count(pool.limit) or not _count(pool.remaining)
        or pool.remaining > pool.limit
    ):
        return Advice("unknown_or_invalid_quota")
    if pool.unit == "requests":
        required = 1
    elif pool.unit == "tokens":
        if not _count(request_tokens_upper_bound) or request_tokens_upper_bound == 0:
            return Advice("unknown_token_bound")
        required = request_tokens_upper_bound
    else:
        return Advice("unknown_quota_unit")
    if pool.remaining < required:
        return Advice("quota_insufficient")
    return Advice("candidate_only", candidate=True)


# Import only the five provider IDs with a defined v1 observation contract.
# Unknown IDs must be mapped deliberately rather than echoed to agents.
_SNAPSHOT_UNITS = {
    "openrouter": "requests/day",
    "vaaya": "tokens/day",
    "tokenharbor": "rolling allowance",
    "cohere": "calls/month",
    "alibaba": "text generation quota",
}
_SNAPSHOT_MAX_BYTES = 65536
_ATTEMPT_OUTCOMES = {"http_429", "length_no_visible_answer"}


def _unique_pairs(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise ValueError("nonfinite JSON")


def _historical_row(raw: dict, attempts: int, snapshot_fresh: bool) -> dict:
    """Fixed-output projection: do not copy any arbitrary strings or secrets."""
    provider = raw.get("id")
    if not isinstance(provider, str) or provider not in _SNAPSHOT_UNITS:
        raise ValueError("unknown provider")
    if raw.get("unit") != _SNAPSHOT_UNITS[provider] or raw.get("dispatch_allowed") is not False:
        raise ValueError("bad provider contract")
    limit, remaining = raw.get("limit"), raw.get("remaining")
    if limit is not None and not _count(limit):
        raise ValueError("invalid limit")
    if remaining is not None and (
        not _count(remaining) or limit is None or remaining > limit
    ):
        raise ValueError("invalid remaining")
    # Snapshot creation time is not the time of each provider's observation.
    # A reset description is not an authoritative timestamp.
    reason = "per_provider_timestamp_missing" if snapshot_fresh else "historical_snapshot"
    return {
        "provider": provider,
        "unit": _SNAPSHOT_UNITS[provider],
        "reported_limit": limit,
        "reported_remaining": remaining,
        "provider_observed_at": None,
        "reset_at": None,
        "failed_attempts": attempts,
        "reported_availability": (
            "degraded" if attempts or raw.get("availability") == "degraded" else "unknown"
        ),
        "status": "HOLD",
        "reason": reason,
        "dispatch_allowed": False,
    }


def project_snapshot(raw: bytes, *, now: datetime) -> dict:
    """Interpret v1 saved observations without creating trusted RouteObservations.

    The output is a compact historical status view. Unknown receipt fields are
    dropped, duplicate keys/IDs and malformed fields reject the whole receipt,
    and even a fresh snapshot cannot grant authorization.
    """
    import json

    result = {
        "schema_version": 1,
        "trust": "CALLER_SUPPLIED_UNVERIFIED",
        "status": "HOLD",
        "dispatch_allowed": False,
        "providers": [],
    }
    try:
        if not isinstance(raw, bytes) or len(raw) > _SNAPSHOT_MAX_BYTES or not _utc(now):
            raise ValueError("invalid receipt or clock")
        data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_pairs,
                          parse_constant=_reject_constant)
        if not isinstance(data, dict) or type(data.get("schema_version")) is not int:
            raise ValueError("invalid schema")
        if data["schema_version"] != 1:
            raise ValueError("unsupported schema")
        stamp = data.get("observed_at")
        if not isinstance(stamp, str) or len(stamp) > 40:
            raise ValueError("invalid snapshot timestamp")
        stamp = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        if not _utc(stamp) or stamp > now:
            raise ValueError("invalid snapshot timestamp")
        rows, attempts = data.get("providers"), data.get("attempts")
        if not isinstance(rows, list) or not 1 <= len(rows) <= len(_SNAPSHOT_UNITS):
            raise ValueError("invalid providers")
        if not isinstance(attempts, list) or len(attempts) > 128:
            raise ValueError("invalid attempts")

        seen: dict[str, dict] = {}
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError("invalid provider")
            view = _historical_row(row, 0, _fresh(stamp, now))
            identity = view["provider"]
            if identity in seen:
                raise ValueError("duplicate pool")
            seen[identity] = view
        for attempt in attempts:
            if not isinstance(attempt, dict):
                raise ValueError("invalid attempt")
            identity, outcome = attempt.get("provider"), attempt.get("outcome")
            if (
                not isinstance(identity, str) or identity not in seen
                or not isinstance(outcome, str) or outcome not in _ATTEMPT_OUTCOMES
            ):
                raise ValueError("invalid attempt")
            seen[identity]["failed_attempts"] += 1
            seen[identity]["reported_availability"] = "degraded"
        result.update(
            snapshot_observed_at=stamp.isoformat(),
            snapshot_fresh=_fresh(stamp, now),
            providers=list(seen.values()),
            receipt_valid=True,
        )
    except (ValueError, TypeError, RecursionError, OverflowError):
        # Never echo exception text: it can contain arbitrary receipt fields.
        result.update(receipt_valid=False, reason="invalid_snapshot")
    return result


def main() -> int:
    import argparse
    import json
    from datetime import timezone
    from pathlib import Path

    parser = argparse.ArgumentParser(description="Offline provider observation projection")
    parser.add_argument("snapshot", type=Path)
    args = parser.parse_args()
    try:
        with args.snapshot.open("rb") as stream:
            raw = stream.read(_SNAPSHOT_MAX_BYTES + 1)
    except OSError:
        raw = b""
    view = project_snapshot(raw, now=datetime.now(timezone.utc))
    print(json.dumps(view, separators=(",", ":"), allow_nan=False))
    return 0 if view["receipt_valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
