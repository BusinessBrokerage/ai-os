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
