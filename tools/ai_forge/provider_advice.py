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


def _free_eligibility(route: RouteObservation, now: datetime) -> Advice | None:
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
    return None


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
    eligibility = _free_eligibility(route, now)
    if eligibility is not None:
        return eligibility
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



# Native OpenCode metadata is not a request adapter or an account entitlement.
# Map only observed package names; a new package needs explicit review.
_CATALOG_PACKAGES = {
    "@opencode/ai/providers/openrouter": "openrouter",
    "@opencode/ai/providers/openai-compatible": "openai_compatible",
    "@opencode/ai/providers/alibaba/chat": "alibaba_chat",
    "@opencode/ai/providers/google/interactions": "google_interactions",
    "@opencode/ai/providers/openai/responses": "openai_responses",
    "@opencode/ai/providers/cohere": "cohere_native",
    "@opencode/ai/providers/groq": "groq",
    "@opencode/ai/providers/moonshot/chat": "moonshot_chat",
    "@opencode/ai/providers/cohere/chat": "cohere_chat",
    "@opencode/ai/providers/google": "google_native",
}
_CATALOG_MAX_BYTES = 2 * 1024 * 1024
_CATALOG_MAX_MODELS = 4096


def _catalog_id(value: object) -> bool:
    import re
    return isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9@~][A-Za-z0-9_.:/@+~-]{0,255}", value))


def _positive_count(value: object) -> bool:
    return _count(value) and value > 0


def _tri_bool(value: object) -> bool | None:
    return value if type(value) is bool else None


# Closed allowlist of public variant labels; never echo arbitrary catalog settings.
# Unsupported labels remain an explicit gap, not a silently supported default.
_VARIANT_LABELS = frozenset({"none", "minimal", "low", "medium", "high", "xhigh",
    "max", "default", "persistent", "thinking", "efficiency", "balance", "intelligence"})


def _variant_projection(row: dict) -> tuple[list[str] | None, int | None]:
    rows = row.get("variants")
    if type(rows) is not list or len(rows) > 32:
        return None, None
    ids = []
    unknown = 0
    for entry in rows:
        label = entry.get("id") if type(entry) is dict else None
        if type(label) is not str or label not in _VARIANT_LABELS:
            unknown += 1
        elif label in ids:
            return None, None  # duplicate catalog identity is ambiguous
        else:
            ids.append(label)
    return ids, unknown


# Documented public API shapes only; NOT proof of the OpenCode OAuth transport.
# The pilot deliberately does not implement mutable aliases, Fast, persistent
# reasoning, pro mode, or arbitrary OpenAI-compatible endpoints.
_EFFORT_CONTRACTS = {
    ("openai", "gpt-6.3-astra", "openai_responses"): frozenset(
        {"low", "medium", "high", "xhigh", "max"}),
    ("groq", "openai/gpt-oss-20b", "groq"): frozenset({"low", "medium", "high"}),
}


def project_catalog(raw: bytes, *, observed_at: datetime, now: datetime) -> dict:
    """Bounded native model.list projection, no network or credentials retained.

    The timestamp is caller supplied and cannot prove provider availability.
    Unknown capabilities remain null; an absent independent input ceiling is
    not a live token count. All output is advisory and never permits dispatch.
    """
    import json
    result = {
        "schema_version": 1, "trust": "CALLER_SUPPLIED_UNVERIFIED",
        "status": "HOLD", "dispatch_allowed": False, "models": [],
        "catalog_valid": False, "catalog_fresh": False,
    }
    try:
        if (not isinstance(raw, bytes) or len(raw) > _CATALOG_MAX_BYTES
                or not _utc(now) or not _utc(observed_at) or observed_at > now):
            raise ValueError("invalid catalog envelope")
        obj = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_pairs,
                         parse_constant=_reject_constant)
        rows = obj.get("data") if isinstance(obj, dict) else None
        if not isinstance(rows, list) or not 1 <= len(rows) <= _CATALOG_MAX_MODELS:
            raise ValueError("invalid catalog rows")
        seen = set()
        projected = []
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError("invalid row")
            provider, model = row.get("providerID"), row.get("id")
            if not _catalog_id(provider) or not _catalog_id(model):
                raise ValueError("invalid identity")
            key = (provider, model)
            if key in seen:
                raise ValueError("ambiguous identity")
            seen.add(key)
            caps = row.get("capabilities")
            limits = row.get("limit")
            compat = row.get("compatibility")
            if compat is None:
                compat = {}
            if not all(isinstance(v, dict) for v in (caps, limits, compat)):
                raise ValueError("invalid metadata")
            context, output, input_cap = (limits.get(k) for k in ("context", "output", "input"))
            if (not _positive_count(context) or not _positive_count(output)
                    or output > context or (input_cap is not None
                    and (not _positive_count(input_cap) or input_cap > context))):
                raise ValueError("invalid budget")
            package = row.get("package")
            if not isinstance(package, str):
                raise ValueError("invalid package")
            in_modes, out_modes = caps.get("input"), caps.get("output")
            if not isinstance(in_modes, list) or not isinstance(out_modes, list):
                raise ValueError("invalid modalities")
            # Do not echo arbitrary vendor settings, headers, descriptions or URLs.
            variants, unknown_variants = _variant_projection(row)
            projected.append({
                "provider": provider, "model": model,
                "adapter": _CATALOG_PACKAGES.get(package),
                "chat": row.get("type") == "chat",
                "mutable_alias": model.startswith("~"),
                "active": row.get("status") == "active" and row.get("enabled") is True,
                "context": context, "max_input": input_cap, "max_output": output,
                "text_input": "text" in in_modes, "text_output": "text" in out_modes,
                "tools": _tri_bool(caps.get("tools")),
                "temperature": _tri_bool(caps.get("temperature")),
                # The native inventory does not establish a structured-output contract.
                "structured_output": None,
                "catalog_variants": variants,
                "unknown_variant_count": unknown_variants,
                "reasoning_field": (
                    compat.get("reasoningField") if compat.get("reasoningField")
                    in ("reasoning_content", "reasoning_details") else None
                ),
                "max_tokens_field": (
                    compat.get("maxTokensField") if compat.get("maxTokensField")
                    in ("max_tokens", "max_completion_tokens") else None
                ),
                "dispatch_allowed": False,
            })
        result.update(
            catalog_valid=True, catalog_fresh=_fresh(observed_at, now),
            observed_at=observed_at.isoformat(), models=projected,
            provider_count=len({row["provider"] for row in projected}),
            model_count=len(projected),
        )
    except (ValueError, TypeError, RecursionError, OverflowError):
        result["reason"] = "invalid_catalog"
    return result


@dataclass(frozen=True)
class RequestRequirements:
    """Upper bounds include all message framing, tools and reasoning overhead."""
    input_tokens: int | None
    output_tokens: int | None
    tools: bool = False
    structured_output: bool = False
    temperature: bool = False
    effort: str | None = None


def advise_catalog_request(raw: bytes, *, observed_at: datetime, now: datetime,
                           provider: str, model: str, requirements: RequestRequirements) -> Advice:
    """Evaluate exact native catalog identity and capability hints, not wire or quota authority."""
    view = project_catalog(raw, observed_at=observed_at, now=now)
    return _catalog_advice(view, {(row["provider"], row["model"]): row for row in view["models"]},
                           provider, model, requirements)


def _catalog_advice(view: dict, index: dict, provider: str, model: str,
                    requirements: RequestRequirements) -> Advice:
    if not view["catalog_valid"]:
        return Advice("invalid_catalog")
    if not view["catalog_fresh"]:
        return Advice("stale_catalog")
    row = index.get((provider, model))
    if row is None:
        return Advice("unknown_model")
    if not (row["active"] and row["chat"] and row["adapter"]
            and row["text_input"] and row["text_output"]):
        return Advice("unsupported_or_inactive_model")
    if row["mutable_alias"]:
        return Advice("mutable_model_alias")
    for capability in ("tools", "structured_output", "temperature"):
        needed = getattr(requirements, capability)
        if type(needed) is not bool:
            return Advice("invalid_requirements")
        if needed and row[capability] is not True:
            return Advice("capability_not_proven")
    effort = requirements.effort
    if effort is not None:
        allowed = _EFFORT_CONTRACTS.get((provider, model, row["adapter"]), ())
        if (type(effort) is not str or effort not in allowed
                or effort not in (row["catalog_variants"] or ())):
            return Advice("effort_contract_unproven")
        if requirements.temperature:
            return Advice("effort_sampling_contract_unproven")
    inputs, outputs = requirements.input_tokens, requirements.output_tokens
    if not _positive_count(inputs) or not _positive_count(outputs):
        return Advice("unknown_token_bound")
    if (outputs > row["max_output"] or inputs + outputs > row["context"]
            or (row["max_input"] is not None and inputs > row["max_input"])):
        return Advice("context_budget_exceeded")
    # Same non-authorizing Advice contract; callers must separately check quota,
    # cost, privacy, local admission and actual protocol/inference verification.
    return Advice("catalog_candidate_only", candidate=True)



@dataclass(frozen=True)
class EffortFixture:
    """Closed synthetic public protocol preview; never OAuth/account authority."""
    provider: str
    model: str
    effort: str
    output_bound: int
    body: bytes
    body_sha256: str
    dispatch_allowed: Literal[False] = False


def prepare_effort_fixture(raw: bytes, *, observed_at: datetime, now: datetime,
                           provider: str, model: str, effort: str,
                           output_bound: int = 128) -> EffortFixture | None:
    import hashlib
    import json
    # Deliberately bounded synthetic challenge, no private prompts or HTTP.
    if type(effort) is not str or type(output_bound) is not int or not 1 <= output_bound <= 512:
        return None
    if type(provider) is not str or type(model) is not str:
        return None
    req = RequestRequirements(128, output_bound, effort=effort)
    if not advise_catalog_request(raw, observed_at=observed_at, now=now,
                                 provider=provider, model=model, requirements=req).candidate:
        return None
    if provider == "openai":
        payload = {"model": model, "input": "Reply with exactly OK.",
                   "reasoning": {"effort": effort}, "max_output_tokens": output_bound}
    elif provider == "groq":
        payload = {"model": model, "messages": [{"role": "user", "content": "Reply with exactly OK."}],
                   "reasoning_effort": effort, "max_completion_tokens": output_bound,
                   "include_reasoning": False}
    else:
        return None
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("ascii")
    return EffortFixture(provider, model, effort, output_bound, body, hashlib.sha256(body).hexdigest())


def inspect_effort_fixture(fixture: EffortFixture, *, request_sha256: str,
                           response: bytes) -> dict:
    """Project an untrusted synthetic receipt; never assert actual inference.

    attribution_valid indicates only a matching synthetic metadata record,
    never a verified provider, account, model inference, or effective effort.
    """
    import hashlib
    import json
    result = {"status": "HOLD", "dispatch_allowed": False, "trust": "FIXTURE_ONLY",
              "requested_effort": None, "service_reported_effort": None,
              "effective_effort": None, "attribution_valid": False, "reasoning_tokens": None,
              "reason": "request_binding_unproven"}
    if (type(fixture) is not EffortFixture or fixture.dispatch_allowed is not False
            or type(fixture.body) is not bytes or not 1 <= len(fixture.body) <= 4096
            or hashlib.sha256(fixture.body).hexdigest() != fixture.body_sha256
            or request_sha256 != fixture.body_sha256):
        return result
    # Revalidate typed preview against the exact closed body; caller-created
    # dataclasses are not proof that the compiler was invoked.
    try:
        body = json.loads(fixture.body.decode("ascii"), object_pairs_hook=_unique_pairs,
                          parse_constant=_reject_constant)
        if fixture.provider == "openai":
            key = "reasoning"
            expected = {"model": "gpt-6.3-astra", "input": "Reply with exactly OK.",
                        key: {"effort": fixture.effort}, "max_output_tokens": fixture.output_bound}
            adapter = "openai_responses"
        elif fixture.provider == "groq":
            expected = {"model": "openai/gpt-oss-20b", "messages": [{"role": "user", "content": "Reply with exactly OK."}],
                        "reasoning_effort": fixture.effort, "max_completion_tokens": fixture.output_bound,
                        "include_reasoning": False}
            adapter = "groq"
        else:
            return result
        allowed = _EFFORT_CONTRACTS.get((fixture.provider, fixture.model, adapter), ())
        if (type(fixture.effort) is not str or fixture.effort not in allowed
                or type(fixture.output_bound) is not int or not 1 <= fixture.output_bound <= 512
                or expected["model"] != fixture.model or body != expected
                or fixture.body != json.dumps(expected, sort_keys=True, separators=(",", ":")).encode("ascii")):
            return result
        result["requested_effort"] = fixture.effort
        result["reason"] = "malformed_response"
        if type(response) is not bytes or not 1 <= len(response) <= 65536:
            return result
        data = json.loads(response.decode("utf-8"), object_pairs_hook=_unique_pairs,
                          parse_constant=_reject_constant)
        if type(data) is not dict:
            return result
        if data.get("model") != fixture.model:
            result["reason"] = "response_model_mismatch"
            return result
        usage = data.get("usage")
        if type(usage) is not dict:
            return result
        if fixture.provider == "openai":
            if data.get("status") != "completed":
                result["reason"] = "incomplete_response"
                return result
            i, o, t = (usage.get(k) for k in ("input_tokens", "output_tokens", "total_tokens"))
            detail = usage.get("output_tokens_details")
            reported = data.get("reasoning")
            reported = reported.get("effort") if type(reported) is dict else None
        else:
            choices = data.get("choices")
            if (type(choices) is not list or len(choices) != 1 or type(choices[0]) is not dict
                    or choices[0].get("finish_reason") != "stop"):
                result["reason"] = "incomplete_response"
                return result
            i, o, t = (usage.get(k) for k in ("prompt_tokens", "completion_tokens", "total_tokens"))
            detail = usage.get("completion_tokens_details")
            reported = None  # public Chat API does not document an effort echo
        if (not all(type(v) is int and v >= 0 for v in (i, o, t)) or not i or not o
                or i > 128 or o > fixture.output_bound or i + o != t):
            result["reason"] = "usage_bound_unproven"
            return result
        if detail is not None:
            n = detail.get("reasoning_tokens") if type(detail) is dict else None
            if type(n) is not int or not 0 <= n <= o:
                result["reason"] = "usage_bound_unproven"
                return result
            result["reasoning_tokens"] = n
        if type(reported) is not str or reported not in allowed:
            result["reason"] = "reported_effort_unknown"
        elif reported != fixture.effort:
            result.update(service_reported_effort=reported, reason="reported_effort_mismatch")
        else:
            result.update(service_reported_effort=reported, attribution_valid=True,
                          reason="fixture_reported_effort_matches")
        return result
    except (ValueError, TypeError, RecursionError, OverflowError):
        return result


# Distinct windows are conjunctive limits, not additive capacity. Pool IDs are
# opaque scope identifiers mapped by the provider contract, not model aliases.
_QUOTA_AXES = frozenset({"rpm", "rpd", "requests_month", "tpm", "tpd", "tokens_month",
                         "requests_rolling", "tokens_rolling"})
_REQUEST_AXES = frozenset({"rpm", "rpd", "requests_month", "requests_rolling"})
_MINUTE_AXES = frozenset({"rpm", "tpm"})
_DAILY_AXES = frozenset({"rpd", "tpd"})
# Reviewed Groq text-model contracts expose four base quota axes. These are
# a minimum coverage gate for only the specific observed model IDs, not quota
# values, current entitlements, or evidence of which scope owns a window. Extra
# split input/output quotas use unsupported units and must remain HOLD.
_GROQ_TEXT_MODELS = frozenset({"openai/gpt-oss-20b", "openai/gpt-oss-120b", "qwen/qwen3.8-27b"})
_GROQ_TEXT_MIN_AXES = frozenset({"rpm", "rpd", "tpm", "tpd"})


@dataclass(frozen=True)
class QuotaKey:
    provider: str
    pool_id: str
    axis: str


@dataclass(frozen=True)
class QuotaWindow:
    key: QuotaKey
    limit: int | None
    remaining: int | None
    observed_at: datetime
    reset_at: datetime | None


@dataclass(frozen=True)
class FreeRouteContract:
    route: RouteObservation
    required_windows: tuple[QuotaKey, ...]
    coverage_complete: bool  # caller assertion, not an authenticated entitlement
    policy_eligible: bool  # existing Forge tier/data rules must be evaluated first


@dataclass(frozen=True)
class LocalRouteHint:
    provider: str
    model: str
    observed_at: datetime
    policy_eligible: bool
    data_scope_allowed: bool
    resident_ready: bool
    resource_preview_fits: bool


@dataclass(frozen=True)
class Proposal:
    kind: Literal["free", "local", "hold"]
    provider: str | None
    model: str | None
    reason: str
    # Every proposal remains advisory, including a simulated free debit.
    dispatch_allowed: Literal[False] = False


def _valid_key(key: object) -> bool:
    return (isinstance(key, QuotaKey) and _catalog_id(key.provider)
            and _catalog_id(key.pool_id) and isinstance(key.axis, str)
            and key.axis in _QUOTA_AXES)


def _quota_window_index(windows: tuple[QuotaWindow, ...]) -> dict | None:
    if not isinstance(windows, tuple) or len(windows) > 1024:
        return None
    index = {}
    for window in windows:
        if (not isinstance(window, QuotaWindow) or not _valid_key(window.key)
                or window.key in index):
            return None
        index[window.key] = window
    return index


def _multi_quota(contract: FreeRouteContract, index: dict, consumed: dict,
                 now: datetime, requirements: RequestRequirements) -> tuple[Advice, dict]:
    if contract.policy_eligible is not True:
        return Advice("tier_policy_not_proven"), {}
    route = contract.route
    if (not isinstance(route, RouteObservation)
            or not all(_catalog_id(v) for v in (route.provider, route.model, route.pool_id))
            or route.provider in ("lmstudio", "ollama")):
        return Advice("invalid_free_identity"), {}
    failed = _free_eligibility(route, now)
    if failed is not None:
        return failed, {}
    keys = contract.required_windows
    if (contract.coverage_complete is not True or not isinstance(keys, tuple)
            or not 1 <= len(keys) <= 16 or not all(_valid_key(key) for key in keys)
            or len(set(keys)) != len(keys)
            or any(key.provider != route.provider for key in keys)
            or not any(key.pool_id == route.pool_id for key in keys)):
        return Advice("quota_coverage_not_proven"), {}
    # Groq's normal headers cover only RPD and TPM. A claimed complete
    # contract built from only those observations cannot qualify two lanes.
    if route.provider == "groq" and (
            route.model not in _GROQ_TEXT_MODELS
            or not _GROQ_TEXT_MIN_AXES.issubset({key.axis for key in keys})):
        return Advice("quota_coverage_not_proven"), {}
    # The reviewed OpenRouter free request contract requires both minute
    # and daily request windows. A daily account counter alone cannot prove
    # a free lane is available; scope, freshness and values remain separate.
    if route.provider == "openrouter" and not {"rpm", "rpd"}.issubset({key.axis for key in keys}):
        return Advice("quota_coverage_not_proven"), {}
    bound_scopes = {(key.provider, key.pool_id) for key in keys}
    if any((key.provider, key.pool_id) in bound_scopes and key not in keys for key in index):
        return Advice("quota_coverage_not_proven"), {}
    # Never infer a provider's applicable quota axes from another provider.
    # Unsupported units (e.g. neurons or variable billing credits) HOLD until
    # an independently validated unit-specific consumption contract exists.
    if not (_positive_count(requirements.input_tokens) and _positive_count(requirements.output_tokens)):
        return Advice("unknown_token_bound"), {}
    token_bound = requirements.input_tokens + requirements.output_tokens
    debits = {}
    for key in keys:
        window = index.get(key)
        if window is None:
            return Advice("missing_quota_window"), {}
        age_limit = timedelta(seconds=15) if key.axis in _MINUTE_AXES else MAX_AGE
        if not _utc(window.observed_at) or not timedelta(0) <= now - window.observed_at <= age_limit:
            return Advice("stale_quota_window"), {}
        if (not _utc(window.reset_at) or window.reset_at <= now
                or (key.axis in _MINUTE_AXES and window.reset_at - window.observed_at > timedelta(minutes=1))
                or (key.axis in _DAILY_AXES and window.reset_at - window.observed_at > timedelta(days=1))):
            return Advice("unknown_or_expired_window"), {}
        if (not _count(window.limit) or not _count(window.remaining)
                or window.remaining > window.limit):
            return Advice("unknown_or_invalid_quota"), {}
        required = 1 if key.axis in _REQUEST_AXES else token_bound
        if window.remaining - consumed.get(key, 0) < required:
            return Advice("quota_insufficient"), {}
        debits[key] = required
    return Advice("multi_quota_candidate_only", candidate=True), debits


def advise_multi_quota(contract: FreeRouteContract, windows: tuple[QuotaWindow, ...], *,
                       now: datetime, requirements: RequestRequirements) -> Advice:
    """Independent multi-window check; no reservation or network request."""
    if not isinstance(contract, FreeRouteContract) or not isinstance(requirements, RequestRequirements):
        return Advice("invalid_requirements")
    index = _quota_window_index(windows)
    if index is None:
        return Advice("invalid_quota_inventory")
    return _multi_quota(contract, index, {}, now, requirements)[0]


def _local_proposal(view: dict, catalog: dict, local: tuple[LocalRouteHint, ...],
                    req: RequestRequirements, now: datetime) -> Proposal | None:
    for hint in local:
        # Local hints must refer to exact native local model metadata;
        # a preview is advisory and never a trusted reservation.
        if (hint.provider not in ("lmstudio", "ollama") or not _catalog_id(hint.model)
                or not _fresh(hint.observed_at, now)
                or not all(v is True for v in (hint.policy_eligible, hint.data_scope_allowed,
                                               hint.resident_ready, hint.resource_preview_fits))):
            continue
        if _catalog_advice(view, catalog, hint.provider, hint.model, req).candidate:
            return Proposal("local", hint.provider, hint.model, "resource_preview_only")
    return None


def _free_proposal(view: dict, catalog: dict, free: tuple[FreeRouteContract, ...],
                   index: dict, consumed: dict, now: datetime,
                   req: RequestRequirements) -> Proposal | None:
    for contract in free:
        route = contract.route
        quota, debits = _multi_quota(contract, index, consumed, now, req)
        if not quota.candidate:
            continue
        if not _catalog_advice(view, catalog, route.provider, route.model, req).candidate:
            continue
        for key, debit in debits.items():
            consumed[key] = consumed.get(key, 0) + debit
        return Proposal("free", route.provider, route.model, "simulated_quota_candidate_only")
    return None


def _plan_free_or_local(raw: bytes, *, observed_at: datetime, now: datetime,
                        free: tuple[FreeRouteContract, ...], local: tuple[LocalRouteHint, ...],
                        windows: tuple[QuotaWindow, ...], requests: tuple[RequestRequirements, ...],
                        local_first: bool) -> tuple[Proposal, ...]:
    if (not isinstance(requests, tuple) or not 1 <= len(requests) <= 64
            or not isinstance(free, tuple) or len(free) > 128
            or not isinstance(local, tuple) or len(local) > 32
            or not all(isinstance(req, RequestRequirements) for req in requests)
            or not all(isinstance(c, FreeRouteContract) for c in free)
            or not all(isinstance(c, LocalRouteHint) for c in local)):
        return (Proposal("hold", None, None, "invalid_plan"),)
    def hold(reason: str) -> tuple[Proposal, ...]:
        return tuple(Proposal("hold", None, None, reason) for _ in requests)
    if not _utc(now):
        return hold("invalid_clock")
    index = _quota_window_index(windows)
    if index is None:
        return hold("invalid_quota_inventory")
    view = project_catalog(raw, observed_at=observed_at, now=now)
    catalog = {(row["provider"], row["model"]): row for row in view["models"]}
    consumed = {}
    result = []
    for req in requests:
        if local_first:
            chosen = _local_proposal(view, catalog, local, req, now)
            if chosen is None:
                chosen = _free_proposal(view, catalog, free, index, consumed, now, req)
        else:
            chosen = _free_proposal(view, catalog, free, index, consumed, now, req)
            if chosen is None:
                chosen = _local_proposal(view, catalog, local, req, now)
        result.append(chosen or Proposal("hold", None, None, "no_free_or_local_candidate_paid_review_required"))
    return tuple(result)


def plan_free_first(raw: bytes, *, observed_at: datetime, now: datetime,
                    free: tuple[FreeRouteContract, ...], local: tuple[LocalRouteHint, ...],
                    windows: tuple[QuotaWindow, ...], requests: tuple[RequestRequirements, ...]) -> tuple[Proposal, ...]:
    """Simulate a bounded ordered batch; shared quota is debited once per choice.

    Serial scenario only; caller order within a tier is preserved. Eligible
    zero-cost hosted routes are tried before local candidates. Existing Forge
    policy comes first. No actual account is debited, no local resource is
    reserved, and paid routes always require separate review. Proposals are not
    safe for live dispatch.
    """
    return _plan_free_or_local(raw, observed_at=observed_at, now=now, free=free, local=local,
                               windows=windows, requests=requests, local_first=False)


def plan_local_first(raw: bytes, *, observed_at: datetime, now: datetime,
                     free: tuple[FreeRouteContract, ...], local: tuple[LocalRouteHint, ...],
                     windows: tuple[QuotaWindow, ...], requests: tuple[RequestRequirements, ...]) -> tuple[Proposal, ...]:
    """Prefer eligible resident local candidates, then zero-cost hosted routes.

    Applies the v3.0 local-first tier order for bounded work while retaining
    eligible zero-cost hosted review. Shares all catalog, freshness, privacy,
    shared-quota, and no-paid-fallback checks with plan_free_first. Local
    candidates do not consume simulated hosted quota and never reserve RAM/VRAM
    or grant dispatch authority.
    """
    return _plan_free_or_local(raw, observed_at=observed_at, now=now, free=free, local=local,
                               windows=windows, requests=requests, local_first=True)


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
