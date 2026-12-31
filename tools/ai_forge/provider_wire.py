"""Closed OpenRouter wire fixture. No HTTP client, credentials, or live authority.

One catalog identity and one synthetic text challenge; all metadata/receipts
are caller-supplied fixture evidence. Even a matching response never enables
a provider, grants egress, or proves a live endpoint enforces pricing.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
import json
import math

from .provider_advice import (
    FreeRouteContract, QuotaWindow, RequestRequirements,
    advise_catalog_request, advise_multi_quota, plan_free_first, _fresh, _utc,
    _unique_pairs, _reject_constant,
)

MODEL = "google/gemma-4-31b-it:free"
ENDPOINT_SLUG = "google-ai-studio"  # public metadata tag; not a live inference receipt
RESPONSE_PROVIDER = "Google AI Studio"  # candidate display name; response identity still unverified
URL = "https://openrouter.ai/api/v1/chat/completions"
PROMPT = "Reply with exactly OK."
MAX_OUTPUT = 8
INPUT_BOUND = 128  # synthetic fixture bound, not a measured live tokenizer result
MAX_BODY = 65536
# Additional dimensions are checked as evidence, not sent as undocumented caps.
_PRICE_AXES = frozenset({
    "prompt", "completion", "request", "image", "internal_reasoning",
    "input_cache_read", "input_cache_write", "web_search",
})
_CAPS = ("prompt", "completion", "request", "image")
_REQUIRED_AXES = frozenset({"rpm", "rpd"})


@dataclass(frozen=True)
class EndpointFixture:
    model: str
    endpoint_slug: str
    response_provider: str
    observed_at: datetime
    price_axes: dict
    conditional_pricing_absent: bool
    addons_disabled: bool
    max_tokens_supported: bool


@dataclass(frozen=True)
class WirePreview:
    reason: str
    body: bytes | None = None
    status: str = "HOLD"
    dispatch_allowed: bool = False


def _body() -> bytes:
    return json.dumps({
        "model": MODEL, "messages": [{"role": "user", "content": PROMPT}],
        "max_tokens": MAX_OUTPUT, "stream": False,
        "provider": {
            "only": [ENDPOINT_SLUG], "order": [ENDPOINT_SLUG],
            "allow_fallbacks": False, "require_parameters": True,
            "data_collection": "deny", "zdr": True,
            "max_price": {key: 0 for key in _CAPS},
        },
    }, separators=(",", ":"), sort_keys=True).encode("ascii")


def prepare_fixture(catalog: bytes, *, catalog_at: datetime, now: datetime,
                    endpoint: EndpointFixture, contract: FreeRouteContract,
                    windows: tuple[QuotaWindow, ...]) -> WirePreview:
    """Compile only a closed synthetic request, after all fixture checks."""
    if not _utc(now) or not isinstance(endpoint, EndpointFixture):
        return WirePreview("invalid_fixture")
    if (endpoint.model, endpoint.endpoint_slug, endpoint.response_provider) != (
            MODEL, ENDPOINT_SLUG, RESPONSE_PROVIDER):
        return WirePreview("endpoint_identity_unproven")
    if not _fresh(endpoint.observed_at, now):
        return WirePreview("stale_endpoint")
    prices = endpoint.price_axes
    if (type(prices) is not dict or set(prices) != _PRICE_AXES
            or any(type(v) is not str or v != "0" for v in prices.values())
            or endpoint.conditional_pricing_absent is not True
            or endpoint.addons_disabled is not True):
        return WirePreview("endpoint_zero_cost_unproven")
    if endpoint.max_tokens_supported is not True:
        return WirePreview("output_cap_unproven")
    req = RequestRequirements(INPUT_BOUND, MAX_OUTPUT)
    catalog_advice = advise_catalog_request(catalog, observed_at=catalog_at, now=now,
                                            provider="openrouter", model=MODEL, requirements=req)
    if not catalog_advice.candidate:
        return WirePreview(catalog_advice.reason)
    if not isinstance(contract, FreeRouteContract):
        return WirePreview("quota_contract_invalid")
    if (getattr(contract.route, "provider", None), getattr(contract.route, "model", None)) != (
            "openrouter", MODEL):
        return WirePreview("quota_identity_mismatch")
    quota = advise_multi_quota(contract, windows, now=now, requirements=req)
    if not quota.candidate:
        return WirePreview(quota.reason)
    if not _REQUIRED_AXES.issubset({key.axis for key in contract.required_windows}):
        return WirePreview("missing_free_request_axes")
    return WirePreview("fixture_candidate_only", _body())


def validate_fixture_request(preview: WirePreview, *, method: str, url: str, body: bytes) -> bool:
    """Only exact compiled bytes, verb and origin/path; no network operation."""
    return (isinstance(preview, WirePreview) and preview.reason == "fixture_candidate_only"
            and preview.status == "HOLD" and preview.dispatch_allowed is False
            and type(body) is bytes and body == preview.body == _body()
            and method == "POST" and url == URL)


def prepare_two_fixtures(catalog: bytes, *, catalog_at: datetime, now: datetime,
                         endpoint: EndpointFixture, contract: FreeRouteContract,
                         windows: tuple[QuotaWindow, ...]) -> tuple[WirePreview, WirePreview]:
    """Closed two-request quota simulation. No HTTP, reservation or dispatch.

    The identical synthetic bodies have no worker identity or task association.
    Never prepare two independent previews against the same available quota.
    """
    single = prepare_fixture(catalog, catalog_at=catalog_at, now=now,
                             endpoint=endpoint, contract=contract, windows=windows)
    if single.body is None:
        return single, single
    requirement = RequestRequirements(INPUT_BOUND, MAX_OUTPUT)
    proposals = plan_free_first(catalog, observed_at=catalog_at, now=now,
                                free=(contract,), local=(), windows=windows,
                                requests=(requirement, requirement))
    if len(proposals) != 2:
        return (WirePreview("invalid_batch_proposal"),) * 2
    result = tuple(single if (row.kind, row.provider, row.model) == ("free", "openrouter", MODEL)
                   else WirePreview("batch_quota_or_identity_unproven") for row in proposals)
    return result[0], result[1]


def _count(v: object) -> bool:
    return type(v) is int and 0 <= v <= 2**53 - 1


def _usage(data: dict, result: dict) -> str | None:
    usage = data.get("usage")
    if not isinstance(usage, dict):
        return "usage_missing"
    for field in ("prompt_tokens", "completion_tokens", "total_tokens"):
        if _count(usage.get(field)):
            result[field] = usage[field]
    cost = usage.get("cost")
    if type(cost) in (int, Decimal) and Decimal(cost).is_finite() and 0 <= cost <= 10**9:
        result["cost_credits"] = ("0" if cost == 0 else str(cost)) if len(str(cost)) <= 64 else None
    if result["cost_credits"] is None:
        return "cost_unknown"
    if cost != 0:
        return "nonzero_cost"
    p, c, t = (result[k] for k in ("prompt_tokens", "completion_tokens", "total_tokens"))
    if None in (p, c, t) or not p or not c or p+c != t:
        return "usage_invalid"
    if p > INPUT_BOUND or c > MAX_OUTPUT:
        return "token_bound_exceeded"
    return None


def inspect_fixture_response(preview: WirePreview, *, request_url: str,
                             request_body: bytes, status: int, response_url: str,
                             raw: bytes, latency_s: float | None = None) -> dict:
    """Project untrusted synthetic receipts; preserve unknowns, never raw text."""
    result = {
        "trust": "FIXTURE_ONLY", "status": "HOLD", "dispatch_allowed": False,
        "fixture_pass": False, "reason": "request_contract_rejected",
        "requested_model": MODEL, "observed_model": None, "observed_provider": None,
        "http_status": None, "finish_reason": None, "prompt_tokens": None,
        "completion_tokens": None, "total_tokens": None, "cost_credits": None,
        "latency_s": None,
    }
    if not validate_fixture_request(preview, method="POST", url=request_url, body=request_body):
        return result
    if (type(latency_s) in (int, float) and 0 <= latency_s <= 3600 and math.isfinite(latency_s)):
        result["latency_s"] = latency_s
    if type(status) is not int or not 100 <= status <= 599:
        result["reason"] = "invalid_http_status"
        return result
    result["http_status"] = status
    if response_url != URL or 300 <= status < 400:
        result["reason"] = "redirect_or_endpoint_mismatch"
        return result
    if status != 200:
        result["reason"] = {401: "authentication_rejected", 402: "payment_required",
                            403: "permission_rejected", 429: "rate_limited"}.get(status, "http_rejected")
        return result
    result["reason"] = "malformed_response"
    try:
        if type(raw) is not bytes or len(raw) > MAX_BODY:
            return result
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs,
                          parse_constant=_reject_constant, parse_float=Decimal)
        if not isinstance(data, dict):
            return result
        if data.get("model") == MODEL:
            result["observed_model"] = MODEL
        if data.get("provider") == RESPONSE_PROVIDER:
            result["observed_provider"] = RESPONSE_PROVIDER
        usage_failure = _usage(data, result)
        if usage_failure == "nonzero_cost":
            result["reason"] = usage_failure
        elif "error" in data:
            result["reason"] = "provider_error"
        elif not result["observed_model"] or not result["observed_provider"]:
            result["reason"] = "response_identity_mismatch"
        else:
            choices = data.get("choices")
            if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
                return result
            choice = choices[0]
            if type(choice.get("index")) is not int or choice["index"] != 0:
                return result
            finish = choice.get("finish_reason")
            if finish in ("stop", "length", "tool_calls", "content_filter", "error"):
                result["finish_reason"] = finish
            message = choice.get("message")
            if finish != "stop":
                result["reason"] = "incomplete_or_unsupported_finish"
            elif (not isinstance(message, dict) or message.get("role") != "assistant"
                  or any(k in message for k in ("tool_calls", "function_call", "audio", "images"))
                  or "error" in choice):
                result["reason"] = "unsupported_message"
            elif message.get("content") != "OK":
                result["reason"] = "synthetic_answer_mismatch"
            elif usage_failure:
                result["reason"] = usage_failure
            else:
                result.update(fixture_pass=True, reason="fixture_response_valid")
    except (ValueError, TypeError, ArithmeticError, RecursionError, OverflowError):
        pass
    return result


ENDPOINT_METADATA_URL = "https://openrouter.ai/api/v1/models/" + MODEL + "/endpoints"


def project_endpoint_metadata(raw: bytes, *, observed_at: datetime, now: datetime) -> dict:
    """Project exact public endpoint metadata without granting any authority.

    Unlisted pricing dimensions stay null. Public metadata cannot establish
    workspace plugins, BYOK, conditional price coverage, ZDR or quota.
    """
    result = {
        "trust": "OBSERVATIONAL_ONLY", "status": "HOLD", "dispatch_allowed": False,
        "source_url": ENDPOINT_METADATA_URL, "model": MODEL, "endpoint_slug": ENDPOINT_SLUG,
        "receipt_valid": False, "fresh": False, "observed_at": None,
        "reason": "malformed_endpoint_metadata", "endpoint_count": None,
        "reported_prices": {key: None for key in sorted(_PRICE_AXES)},
        "unknown_price_dimensions": None, "listed_prices_all_zero": None,
        "context_length": None, "max_prompt_tokens": None, "max_completion_tokens": None,
        "max_tokens_supported": None, "conditional_pricing_absent": None,
        "account_addons_disabled": None, "account_zdr_only": None,
        "quota_coverage_complete": False, "inference_response_identity_verified": False,
    }
    try:
        if not _utc(now) or not _utc(observed_at) or type(raw) is not bytes or len(raw)>MAX_BODY:
            return result
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs,
                          parse_constant=_reject_constant, parse_float=Decimal)
        root = data.get("data") if isinstance(data, dict) else None
        if not isinstance(root, dict) or root.get("id") != MODEL:
            result["reason"] = "metadata_model_mismatch"
            return result
        rows = root.get("endpoints")
        if not isinstance(rows, list) or len(rows) > 128 or not all(isinstance(row, dict) for row in rows):
            return result
        result["endpoint_count"] = len(rows)
        matches = [row for row in rows if row.get("tag") == ENDPOINT_SLUG]
        if len(matches) != 1 or matches[0].get("model_id") != MODEL or matches[0].get("provider_name") != RESPONSE_PROVIDER:
            result["reason"] = "endpoint_binding_missing_or_ambiguous"
            return result
        row = matches[0]
        pricing = row.get("pricing")
        if not isinstance(pricing, dict) or not {"prompt","completion"}.issubset(pricing):
            return result
        prices = {}
        for key in _PRICE_AXES:
            value = pricing.get(key)
            if value is None:
                prices[key] = None
                continue
            if type(value) is not str or len(value) > 64:
                return result
            number = Decimal(value)
            if not number.is_finite() or not 0 <= number <= 10**9:
                return result
            prices[key] = value
        params = row.get("supported_parameters")
        if params is not None and (not isinstance(params,list) or len(params)>128
                                   or not all(type(v) is str and len(v)<=128 for v in params)):
            return result
        limits = {}
        for key in ("context_length","max_prompt_tokens","max_completion_tokens"):
            value = row.get(key)
            if value is not None and (not _count(value) or value==0):
                return result
            limits[key] = value
        unknown = set(pricing) - _PRICE_AXES - {"discount"}
        listed_zero = all(Decimal(v)==0 for v in prices.values() if v is not None)
        fresh = _fresh(observed_at, now)
        reason = "incomplete_endpoint_and_account_evidence"
        if not fresh:
            reason = "stale_endpoint_metadata"
        elif not listed_zero:
            reason = "nonzero_listed_price"
        elif unknown:
            reason = "unmapped_price_dimensions"
        result.update(limits, receipt_valid=True, fresh=fresh, reason=reason,
                      observed_at=observed_at.isoformat(), reported_prices=prices,
                      unknown_price_dimensions=len(unknown), listed_prices_all_zero=listed_zero if not unknown else None,
                      max_tokens_supported=("max_tokens" in params) if params is not None else None)
    except (ValueError, TypeError, ArithmeticError, RecursionError, OverflowError):
        pass
    return result


def project_cloud_preflight(*, catalog: bytes, catalog_at: datetime,
                            endpoint: bytes, endpoint_at: datetime,
                            account_provider: str, account: bytes,
                            account_at: datetime, now: datetime) -> dict:
    """Join existing raw observations for the one pinned candidate, never admit.

    Reparse the raw, bounded evidence at a common observation time rather than
    accepting caller-computed freshness or eligibility flags. No existing
    collector binds the observed account to the credential/workspace, live
    quota pools, or account-level privacy/cost controls. Keep those unknown.
    """
    from .provider_advice import project_catalog, _catalog_advice
    from .provider_quota import project_account

    missing = {
        "account_addons_disabled", "account_credential_scope", "account_privacy",
        "conditional_pricing_absent", "free_entitlement", "quota_pool_binding",
        "quota_rpm_remaining", "quota_rpm_reset", "quota_rpd_reset",
        "trusted_admission", "verified_egress", "probe_authorization",
    }
    view = project_catalog(catalog, observed_at=catalog_at, now=now)
    index = {(row["provider"], row["model"]): row for row in view["models"]}
    advice = _catalog_advice(view, index, "openrouter", MODEL,
                             RequestRequirements(INPUT_BOUND, MAX_OUTPUT))
    row = index.get(("openrouter", MODEL))
    catalog_ready = advice.candidate and row["adapter"] == "openrouter"
    if not catalog_ready:
        missing.add("catalog_exact_candidate")

    ep = project_endpoint_metadata(endpoint, observed_at=endpoint_at, now=now)
    endpoint_fresh = ep["receipt_valid"] and ep["fresh"]
    prices_proven = endpoint_fresh and ep["unknown_price_dimensions"] == 0 and all(
        ep["reported_prices"][axis] == "0" for axis in _PRICE_AXES)
    limits_proven = (endpoint_fresh and ep["max_tokens_supported"] is True
                     and ep["context_length"] is not None
                     and ep["context_length"] >= INPUT_BOUND + MAX_OUTPUT
                     and ep["max_prompt_tokens"] is not None
                     and ep["max_prompt_tokens"] >= INPUT_BOUND
                     and ep["max_completion_tokens"] is not None
                     and ep["max_completion_tokens"] >= MAX_OUTPUT)
    if not endpoint_fresh:
        missing.add("endpoint_exact_fresh")
    if not prices_proven:
        missing.add("endpoint_all_listed_prices_zero")
    if not limits_proven:
        missing.add("endpoint_request_limits")

    # The existing account projector has no authenticated scope/model binding.
    # Its daily counter is an observation only; it is not a trusted debit.
    acct = project_account("openrouter", account, observed_at=account_at, now=now) \
        if account_provider == "openrouter" else None
    account_fresh = acct is not None and acct["receipt_valid"] and acct["fresh"]
    daily_counter = bool(account_fresh and any(
        window["axis"] == "rpd" and window["remaining"] > 0 for window in acct["windows"]))
    if not account_fresh:
        missing.add("account_observation_fresh")
    if not daily_counter:
        missing.add("quota_rpd_positive_counter")

    return {
        "schema_version": 1, "trust": "OBSERVATIONAL_ONLY", "status": "HOLD",
        "dispatch_allowed": False, "coverage_complete": False,
        "provider": "openrouter", "model": MODEL, "endpoint_slug": ENDPOINT_SLUG,
        "catalog_exact_candidate": catalog_ready,
        "endpoint_exact_fresh": endpoint_fresh,
        "endpoint_all_listed_prices_zero": prices_proven,
        "endpoint_request_limits": limits_proven,
        "account_observation_fresh": account_fresh,
        "quota_rpd_positive_counter": daily_counter,
        "missing_prerequisites": sorted(missing),
    }


def present_cloud_registry(*, catalog_view: bytes, endpoint_view: bytes,
                           account_views: bytes, now: datetime) -> dict:
    """Present normalized historical registry receipts, never reconstruct raw evidence.

    Existing registry files deliberately omit raw responses and scope proofs.
    Recompute observation age, show only pinned identities, and retain every
    actual preflight blocker. A recent normalized row is still unverified.
    """
    from datetime import timezone
    def parse(raw, limit):
        if type(raw) is not bytes or not 0 < len(raw) <= limit:
            return None
        try:
            return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs,
                              parse_constant=_reject_constant)
        except (ValueError, TypeError, RecursionError, OverflowError):
            return None

    def observe(row, applicable):
        missing = {"status": "UNAVAILABLE_OR_INVALID", "observed_at": None}
        if (not applicable or not isinstance(row, dict) or row.get("status") != "HOLD"
                or row.get("dispatch_allowed") is not False or not _utc(now)):
            return missing
        try:
            stamp = row.get("observed_at")
            if type(stamp) is not str or len(stamp) > 40:
                return missing
            observed = datetime.fromisoformat(stamp)
            if observed.utcoffset() is None:
                return missing
            observed = observed.astimezone(timezone.utc)
            if observed > now:
                return missing
            return {"status": "RECENT_UNVERIFIED" if _fresh(observed, now) else "HISTORICAL_STALE",
                    "observed_at": observed.isoformat()}
        except (ValueError, OverflowError, TypeError):
            return missing

    catalog = parse(catalog_view, 2 * 1024 * 1024)
    models = catalog.get("models") if isinstance(catalog, dict) else None
    rows = ([row for row in models if isinstance(row, dict) and row.get("provider") == "openrouter"
             and row.get("model") == MODEL] if isinstance(models, list) and len(models) <= 4096 else [])
    catalog_ok = bool(isinstance(catalog, dict) and catalog.get("catalog_valid") is True
                      and type(catalog.get("schema_version")) is int and catalog["schema_version"] == 1
                      and catalog.get("trust") == "CALLER_SUPPLIED_UNVERIFIED" and len(rows) == 1
                      and rows[0].get("adapter") == "openrouter" and rows[0].get("active") is True
                      and rows[0].get("dispatch_allowed") is False)
    endpoint = parse(endpoint_view, MAX_BODY)
    endpoint_ok = bool(isinstance(endpoint, dict) and endpoint.get("receipt_valid") is True
                       and endpoint.get("trust") == "OBSERVATIONAL_ONLY"
                       and endpoint.get("model") == MODEL and endpoint.get("endpoint_slug") == ENDPOINT_SLUG
                       and endpoint.get("source_url") == ENDPOINT_METADATA_URL)
    accounts = parse(account_views, MAX_BODY)
    matches = ([row for row in accounts if isinstance(row, dict) and row.get("provider") == "openrouter"]
               if isinstance(accounts, list) and len(accounts) <= 32 else [])
    account = matches[0] if len(matches) == 1 else None
    account_ok = bool(account is not None and account.get("receipt_valid") is True
                      and type(account.get("schema_version")) is int and account["schema_version"] == 1
                      and account.get("trust") == "OBSERVATIONAL_ONLY" and account.get("coverage_complete") is False)

    # No raw evidence is retained in this registry. Never feed projected
    # caller assertions back into the raw preflight as reconstructed facts.
    result = project_cloud_preflight(catalog=b"", catalog_at=now, endpoint=b"", endpoint_at=now,
                                     account_provider="openrouter", account=b"", account_at=now, now=now)
    result["registry_receipts"] = {"catalog": observe(catalog, catalog_ok),
                                   "endpoint": observe(endpoint, endpoint_ok),
                                   "account": observe(account, account_ok)}
    result["registry_scope"] = "NORMALIZED_OBSERVATIONS_ONLY_RAW_EVIDENCE_UNAVAILABLE"
    return result
