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


# OpenCode ChatGPT OAuth pilot-plan: reuse only the existing public Responses
# fixture as a source comparator. There is intentionally no OAuth endpoint,
# credential, executable request, reservation, or dispatch control here.
OAUTH_PILOT_PROVIDER = "openai"
OAUTH_PILOT_MODEL = "gpt-6.3-astra"
OAUTH_PILOT_EFFORT = "low"
OAUTH_PILOT_INPUT = 128
OAUTH_PILOT_OUTPUT = 128


def project_opencode_oauth_preflight(*, catalog: bytes, catalog_at: datetime,
                                     catalog_scope: str | None,
                                     usage: bytes, usage_at: datetime,
                                     now: datetime) -> dict:
    """Inspect bounded, caller-supplied OpenCode plan/app observations.

    Account scope is an opaque local correlation label, not a credential and
    not independently proven to identify the actual logged-in account. Settings
    percentages and generic API budgets cannot establish exact plan allowance.
    Even internally consistent fresh comparisons cannot establish trust,
    model-specific entitlement, OAuth request framing, admission or egress.
    Never returns an executable request or any account/receipt identifiers.
    """
    import re
    from datetime import timedelta
    from .provider_advice import prepare_effort_fixture
    result = {
        "schema_version": 1, "trust": "CALLER_SUPPLIED_UNVERIFIED",
        "status": "HOLD", "dispatch_allowed": False, "coverage_complete": False,
        "provider": OAUTH_PILOT_PROVIDER, "model": OAUTH_PILOT_MODEL,
        "effort": OAUTH_PILOT_EFFORT, "protocol": "openai_responses",
        "service_tier": "standard", "purpose": "synthetic_smoke_only",
        "catalog_contract_match": False, "scope_labels_match": False,
        "usage_fresh": False, "credit_controls_reported_off": False,
        "app_credits_enabled_report": None, "automatic_credit_purchase_report": None,
        "synthetic_scope_reported": False, "window_bounds_match": False,
        "credential_expiration_reported_valid": False, "credential_expiration_verified": False,
        "account_scope_verified": False, "model_entitlement_verified": False,
        "quota_allowance_verified": False, "credit_policy_verified": False,
        "provider_privacy_verified": False, "native_transport_verified": False,
        "trusted_admission_verified": False, "purpose_bound_egress_verified": False,
        "exact_request_authorized": False,
        "observation_shape_valid": False, "reason": "invalid_observation",
        "credential_expiration_report": "UNKNOWN", "numeric_window_report": "UNKNOWN",
        "scope_labels_report": "UNKNOWN",
        "missing_prerequisites": [
            "authoritative_account_scope_and_model_entitlement",
            "authoritative_credential_expiration_or_refresh_scope",
            "authoritative_all_quota_windows_and_credit_controls",
            "provider_data_policy_and_task_scope",
            "native_selected_model_effort_and_exact_wire_budget",
            "trusted_admission_and_one_use_lease",
            "verified_purpose_bound_egress",
            "exact_one_request_authorization",
        ],
    }
    # This pure comparator is fixed to a 256-token accounting envelope.
    # It says nothing about actual OpenCode framing or max token controls.
    comparator = prepare_effort_fixture(catalog, observed_at=catalog_at, now=now,
        provider=OAUTH_PILOT_PROVIDER, model=OAUTH_PILOT_MODEL, effort=OAUTH_PILOT_EFFORT,
        output_bound=OAUTH_PILOT_OUTPUT)
    result["catalog_contract_match"] = comparator is not None
    if not _utc(now) or not _utc(usage_at) or not _fresh(usage_at, now):
        result["reason"] = "stale_or_invalid_usage"
        return result
    result["usage_fresh"] = True
    try:
        if type(usage) is not bytes or not 1 <= len(usage) <= 8192:
            return result
        data = json.loads(usage.decode("utf-8"), object_pairs_hook=_unique_pairs,
                          parse_constant=_reject_constant)
        if type(data) is not dict or set(data) != {
                "provider", "app", "auth_mode", "scope", "model", "effort",
                "service_tier", "purpose", "credential_expires_at",
                "app_credits_enabled", "automatic_credit_purchase", "synthetic_only",
                "windows"}:
            return result
        if (data["provider"], data["app"], data["auth_mode"], data["model"], data["effort"],
                data["service_tier"], data["purpose"]) != (
                OAUTH_PILOT_PROVIDER, "opencode", "chatgpt_oauth", OAUTH_PILOT_MODEL,
                OAUTH_PILOT_EFFORT, "standard", "synthetic_smoke_only"):
            result["reason"] = "route_scope_mismatch"
            return result
        valid_scope = lambda value: (type(value) is str and value != "0"*64
                                     and bool(re.fullmatch(r"[a-f0-9]{64}", value)))
        if not valid_scope(catalog_scope) or not valid_scope(data["scope"]) or catalog_scope != data["scope"]:
            result["reason"] = "account_scope_mismatch"
            result["scope_labels_report"] = ("INVALID" if not valid_scope(data["scope"]) else
                "CORRELATION_UNPROVEN" if not valid_scope(catalog_scope) else "REPORTED_MISMATCH")
            return result
        result["scope_labels_match"] = True
        result["scope_labels_report"] = "REPORTED_MATCH_UNVERIFIED"
        # Credential lifetime is independent of plan/app quota-window resets.
        # OAuth tokens are never read, copied, hashed or refreshed here.
        expiry = data["credential_expires_at"]
        if expiry is not None:
            if type(expiry) is not str or not 1 <= len(expiry) <= 40:
                return result
            expiry_at = datetime.fromisoformat(expiry)
            if not _utc(expiry_at):
                return result
            result["credential_expiration_reported_valid"] = now < expiry_at
        if any(type(data[k]) is not bool for k in ("app_credits_enabled",
                "automatic_credit_purchase", "synthetic_only")):
            return result
        result["app_credits_enabled_report"] = data["app_credits_enabled"]
        result["automatic_credit_purchase_report"] = data["automatic_credit_purchase"]
        result["credit_controls_reported_off"] = (
            data["app_credits_enabled"] is False and data["automatic_credit_purchase"] is False)
        result["synthetic_scope_reported"] = data["synthetic_only"] is True
        windows = data["windows"]
        if type(windows) is not list or not 2 <= len(windows) <= 8:
            return result
        scopes = set()
        identities = set()
        sufficient = True
        unsupported_window = insufficient_window = False
        for row in windows:
            if type(row) is not dict or set(row) != {"scope", "window", "unit", "remaining",
                                                     "limit", "reset_at"}:
                return result
            scope, window, unit = row["scope"], row["window"], row["unit"]
            if (type(scope) is not str or scope not in ("plan", "app")
                    or type(window) is not str or window not in ("session", "daily", "weekly", "monthly", "rolling")
                    or type(unit) is not str or unit not in ("tokens", "requests")
                    or (scope, window, unit) in identities):
                return result
            identities.add((scope, window, unit))
            scopes.add(scope)
            limit, remaining = row["limit"], row["remaining"]
            if (type(limit) is not int or type(remaining) is not int
                    or not 0 <= remaining <= limit <= 2**53-1 or not limit):
                return result
            reset_text = row["reset_at"]
            if type(reset_text) is not str or not 1 <= len(reset_text) <= 40:
                return result
            reset_at = datetime.fromisoformat(reset_text)
            if not _utc(reset_at) or not now < reset_at:
                result["reason"] = "window_reset_unproven"
                return result
            horizon = {"daily": 1, "weekly": 7, "monthly": 32}.get(window)
            if horizon is None:
                # Session/rolling duration is undefined in this comparator.
                # A plausible timestamp proves shape only, never coverage.
                sufficient = False
                unsupported_window = True
            elif reset_at > now + timedelta(days=horizon):
                result["reason"] = "window_reset_unproven"
                return result
            # Every supplied window must independently cover the same request;
            # never add plan/app balances or invent a tokens/messages conversion.
            required = 1 if unit == "requests" else OAUTH_PILOT_INPUT + OAUTH_PILOT_OUTPUT
            sufficient = sufficient and remaining >= required
            insufficient_window = insufficient_window or remaining < required
        result["observation_shape_valid"] = scopes == {"plan", "app"}
        if result["observation_shape_valid"]:
            result["credential_expiration_report"] = ("MISSING" if expiry is None else
                "REPORTED_VALID" if result["credential_expiration_reported_valid"] else "REPORTED_EXPIRED")
            result["numeric_window_report"] = ("REPORTED_INSUFFICIENT" if insufficient_window else
                "UNSUPPORTED_WINDOW" if unsupported_window else "REPORTED_MATCH_UNVERIFIED")
        result["window_bounds_match"] = result["observation_shape_valid"] and sufficient
        if not result["catalog_contract_match"]:
            result["reason"] = "catalog_contract_unproven"
        elif not result["credit_controls_reported_off"]:
            result["reason"] = "credit_controls_unproven"
        elif not result["synthetic_scope_reported"]:
            result["reason"] = "synthetic_scope_unproven"
        elif not result["window_bounds_match"]:
            result["reason"] = "window_bounds_unproven"
        elif not result["credential_expiration_reported_valid"]:
            result["reason"] = "credential_expiration_unproven"
        else:
            result["reason"] = "observations_match_only"
    except (ValueError, TypeError, RecursionError, OverflowError):
        pass
    return result

def present_opencode_oauth_registry(*, catalog_view: bytes, usage_view: bytes,
                                    now: datetime, percentage_view: bytes = b"") -> dict:
    """Compare dedicated, sanitized local reports; never an OAuth client.

    Receipt timestamps and scopes are merely reported, not authenticated.
    A catalog report carries one source-shaped row with public fields only.
    The separate numeric usage report must not contain credentials, account names,
    prompt data, usage percentages, authority flags, or generic API budgets.
    The optional Plus Settings percentage view is a distinct report-only
    projection; it never creates or modifies numeric/quota claims.
    Missing/invalid/stale data never triggers another provider route.
    """
    import re
    from .provider_advice import _VARIANT_LABELS

    def envelope(raw, payload_key, extra=()):
        if type(raw) is not bytes or not 1 <= len(raw) <= 16384:
            raise ValueError("invalid observation length")
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs,
                         parse_constant=_reject_constant)
        if (type(obj) is not dict
                or set(obj) != {"schema_version", "observed_at", payload_key, *extra}
                or type(obj["schema_version"]) is not int or obj["schema_version"] != 1
                or type(obj["observed_at"]) is not str or not 1 <= len(obj["observed_at"]) <= 40):
            raise ValueError("invalid observation envelope")
        at = datetime.fromisoformat(obj["observed_at"])
        if not _utc(at) or not _utc(now):
            raise ValueError("invalid observation timestamp")
        return obj, at

    def catalog_row(obj):
        row = obj["catalog"]
        if (type(row) is not dict or set(row) != {"providerID", "id", "package", "type",
                "status", "enabled", "capabilities", "limit", "variants"}
                or (row["providerID"], row["id"], row["package"], row["type"], row["status"]) !=
                ("openai", OAUTH_PILOT_MODEL, "@opencode/ai/providers/openai/responses", "chat", "active")
                or type(row["enabled"]) is not bool):
            raise ValueError("unsanitized catalog identity")
        caps, limits, variants = row["capabilities"], row["limit"], row["variants"]
        if (type(caps) is not dict or set(caps) != {"tools", "temperature", "input", "output"}
                or any(caps[k] is not None and type(caps[k]) is not bool for k in ("tools", "temperature"))
                or any(type(caps[k]) is not list or not 1 <= len(caps[k]) <= 8
                    or any(type(v) is not str or v not in ("text", "image", "audio", "video", "pdf", "file")
                           for v in caps[k]) for k in ("input", "output"))
                or type(limits) is not dict or set(limits) != {"context", "input", "output"}
                or any(type(limits[k]) is not int or not 1 <= limits[k] <= 2**53-1 for k in limits)
                or type(variants) is not list or not 1 <= len(variants) <= 32
                or any(type(v) is not dict or set(v) != {"id"} or type(v["id"]) is not str
                       or v["id"] not in _VARIANT_LABELS for v in variants)):
            raise ValueError("unsanitized catalog metadata")
        scope = obj["scope"]
        if type(scope) is not str or scope == "0"*64 or not re.fullmatch(r"[a-f0-9]{64}", scope):
            raise ValueError("invalid catalog correlation label")
        return json.dumps({"data": [row]}, separators=(",", ":"), allow_nan=False).encode(), scope

    invalid_at = datetime.min.replace(tzinfo=now.tzinfo) if _utc(now) else now
    cat, cat_at, scope = b"", invalid_at, None
    usage, usage_at = b"", invalid_at
    catalog_state = usage_state = "UNAVAILABLE_OR_INVALID"
    # Preserve a missing receipt as missing rather than rephrasing it as an
    # apparently fresh, authoritative zero. Both timestamps share one now.
    try:
        obj, at = envelope(catalog_view, "catalog", ("scope",))
        cat, scope = catalog_row(obj)
        cat_at = at
        catalog_state = "REPORTED_FRESH" if _fresh(at, now) else "STALE_OR_FUTURE"
    except (ValueError, TypeError, RecursionError, OverflowError):
        pass
    try:
        obj, at = envelope(usage_view, "usage")
        if type(obj["usage"]) is not dict:
            raise ValueError("invalid usage payload")
        usage = json.dumps(obj["usage"], separators=(",", ":"), allow_nan=False).encode()
        if len(usage) > 8192:
            raise ValueError("invalid usage size")
        usage_at = at
        usage_state = "REPORTED_FRESH" if _fresh(at, now) else "STALE_OR_FUTURE"
    except (ValueError, TypeError, RecursionError, OverflowError):
        usage = b""
    result = project_opencode_oauth_preflight(catalog=cat, catalog_at=cat_at,
        catalog_scope=scope, usage=usage, usage_at=usage_at, now=now)
    # "REPORTED_FRESH" denotes only time/envelope shape. Payload shape is
    # separately reported by the comparator; never report authority.
    result["route"] = "opencode-oauth"
    result["registry_receipts"] = {"catalog": {"status": catalog_state}, "usage": {"status": usage_state}}
    result["registry_scope"] = "SANITIZED_LOCAL_OBSERVATIONS_ONLY_UNAUTHENTICATED"
    # The Settings percentages are a separate observation plane. Report their
    # denominators explicitly; never turn a percentage into a request/token
    # balance, even at 100%. The numeric comparator above remains untouched.
    percentage = {"status": "UNAVAILABLE_OR_INVALID", "dispatch_allowed": False,
                  "quota_allowance_verified": False, "trust": "CALLER_SUPPLIED_UNVERIFIED",
                  "five_hour_remaining_percent": None, "weekly_remaining_percent": None,
                  "five_hour_reset_at": None, "weekly_reset_at": None,
                  "app_limit_percent_of_weekly": None, "app_used_percent_of_app_limit": None,
                  "credit_controls_reported_off": None, "app_credits_enabled": None,
                  "automatic_credit_purchase": None, "report_indicator": "UNKNOWN"}
    try:
        from datetime import timedelta
        obj, at = envelope(percentage_view, "percentages")
        if not _fresh(at, now):
            percentage["status"] = "STALE_OR_FUTURE"
        else:
            data = obj["percentages"]
            if type(data) is not dict or set(data) != {
                    "provider", "app", "auth_mode", "scope", "plan", "five_hour", "weekly",
                    "app_limit_percent_of_weekly", "app_used_percent_of_app_limit",
                    "app_credits_enabled", "automatic_credit_purchase"}:
                raise ValueError("invalid percentage shape")
            if (data["provider"], data["app"], data["auth_mode"], data["plan"]) != (
                    "openai", "opencode", "chatgpt_oauth", "plus"):
                raise ValueError("unsupported percentage route")
            if (type(data["scope"]) is not str or data["scope"] == "0" * 64
                    or not re.fullmatch(r"[a-f0-9]{64}", data["scope"])):
                raise ValueError("invalid correlation label")
            def percent(value):
                if type(value) is not int or not 0 <= value <= 100:
                    raise ValueError("invalid whole percentage")
                return value
            def window(key, horizon):
                row = data[key]
                if type(row) is not dict or set(row) != {"remaining_percent", "reset_at"}:
                    raise ValueError("invalid plan window")
                remaining = percent(row["remaining_percent"])
                stamp = row["reset_at"]
                if type(stamp) is not str or not 1 <= len(stamp) <= 40:
                    raise ValueError("invalid reset")
                reset = datetime.fromisoformat(stamp)
                if not _utc(reset) or not now < reset <= at + horizon:
                    raise ValueError("reset unsupported")
                return remaining, reset.isoformat()
            five, reset5 = window("five_hour", timedelta(hours=5))
            weekly, resetw = window("weekly", timedelta(days=7))
            limit = percent(data["app_limit_percent_of_weekly"])
            # Null means the UI's usage denominator is absent/unproven. It is
            # not a measured zero and is never synthesized from the app cap.
            used = data["app_used_percent_of_app_limit"]
            if used is not None:
                used = percent(used)
            if any(type(data[k]) is not bool for k in (
                    "app_credits_enabled", "automatic_credit_purchase")):
                raise ValueError("invalid credit controls")
            if catalog_state != "REPORTED_FRESH" or scope != data["scope"]:
                percentage["status"] = "CORRELATION_UNPROVEN"
            else:
                indicator = ("REPORTED_ZERO_OR_CAP_REACHED" if 0 in (five, weekly, limit) or used == 100
                             else "REPORTED_PARTIAL" if used is None
                             else "REPORTED_NONZERO_NOT_QUOTA_PROOF")
                percentage.update(status="REPORTED_FRESH", five_hour_remaining_percent=five,
                                  weekly_remaining_percent=weekly, five_hour_reset_at=reset5,
                                  weekly_reset_at=resetw, app_limit_percent_of_weekly=limit,
                                  app_used_percent_of_app_limit=used,
                                  credit_controls_reported_off=not data["app_credits_enabled"]
                                                               and not data["automatic_credit_purchase"],
                                  app_credits_enabled=data["app_credits_enabled"],
                                  automatic_credit_purchase=data["automatic_credit_purchase"],
                                  report_indicator=indicator)
    except (ValueError, TypeError, RecursionError, OverflowError):
        pass
    result["plan_percentage_report"] = percentage
    result["registry_receipts"]["plan_percentage"] = {"status": percentage["status"]}
    # A complete checklist is still only a caller-observation report. A positive
    # numeric comparator must not obscure explicit warnings from Settings. The
    # reader deliberately collapses missing and unsafe reads into empty bytes;
    # never turn that lack of evidence into an asserted denial or measured zero.
    def availability(state, raw):
        if state == "UNAVAILABLE_OR_INVALID":
            return "MISSING_OR_UNREADABLE" if raw == b"" else "INVALID"
        return state

    cat_check = availability(catalog_state, catalog_view)
    if cat_check == "REPORTED_FRESH":
        cat_check = ("REPORTED_MATCH_UNVERIFIED" if result["catalog_contract_match"]
                     else "REPORTED_MISMATCH")
    usage_check = availability(usage_state, usage_view)
    if usage_check == "REPORTED_FRESH":
        if result["observation_shape_valid"]:
            usage_check = "REPORTED_SHAPE_UNVERIFIED"
        elif result["reason"] == "route_scope_mismatch":
            usage_check = "REPORTED_MISMATCH"
        elif result["reason"] == "account_scope_mismatch":
            usage_check = (result["scope_labels_report"] if catalog_state == "REPORTED_FRESH"
                           else "CORRELATION_UNPROVEN")
        else:
            usage_check = "INVALID"
    percentage_check = availability(percentage["status"], percentage_view)
    if percentage_check == "REPORTED_FRESH":
        percentage_check = percentage["report_indicator"]
    def reported_bool(valid, value):
        return ("REPORTED_MATCH_UNVERIFIED" if value else "REPORTED_BLOCK") if valid else "UNKNOWN"
    valid_numeric = usage_check == "REPORTED_SHAPE_UNVERIFIED"
    valid_settings = percentage["status"] == "REPORTED_FRESH"
    checks = {
        "catalog_contract": cat_check, "numeric_usage_shape": usage_check,
        "numeric_windows": result["numeric_window_report"] if valid_numeric else "UNKNOWN",
        "credential_expiration": result["credential_expiration_report"] if valid_numeric else "UNKNOWN",
        "numeric_credit_controls_off": reported_bool(valid_numeric, result["credit_controls_reported_off"]),
        "synthetic_only_scope": reported_bool(valid_numeric, result["synthetic_scope_reported"]),
        "plan_settings_percentage": percentage_check,
        "settings_credit_controls_off": reported_bool(valid_settings, percentage["credit_controls_reported_off"]),
        "cross_report_credit_controls": (
            "REPORTED_CONFLICT" if result["credit_controls_reported_off"] != percentage["credit_controls_reported_off"]
            else "REPORTED_COMPOSITE_AGREEMENT_UNVERIFIED") if valid_numeric and valid_settings else "UNKNOWN",
        "native_authority": "UNVERIFIED",
    }
    warnings = {"REPORTED_MISMATCH", "REPORTED_BLOCK", "REPORTED_EXPIRED", "REPORTED_INSUFFICIENT",
                "REPORTED_ZERO_OR_CAP_REACHED", "REPORTED_CONFLICT"}
    unresolved = {"MISSING_OR_UNREADABLE", "INVALID", "STALE_OR_FUTURE", "CORRELATION_UNPROVEN",
                  "UNKNOWN", "MISSING", "UNSUPPORTED_WINDOW", "REPORTED_PARTIAL"}
    result["pilot_readiness_checklist"] = {
        "status": "HOLD", "dispatch_allowed": False, "trust": "CALLER_SUPPLIED_UNVERIFIED",
        "reported_warnings": [k for k, v in checks.items() if v in warnings],
        "unresolved_observations": [k for k, v in checks.items() if v in unresolved],
        "checks": checks,
        "missing_authority_prerequisites": list(result["missing_prerequisites"]),
    }
    # A provider-enforced included-plan-only alternative is not a numeric quota.
    # The UI's rounded percentages are insufficient to predict consumption or
    # completion. A single exact synthetic attempt could be rejected by the
    # provider; no retries, paid fallback, or inferred token debit are allowed.
    # All imported observations are untrusted; this is never launch authority.
    plan_candidate = {
        "status": "HOLD", "reason": "settings_unavailable_or_uncorrelated",
        "trust": "CALLER_SUPPLIED_UNVERIFIED", "dispatch_allowed": False,
        "account_app_identity_verified": False, "exact_scope_authorized": False,
        "quota_allowance_verified": False, "quota_remaining_tokens": None,
        "quota_remaining_requests": None, "quota_debit": None,
        "provider_credit_block_reported": False,
        "attempt_envelope": {"provider": OAUTH_PILOT_PROVIDER, "app": "opencode",
            "model": OAUTH_PILOT_MODEL, "effort": OAUTH_PILOT_EFFORT,
            "service_tier": "standard", "purpose": "synthetic_smoke_only",
            "max_input_tokens": OAUTH_PILOT_INPUT, "max_output_tokens": OAUTH_PILOT_OUTPUT,
            "max_provider_attempts": 1, "retries": 0, "paid_fallback_allowed": False},
        "required_before_attempt": [
            "fresh_authoritative_account_and_app_identity_and_saved_settings",
            "provider_enforces_included_plan_only_no_separate_paid_fallback",
            "authoritative_model_entitlement_and_credential_lifetime",
            "provider_privacy_and_exact_synthetic_scope",
            "native_exact_wire_token_and_single_attempt_bound",
            "trusted_admission_purpose_egress_one_use_lease_and_owner_authorization",
        ],
    }
    if valid_settings:
        cap = percentage["app_limit_percent_of_weekly"]
        # Official personal-plan policy: credit use requires app cap 100% AND
        # explicit global app credit opt-in. The two flags stay independently
        # reported; automatic purchases are separate, conservatively blocked.
        blocked = cap < 100 or percentage["app_credits_enabled"] is False
        plan_candidate["provider_credit_block_reported"] = blocked
        if not result["catalog_contract_match"]:
            plan_candidate["reason"] = "catalog_contract_unproven"
        elif percentage["report_indicator"] != "REPORTED_NONZERO_NOT_QUOTA_PROOF":
            plan_candidate["reason"] = "displayed_allowance_unknown_or_exhausted"
        elif not blocked or percentage["automatic_credit_purchase"] is not False:
            plan_candidate["reason"] = "no_overage_controls_unproven"
        elif usage_view != b"" and (not valid_numeric
                or result["numeric_window_report"] == "REPORTED_INSUFFICIENT"
                or result["credential_expiration_report"] == "REPORTED_EXPIRED"
                or not result["synthetic_scope_reported"]
                or result["app_credits_enabled_report"] != percentage["app_credits_enabled"]
                or result["automatic_credit_purchase_report"] != percentage["automatic_credit_purchase"]):
            plan_candidate["reason"] = "numeric_report_conflict_or_invalid"
        else:
            plan_candidate["status"] = "REPORTED_INCLUDED_PLAN_CANDIDATE_ONLY"
            plan_candidate["reason"] = "rounded_nonzero_and_no_credits_reported_not_authority"
    percentage["included_plan_alternative"] = plan_candidate
    return result
