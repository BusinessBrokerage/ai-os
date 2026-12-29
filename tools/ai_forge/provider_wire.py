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
    advise_catalog_request, advise_multi_quota, _fresh, _utc,
    _unique_pairs, _reject_constant,
)

MODEL = "google/gemma-4-31b-it:free"
ENDPOINT_SLUG = "google"  # fixture pin, not observed live endpoint
RESPONSE_PROVIDER = "Google"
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
