"""Read-only provider account evidence, never inference or dispatch authority.

The manual CLI is opt-in. It sends one fixed GET to the named provider, uses
only its preconfigured environment credential, and emits allowlisted facts.
No raw response, credentials, private account IDs or arbitrary headers are persisted.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import time
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Callable

from .provider_advice import _unique_pairs, _reject_constant, _fresh, _utc

_MAX_BODY = 65536
_TIMEOUT_SECONDS = 5
_ENDPOINTS = {
    "openrouter": ("openrouter.ai", "/api/v1/key", "OPENROUTER_API_KEY"),
    "pollinations-free": ("gen.pollinations.ai", "/account/balance", "POLLINATIONS_API_KEY"),
}


def _base(provider: str, reason: str) -> dict:
    return {"schema_version": 1, "provider": provider, "trust": "OBSERVATIONAL_ONLY",
            "status": "HOLD", "reason": reason, "coverage_complete": False,
            "dispatch_allowed": False, "receipt_valid": False,
            "fresh": False, "observed_at": None, "metrics": {}, "windows": []}


def _int(value: object) -> int:
    if type(value) is not int or not 0 <= value <= 2**53 - 1:
        raise ValueError("invalid count")
    return value


def project_request_budget(*, request_limit: object, observed_attempts: object = None,
                           observation_complete: object = False) -> dict:
    """Compare supplied total attempt counts without granting dispatch.

    Count all requests, not prompt steps, including rejected/retried/auxiliary
    requests. Missing or incomplete coverage cannot establish a budget pass.
    Counts supplied here are NOT authenticated native transport evidence.
    """
    result = {"status": "HOLD", "dispatch_allowed": False,
              "provider_requests_verified": False, "request_limit": None,
              "observed_provider_attempts": None, "observation_complete": False,
              "reason": "missing_or_invalid_observation"}
    try:
        cap = _int(request_limit)
        if cap < 1:
            return result
        result["request_limit"] = cap
        if type(observation_complete) is not bool or observed_attempts is None:
            return result
        count = _int(observed_attempts)
        result.update(observed_provider_attempts=count,
                      observation_complete=observation_complete)
        if count > cap:
            result["reason"] = "observed_over_budget"
        elif not observation_complete:
            result["reason"] = "incomplete_attempt_coverage"
        elif count == 0:
            result["reason"] = "no_provider_attempt_observed"
        else:
            result["reason"] = "observed_within_budget_only"
    except (ValueError, TypeError):
        pass
    return result


def _money(value: object, *, signed: bool = False) -> str | None:
    if value is None:
        return None
    if type(value) not in (int, Decimal):
        raise ValueError("invalid money")
    number = Decimal(value)
    if (not number.is_finite() or abs(number) > 10**9
            or (not signed and number < 0) or len(str(number)) > 64):
        raise ValueError("invalid money")
    return str(number)


def _json(raw: bytes) -> dict:
    if not isinstance(raw, bytes) or len(raw) > _MAX_BODY:
        raise ValueError("invalid size")
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_pairs,
                      parse_constant=_reject_constant, parse_float=Decimal)
    if not isinstance(data, dict):
        raise ValueError("invalid object")
    return data


def _openrouter(data: dict) -> tuple[dict, list, str]:
    row = data.get("data")
    if not isinstance(row, dict):
        raise ValueError("invalid response")
    metrics = {"key_" + name + "_usd": _money(row.get(name))
               for name in ("limit", "limit_remaining", "usage", "usage_daily", "usage_weekly", "usage_monthly")}
    reset = row.get("limit_reset")
    metrics["key_spend_reset_interval"] = reset if reset in ("daily", "weekly", "monthly") else None
    free = row.get("free_model_daily_requests")
    windows = []
    if free is not None:
        if not isinstance(free, dict):
            raise ValueError("invalid daily counter")
        limit, remaining, used = (_int(free.get(name)) for name in ("limit", "remaining", "used"))
        if not limit or remaining != max(0, limit - used):
            raise ValueError("inconsistent daily counter")
        windows.append({"axis": "rpd", "scope": "free_tier_policy_unresolved_account",
                        "limit": limit, "remaining": remaining, "used": used,
                        "reset_at": None})
    # The deprecated rate_limit field is NOT the free RPM window. The daily
    # counter may be policy-only for exempt accounts; reset time is absent.
    return metrics, windows, "missing_live_minute_reset_and_scope"


def _pollinations(data: dict) -> tuple[dict, list, str]:
    if "balance" not in data or data["balance"] is None:
        raise ValueError("missing visible balance")
    metrics = {"visible_balance_usd": _money(data["balance"], signed=True),
               "visible_balance_scope": "key_or_account_unresolved",
               "account_total_usd": None, "account_quest_usd": None, "account_paid_usd": None}
    account = data.get("accountBalance")
    if account is not None:
        if not isinstance(account, dict) or any(account.get(name) is None for name in ("total", "tier", "paid")):
            raise ValueError("incomplete account breakdown")
        metrics.update(account_total_usd=_money(account["total"], signed=True),
                       account_quest_usd=_money(account["tier"], signed=True),
                       account_paid_usd=_money(account["paid"], signed=True))
    # A spendable balance (even a quest balance) is not a zero-cost token quota.
    return metrics, [], "balance_not_token_quota"


def project_account(provider: str, raw: bytes, *, observed_at: datetime, now: datetime) -> dict:
    if provider not in _ENDPOINTS:
        return _base("unknown", "unsupported_provider")
    result = _base(provider, "invalid_receipt")
    try:
        if not _utc(observed_at) or not _utc(now) or observed_at > now:
            return result
        parser = _openrouter if provider == "openrouter" else _pollinations
        metrics, windows, reason = parser(_json(raw))
        fresh = _fresh(observed_at, now)
        result.update(receipt_valid=True, observed_at=observed_at.isoformat(), fresh=fresh,
                      metrics=metrics, windows=windows,
                      reason=reason if fresh else "stale_observation")
    except (ValueError, TypeError, ArithmeticError, RecursionError):
        pass
    return result


def _reset_seconds(value: str) -> float:
    # Groq documents duration strings such as 2m59.56s and 7.66s.
    match = re.fullmatch(r"(?:(\d{1,2})h)?(?:(\d{1,2})m)?(?:(\d{1,2}(?:\.\d{1,6})?)s)?", value)
    if not match or not any(match.groups()):
        raise ValueError("invalid reset")
    hours, minutes, seconds = match.groups()
    count = int(hours or 0) * 3600 + int(minutes or 0) * 60 + float(seconds or 0)
    if not 0 < count <= 86400:
        raise ValueError("invalid reset")
    return count


def project_groq_headers(headers: tuple[tuple[str, str], ...], *, status: int,
                         observed_at: datetime, now: datetime) -> dict:
    """Normalize already-observed inference headers; never send a probe."""
    result = _base("groq", "invalid_receipt")
    try:
        if (type(status) is not int or status not in (200, 429)
                or not _utc(observed_at) or not _utc(now) or observed_at > now
                or not isinstance(headers, tuple) or len(headers) > 128):
            return result
        selected = {}
        accepted = {f"x-ratelimit-{field}-{unit}" for field in ("limit", "remaining", "reset")
                    for unit in ("requests", "tokens")} | {"retry-after"}
        for name, value in headers:
            if not isinstance(name, str) or not isinstance(value, str):
                return result
            name = name.lower()
            if name in accepted:
                if name in selected or len(value) > 32:
                    return result
                selected[name] = value
        windows = []
        for unit, axis in (("requests", "rpd"), ("tokens", "tpm")):
            limit, remain, reset = (selected.get(f"x-ratelimit-{field}-{unit}")
                                    for field in ("limit", "remaining", "reset"))
            if not all(v is not None for v in (limit, remain, reset)):
                continue
            if not re.fullmatch(r"[0-9]{1,16}", limit) or not re.fullmatch(r"[0-9]{1,16}", remain):
                return result
            limit, remain = _int(int(limit)), _int(int(remain))
            seconds = _reset_seconds(reset)
            if not limit or remain > limit or (axis == "tpm" and seconds > 60):
                return result
            windows.append({"axis": axis, "scope": "organization_model_unresolved", "limit": limit,
                            "remaining": remain, "reset_at": (observed_at+timedelta(seconds=seconds)).isoformat()})
        if not windows:
            return result
        retry = selected.get("retry-after")
        if retry is not None and not re.fullmatch(r"[0-9]{1,5}", retry):
            return result
        fresh = _fresh(observed_at, now)
        if any(w["axis"] == "tpm" for w in windows):
            fresh = fresh and now-observed_at <= timedelta(seconds=15)
        fresh = fresh and all(datetime.fromisoformat(w["reset_at"]) > now for w in windows)
        result.update(receipt_valid=True, observed_at=observed_at.isoformat(), fresh=fresh,
                      metrics={"http_status": status, "retry_after_seconds": int(retry) if retry is not None else None},
                      windows=windows, reason=("rate_limited" if status == 429 else "incomplete_quota_axes_and_scope")
                      if fresh else "stale_observation")
    except (ValueError, TypeError, ArithmeticError, OverflowError):
        pass
    return result


def _get_account(host: str, path: str, key: str) -> tuple[int, bytes]:
    # Direct TLS with certificate verification, no redirects or proxy inheritance.
    # Socket timeout and bounded body; DNS resolution depends on the OS.
    connection = http.client.HTTPSConnection(host, timeout=_TIMEOUT_SECONDS)
    try:
        start = time.monotonic()
        connection.request("GET", path, headers={"Authorization": "Bearer " + key,
                                                  "Accept": "application/json", "Accept-Encoding": "identity"})
        with connection.getresponse() as response:
            if response.status != 200:
                return response.status, b""
            if response.getheader("Content-Encoding", "identity").lower() != "identity":
                raise ValueError("unsupported encoding")
            body = bytearray()
            while len(body) <= _MAX_BODY:
                if time.monotonic() - start > _TIMEOUT_SECONDS:
                    raise TimeoutError("read deadline")
                block = response.read1(min(8192, _MAX_BODY + 1 - len(body)))
                if not block:
                    break
                body.extend(block)
            if len(body) > _MAX_BODY or time.monotonic() - start > _TIMEOUT_SECONDS:
                raise ValueError("response limit")
            return response.status, bytes(body)
    finally:
        connection.close()


def collect_account(provider: str, *, allow_read_only: bool = False,
                    transport: Callable[[str, str, str], tuple[int, bytes]] = _get_account) -> dict:
    """Manual, fixed-path GET only. Default must not access the network."""
    if provider not in _ENDPOINTS:
        return _base("unknown", "unsupported_provider")
    if allow_read_only is not True:
        return _base(provider, "manual_read_only_opt_in_required")
    host, path, env = _ENDPOINTS[provider]
    key = os.environ.get(env, "")
    if (not 1 <= len(key) <= 4096 or not key.isascii() or any(c.isspace() for c in key)
            or any(not 33 <= ord(c) <= 126 for c in key) or key.startswith("<") or key.lower() in ("placeholder", "your_api_key", "dummy", "test")):
        return _base(provider, "credential_missing_or_invalid")
    try:
        status, body = transport(host, path, key)
        if type(status) is not int or status != 200:
            result = _base(provider, "http_rejected")
            if type(status) is int and 100 <= status <= 599:
                result["http_status"] = status
            return result
        stamp = datetime.now(timezone.utc)
        result = project_account(provider, body, observed_at=stamp, now=stamp)
        result["http_status"] = 200
        return result
    except (OSError, ValueError, http.client.HTTPException, TypeError):
        # Never serialize an exception: it may include secrets or raw data.
        return _base(provider, "transport_unavailable")


def main() -> int:
    parser = argparse.ArgumentParser(description="One manual read-only provider account GET; no inference")
    parser.add_argument("provider", choices=tuple(_ENDPOINTS))
    parser.add_argument("--allow-read-only", action="store_true")
    args = parser.parse_args()
    result = collect_account(args.provider, allow_read_only=args.allow_read_only)
    print(json.dumps(result, separators=(",", ":"), allow_nan=False))
    return 0 if result["receipt_valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
