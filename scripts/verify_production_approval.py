#!/usr/bin/env python3
"""Fail-closed verifier for GitHub production environment approvals."""

from __future__ import annotations

import http.client
import json
import os
import re
import sys
from typing import Any

PRODUCTION_ENVIRONMENT = "production"
FORBIDDEN_APPROVERS = frozenset({"auto", "bot", "model", "assistant", "judge", "ai", "agent", "llm"})
GITHUB_LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$")


def _is_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _validate_environment_protection(env_info: dict[str, Any], env_name: str) -> int:
    """Ensure the target environment exists with required_reviewers and prevent_self_review."""
    if not isinstance(env_info, dict):
        raise TypeError("Environment response must be a JSON object")
    if env_info.get("name") != env_name:
        raise ValueError(f"Expected environment name {env_name!r}, got {env_info.get('name')!r}")

    env_id = env_info.get("id")
    if not _is_positive_int(env_id):
        raise ValueError(f"Environment {env_name!r} lacks a valid positive integer id: {env_id!r}")

    rules = env_info.get("protection_rules")
    if not isinstance(rules, list):
        raise TypeError(f"Environment {env_name!r} lacks protection_rules list")
    reviewer_rules = [r for r in rules if isinstance(r, dict) and r.get("type") == "required_reviewers"]
    if not reviewer_rules:
        raise ValueError(f"Environment {env_name!r} lacks required_reviewers protection rule")
    if not any(
        isinstance(r.get("reviewers"), list)
        and len(r["reviewers"]) >= 1
        and r.get("prevent_self_review") is True
        for r in reviewer_rules
    ):
        raise ValueError(
            f"Environment {env_name!r} required_reviewers must list >=1 reviewer and set prevent_self_review=true"
        )
    return env_id


def _entry_matches_environment(entry: dict[str, Any], env_id: int, env_name: str) -> bool:
    """Return True when an approval record applies to the exact protected environment."""
    envs = entry.get("environments")
    if not isinstance(envs, list):
        return False
    return any(
        isinstance(e, dict)
        and _is_positive_int(e.get("id"))
        and e.get("id") == env_id
        and e.get("name") == env_name
        for e in envs
    )


def _extract_valid_approver(entry: dict[str, Any], actor_norm: str) -> str | None:
    """Return the approver login if the record is an independent human approval."""
    if entry.get("state") != "approved":
        return None
    user = entry.get("user")
    if not isinstance(user, dict) or user.get("type") != "User":
        return None
    raw_login = user.get("login")
    if not isinstance(raw_login, str):
        return None
    if (
        not raw_login
        or not GITHUB_LOGIN_RE.fullmatch(raw_login)
        or raw_login.lower() in FORBIDDEN_APPROVERS
        or raw_login.lower() == actor_norm
    ):
        return None
    return raw_login


def verify_approval_records(
    env_info: dict[str, Any],
    approvals: list[dict[str, Any]],
    actor: str,
    env_name: str = PRODUCTION_ENVIRONMENT,
    expected_run_attempt: int | None = None,
    run_info: dict[str, Any] | None = None,
) -> list[str]:
    """Validate required_reviewers protection and >=1 independent human approval."""
    env_id = _validate_environment_protection(env_info, env_name)
    if not isinstance(approvals, list):
        raise TypeError("Approvals response must be a JSON list")
    if expected_run_attempt is not None:
        if not _is_positive_int(expected_run_attempt):
            raise ValueError(f"Invalid expected_run_attempt: {expected_run_attempt!r}")
        if run_info is not None and (
            not isinstance(run_info, dict)
            or isinstance(run_info.get("run_attempt"), bool)
            or run_info.get("run_attempt") != expected_run_attempt
        ):
            raise ValueError(
                f"Run metadata run_attempt {run_info.get('run_attempt') if isinstance(run_info, dict) else run_info!r} does not match expected {expected_run_attempt}"
            )

    actor_norm = actor.strip().lower()
    valid_approvers: list[str] = []
    for entry in approvals:
        if not isinstance(entry, dict) or not _entry_matches_environment(entry, env_id, env_name):
            continue
        if expected_run_attempt is not None:
            attempt = entry.get("run_attempt")
            if attempt is not None:
                if not _is_positive_int(attempt) or attempt != expected_run_attempt:
                    raise ValueError(
                        f"Approval record run_attempt {attempt!r} does not match current attempt {expected_run_attempt}"
                    )
            else:
                # Fail closed when attempt provenance is omitted unless authoritative run_info proves attempt 1.
                run_attempt_ok = (
                    expected_run_attempt == 1
                    and isinstance(run_info, dict)
                    and not isinstance(run_info.get("run_attempt"), bool)
                    and run_info.get("run_attempt") == 1
                )
                if not run_attempt_ok:
                    raise ValueError(
                        f"Approval record lacks run_attempt provenance for attempt {expected_run_attempt}"
                    )
        state = entry.get("state")
        if state != "approved":
            raise ValueError(
                f"Contradictory or non-approved decision {state!r} for protected environment {env_name!r}"
            )
        approver = _extract_valid_approver(entry, actor_norm)
        if approver is not None:
            valid_approvers.append(approver)

    if not valid_approvers:
        raise ValueError(
            f"No independent named human approval matched protected environment {env_name!r} (id={env_id})"
        )
    return sorted(set(valid_approvers))


def _github_api_get(path: str, token: str) -> Any:
    """Perform a pinned HTTPS GET against api.github.com."""
    if not path.startswith("/"):
        raise SystemExit(f"FAIL: invalid GitHub API path: {path!r}")
    conn = http.client.HTTPSConnection("api.github.com", timeout=20)
    try:
        conn.request(
            "GET",
            path,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "ai-os-release-gate",
            },
        )
        resp = conn.getresponse()
        body = resp.read().decode("utf-8")
        if resp.status < 200 or resp.status >= 300:
            raise SystemExit(f"FAIL: cannot verify {path}: HTTP {resp.status}")
        return json.loads(body)
    except (http.client.HTTPException, OSError, ValueError) as exc:
        raise SystemExit(f"FAIL: cannot verify {path}: {exc}") from exc
    finally:
        conn.close()


def main() -> int:
    repo = os.environ["GITHUB_REPOSITORY"]
    run_id = os.environ["GITHUB_RUN_ID"]
    actor = os.environ["GITHUB_ACTOR"]
    token = os.environ["GH_TOKEN"]
    raw_attempt = os.environ.get("GITHUB_RUN_ATTEMPT")
    expected_attempt: int | None = None
    if raw_attempt is not None:
        if not raw_attempt.isdigit() or int(raw_attempt) <= 0:
            print(f"FAIL: invalid GITHUB_RUN_ATTEMPT: {raw_attempt!r}", file=sys.stderr)
            return 1
        expected_attempt = int(raw_attempt)
    # Never allow ambient env overrides to redirect the production release gate.
    env_name = PRODUCTION_ENVIRONMENT

    env_info = _github_api_get(f"/repos/{repo}/environments/{env_name}", token)
    approvals = _github_api_get(f"/repos/{repo}/actions/runs/{run_id}/approvals", token)
    run_info = _github_api_get(f"/repos/{repo}/actions/runs/{run_id}", token)
    try:
        approvers = verify_approval_records(
            env_info,
            approvals,
            actor,
            env_name=env_name,
            expected_run_attempt=expected_attempt,
            run_info=run_info,
        )
    except (TypeError, ValueError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    print(f"Verified independent named human approver(s): {', '.join(approvers)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
