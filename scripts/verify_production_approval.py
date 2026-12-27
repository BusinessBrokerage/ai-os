#!/usr/bin/env python3
"""Fail-closed verifier for GitHub production environment approvals."""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any

FORBIDDEN_APPROVERS = frozenset({"auto", "bot", "model", "assistant", "judge", "ai", "agent", "llm"})


def verify_approval_records(
    env_info: dict[str, Any],
    approvals: list[dict[str, Any]],
    actor: str,
    env_name: str = "production",
) -> list[str]:
    """Validate required_reviewers protection and >=1 independent human approval."""
    if not isinstance(env_info, dict):
        raise ValueError("Environment response must be a JSON object")
    if env_info.get("name") != env_name:
        raise ValueError(f"Expected environment name {env_name!r}, got {env_info.get('name')!r}")

    env_id = env_info.get("id")
    if not isinstance(env_id, int) or isinstance(env_id, bool) or env_id <= 0:
        raise ValueError(f"Environment {env_name!r} lacks a valid positive integer id: {env_id!r}")

    rules = env_info.get("protection_rules")
    if not isinstance(rules, list):
        raise ValueError(f"Environment {env_name!r} lacks protection_rules list")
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

    if not isinstance(approvals, list):
        raise ValueError("Approvals response must be a JSON list")

    actor_norm = actor.strip().lower()
    valid_approvers: list[str] = []
    for entry in approvals:
        if not isinstance(entry, dict):
            continue
        envs = entry.get("environments")
        if not isinstance(envs, list):
            continue
        matches_env = any(
            isinstance(e, dict) and e.get("id") == env_id and e.get("name") == env_name
            for e in envs
        )
        if not matches_env:
            continue
        user = entry.get("user")
        if not isinstance(user, dict):
            continue
        login = str(user.get("login") or "").strip()
        if (
            entry.get("state") == "approved"
            and user.get("type") == "User"
            and login
            and login.lower() not in FORBIDDEN_APPROVERS
            and login.lower() != actor_norm
        ):
            valid_approvers.append(login)

    if not valid_approvers:
        raise ValueError(
            f"No independent named human approval matched protected environment {env_name!r} (id={env_id})"
        )
    return sorted(set(valid_approvers))


def _github_api_get(path: str, token: str) -> Any:
    req = urllib.request.Request(
        f"https://api.github.com{path}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.HTTPError, urllib.error.URLError, ValueError) as exc:
        raise SystemExit(f"FAIL: cannot verify {path}: {exc}") from exc


def main() -> int:
    repo = os.environ["GITHUB_REPOSITORY"]
    run_id = os.environ["GITHUB_RUN_ID"]
    actor = os.environ["GITHUB_ACTOR"]
    token = os.environ["GH_TOKEN"]
    env_name = os.environ.get("APPROVAL_ENVIRONMENT", "production")

    env_info = _github_api_get(f"/repos/{repo}/environments/{env_name}", token)
    approvals = _github_api_get(f"/repos/{repo}/actions/runs/{run_id}/approvals", token)
    try:
        approvers = verify_approval_records(env_info, approvals, actor, env_name=env_name)
    except ValueError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    print(f"Verified independent named human approver(s): {', '.join(approvers)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
