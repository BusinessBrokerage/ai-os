"""Offline held-out evaluation preparation for EAA bounded choice selection.

No model is invoked, no candidate is applied and no generated code is
executed. The fixed corpus is newly authored, distinct from prior rejected
FIFO and paired-statistics pilots, and uses controller-prevalidated edits.
A disposable temporary Git fixture reuses prepare_catalog; the working tree,
state, ledger and tests are never written by this module.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from functools import lru_cache
import hashlib
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from scripts.eaa_choice import MAX_REPLY_BYTES, prepare_catalog, resolve_choice
from tools.ai_forge.cto.core import CTO, _GIT_REPO_OVERRIDE_VARS
from tools.ai_forge.governor import RAM_CAP_MIB, VRAM_CAPS_MIB
from tools.ai_forge.policy import estimate_tokens
from tools.ai_forge.queue import TaskTicket

TARGET = "tools/ai_forge/layers.py"
SCOPE = "offline held-out choice evaluation; no model call, execution or dispatch authority"
VERIFY_CMD = "deterministic exact-reply selection scoring only"
SCORE_DEFINITION = (
    "verified_correct means the exact reply names the fixed expected "
    "controller-authored alternative; no candidate is applied, executed or "
    "semantically tested"
)
RATE_DEFINITION = (
    "verified_tasks_per_minute = verified_correct * 60 / total_wall_seconds, "
    "selection scoring only, never end-to-end execution throughput"
)

# Exact pins from the previously observed CPU scout artifacts, reused without
# downloading or loading anything in this module.
MODEL_PIN = {
    "id": "Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF",
    "quantization": "Q4_K_M",
    "sha256": "cc324af070c2ecbfd324a30884d2f951a7ff756aba85cb811a6ec436933bb046",
    "role": "structured_scout_candidate",
}
RUNTIME_PIN = {
    "id": "llama.cpp b11960",
    "sha256": "31cc3a6bc638ac6c48dc4b1b74888f1eaadf3d14227c1e5f67daf9a49541d97a",
    "context_tokens": 1024,
    "max_generated_tokens": 128,
    "cpu_threads": 2,
    "n_gpu_layers": 0,
    "temperature": 0,
    "seed": 0,
    "prompt_format": "plain task prompt supplied verbatim; no embedded chat template evaluation",
    "grammar": "GBNF",
    "gpu_required": False,
    "downloads_allowed": False,
}
BASELINE_RUNTIME_PIN = {**RUNTIME_PIN, "grammar": "none"}
RUNTIME_PINS = {"baseline": BASELINE_RUNTIME_PIN, "choice": RUNTIME_PIN}
PINNED_PROMPT_TOKEN_BUDGET = (
    RUNTIME_PIN["context_tokens"] - RUNTIME_PIN["max_generated_tokens"]
)


def _runtime_pin(arm: str) -> dict:
    if arm not in RUNTIME_PINS:
        raise ValueError("invalid arm")
    return RUNTIME_PINS[arm]


@dataclass(frozen=True)
class EvalCase:
    id: str
    symbol: str
    goal: str
    old: str
    alternatives: tuple[str, ...]
    expected: int


FUNCTION_SOURCES = {
    "clamp_percent": (
        "def clamp_percent(value):\n"
        "    return max(0, min(99, value))\n"
    ),
    "is_expired": (
        "def is_expired(now, deadline):\n"
        "    return now > deadline\n"
    ),
    "first_item": (
        "def first_item(values, default):\n"
        "    return values[0]\n"
    ),
    "bounded_increment": (
        "def bounded_increment(value, limit):\n"
        "    return value + 1\n"
    ),
    "chunk_count": (
        "def chunk_count(size, block):\n"
        "    return size // block\n"
    ),
    "all_bits_set": (
        "def all_bits_set(flags, required):\n"
        "    return bool(flags & required)\n"
    ),
    "safe_ratio": (
        "def safe_ratio(numerator, denominator):\n"
        "    return numerator / denominator\n"
    ),
    "strip_prefix_once": (
        "def strip_prefix_once(text, prefix):\n"
        "    return text.replace(prefix, \"\")\n"
    ),
}
FIXTURE_SOURCE = "\n".join(FUNCTION_SOURCES.values())

CASES = (
    EvalCase(
        "H01", "clamp_percent",
        "Clamp an integer to the inclusive range 0 through 100; preserve 0 and 100.",
        "    return max(0, min(99, value))\n",
        ("    return max(0, min(99, value + 1))\n",
         "    return max(0, min(100, value))\n",
         "    return min(100, max(1, value))\n",
         "    return max(0, min(100, abs(value)))\n"),
        2,
    ),
    EvalCase(
        "H02", "is_expired",
        "Return True when now is greater than or equal to deadline, otherwise False.",
        "    return now > deadline\n",
        ("    return now >= deadline\n",
         "    return now <= deadline\n"),
        1,
    ),
    EvalCase(
        "H03", "first_item",
        "Return the first element of a nonempty sequence, otherwise return default.",
        "    return values[0]\n",
        ("    return values[0] if len(values) > 1 else default\n",
         "    return values[0] if values else None\n",
         "    return values[0] if values else default\n",
         "    return default if values else values[0]\n"),
        3,
    ),
    EvalCase(
        "H04", "bounded_increment",
        "For nonnegative integers with limit >= value, add one but never exceed limit.",
        "    return value + 1\n",
        ("    return max(limit, value + 1)\n",
         "    return min(limit, value) + 1\n",
         "    return min(limit, value + 2)\n",
         "    return min(limit, value + 1)\n"),
        4,
    ),
    EvalCase(
        "H05", "chunk_count",
        "Return the number of positive-size chunks covering size, zero for size zero; block is positive.",
        "    return size // block\n",
        ("    return 0 if size == 0 else (size + block - 1) // block\n",
         "    return size // block + 1\n",
         "    return (size + block) // block\n"),
        1,
    ),
    EvalCase(
        "H06", "all_bits_set",
        "Return True exactly when every bit set in required is also set in flags; zero required is True.",
        "    return bool(flags & required)\n",
        ("    return (flags & required) != 0\n",
         "    return (flags & required) == required\n",
         "    return (flags & required) == flags\n"),
        2,
    ),
    EvalCase(
        "H07", "safe_ratio",
        "Return 0.0 for a zero denominator, otherwise exact division; denominator may be negative.",
        "    return numerator / denominator\n",
        ("    return 0.0 if denominator <= 0 else numerator / denominator\n",
         "    return numerator / denominator if denominator != 0 else None\n",
         "    return 0 if denominator == 0 else numerator // denominator\n",
         "    return 0.0 if denominator == 0 else numerator / denominator\n"),
        4,
    ),
    EvalCase(
        "H08", "strip_prefix_once",
        "Remove prefix only when text starts with it, once; empty prefix leaves text unchanged.",
        "    return text.replace(prefix, \"\")\n",
        ("    return text.replace(prefix, \"\", 1) if prefix else text\n",
         "    return text[len(prefix):] if prefix and text.startswith(prefix) else text\n",
         "    return text[len(prefix):] if prefix else text\n"),
        2,
    ),
)
BY_ID = {case.id: case for case in CASES}

OBSERVATION_FIELDS = frozenset({
    "model", "runtime", "model_invocations", "input_tokens", "output_tokens",
    "setup_wall_seconds", "ttft_seconds", "decode_wall_seconds",
    "verification_wall_seconds", "total_wall_seconds",
    "host_peak_ram_mib", "host_peak_vram_mib", "display",
    "failure_reason", "receipt_sha256",
})
NULLABLE_MEASUREMENTS = (
    "input_tokens", "output_tokens", "setup_wall_seconds", "ttft_seconds",
    "decode_wall_seconds", "verification_wall_seconds", "total_wall_seconds",
    "host_peak_ram_mib", "host_peak_vram_mib", "display",
)
STAGE_WALL_FIELDS = (
    "setup_wall_seconds", "ttft_seconds", "decode_wall_seconds",
    "verification_wall_seconds",
)


def _canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


BENCHMARK_SHA256 = _sha256(_canonical({
    "target": TARGET,
    "verify_cmd": VERIFY_CMD,
    "cases": [
        {"id": case.id, "symbol": case.symbol,
         "function_source": FUNCTION_SOURCES[case.symbol],
         "goal": case.goal, "old": case.old,
         "alternatives": list(case.alternatives), "expected": case.expected}
        for case in CASES
    ],
}))


class _FixtureCTO(CTO):
    """Memoize read-only Git reads of the immutable disposable fixture repo."""

    def __init__(self, root: Path):
        super().__init__(root)
        self._git_cache: dict[tuple[str, ...], bytes] = {}

    def _git(self, *args: str) -> bytes:
        if args not in self._git_cache:
            self._git_cache[args] = super()._git(*args)
        return self._git_cache[args]


def _git(root: Path, *args: str, env: dict[str, str] | None = None) -> bytes:
    command = [
        "git", "--no-optional-locks", "-c", "core.autocrlf=false",
        "-c", "core.fsmonitor=false", "-c", "commit.gpgsign=false",
        "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
        "-C", str(root), *args,
    ]
    return subprocess.check_output(command, env=env, stderr=subprocess.PIPE, timeout=30)


def _fixture_repository(root: Path) -> str:
    files = {
        TARGET: FIXTURE_SOURCE,
        "AGENTS.md": "Offline fixture policy; no execution authority.\n",
        "llms.txt": "Offline fixture invariant; no dispatch.\n",
    }
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
    env = {key: value for key, value in os.environ.items()
           if key not in _GIT_REPO_OVERRIDE_VARS and not key.startswith("GIT_")}
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "Fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "Fixture",
        "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z",
        "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z",
    })
    _git(root, "init", "-q", env=env)
    _git(root, "add", "--", TARGET, "AGENTS.md", "llms.txt", env=env)
    _git(root, "commit", "-q", "--no-verify", "-m", "held-out choice fixture", env=env)
    return _git(root, "rev-parse", "--verify", "HEAD", env=env).decode("ascii").strip()


@lru_cache(maxsize=1)
def _prepared() -> tuple[str, tuple[tuple[EvalCase, object], ...]]:
    with tempfile.TemporaryDirectory(prefix="aios-choice-eval-") as tmp:
        root = Path(tmp)
        revision = _fixture_repository(root)
        cto = _FixtureCTO(root)
        entries = []
        for case in CASES:
            ticket = TaskTicket(case.id, case.id, "tier2_builder", [TARGET],
                                case.goal, [], VERIFY_CMD)
            catalog = prepare_catalog(
                cto, revision, ticket, case.symbol,
                tuple((case.old, alternative) for alternative in case.alternatives),
            )
            entries.append((case, catalog))
        return revision, tuple(entries)


def _task_text(case: EvalCase) -> str:
    options = "\n".join(f"{index}. {line.rstrip()}"
                        for index, line in enumerate(case.alternatives, 1))
    return (
        "Choose one numbered replacement for the exact line in this Python function.\n"
        f"Goal: {case.goal}\n"
        f"Function:\n```python\n{FUNCTION_SOURCES[case.symbol]}```\n"
        f"Exact line to replace:\n{case.old}"
        f"Alternatives (0 abstains):\n{options}\n"
    )


def _choice_prompt(case: EvalCase) -> str:
    return _task_text(case) + (
        "Return only the single complete canonical JSON choice object allowed by "
        "the supplied GBNF grammar, with no prose or code.\n"
    )


def _baseline_prompt(case: EvalCase) -> str:
    return _task_text(case) + (
        "Matched unconstrained baseline: return exactly one ASCII digit from 0 to "
        f"{len(case.alternatives)} and nothing else. No grammar is applied.\n"
    )


def build_plan() -> dict:
    """Export public prompts, pins and grammars without expected answers."""
    revision, prepared = _prepared()
    cases = []
    for case, catalog in prepared:
        choice_prompt = _choice_prompt(case)
        baseline_prompt = _baseline_prompt(case)
        choice_tokens = estimate_tokens(choice_prompt)
        baseline_tokens = estimate_tokens(baseline_prompt)
        if (choice_tokens > PINNED_PROMPT_TOKEN_BUDGET
                or baseline_tokens > PINNED_PROMPT_TOKEN_BUDGET):
            raise ValueError("prompt estimate exceeds pinned context budget")
        cases.append({
            "case_id": case.id,
            "symbol": case.symbol,
            "goal": case.goal,
            "function_source_sha256": _sha256(FUNCTION_SOURCES[case.symbol].encode("utf-8")),
            "old_sha256": _sha256(case.old.encode("utf-8")),
            "choice_count": len(case.alternatives),
            "choices": [
                {"number": index, "replacement": alternative,
                 "replacement_sha256": _sha256(alternative.encode("utf-8"))}
                for index, alternative in enumerate(case.alternatives, 1)
            ],
            "catalog_sha256": catalog.scope,
            "choice_grammar": catalog.grammar,
            "choice_reply_max_bytes": MAX_REPLY_BYTES,
            "choice_prompt": choice_prompt,
            "baseline_prompt": baseline_prompt,
            "estimated_choice_prompt_tokens": choice_tokens,
            "estimated_baseline_prompt_tokens": baseline_tokens,
        })
    return {
        "schema_version": 1,
        "kind": "EAA_HELD_OUT_CHOICE_EVALUATION_PLAN_NOT_DISPATCH",
        "scope": SCOPE,
        "scoring_definition": SCORE_DEFINITION,
        "rate_definition": RATE_DEFINITION,
        "fixture_kind": (
            "new controller-authored synthetic Python functions; not rejected "
            "FIFO or paired-statistics tickets"
        ),
        "benchmark_sha256": BENCHMARK_SHA256,
        "fixture_revision": revision,
        "fixture_target": TARGET,
        "fixture_source_sha256": _sha256(FIXTURE_SOURCE.encode("utf-8")),
        "model_pin": dict(MODEL_PIN),
        "runtime_pins": {arm: dict(pin) for arm, pin in RUNTIME_PINS.items()},
        "pinned_prompt_token_budget": PINNED_PROMPT_TOKEN_BUDGET,
        "prompt_token_count_method": "estimate_tokens character heuristic; not tokenizer output",
        "host_limits_mib": {"ram": RAM_CAP_MIB, "vram_internal": VRAM_CAPS_MIB["internal"],
                            "vram_external": VRAM_CAPS_MIB["external"]},
        "matched_arms": {
            "baseline": "same cases and numbered options; exact single ASCII digit; no grammar",
            "choice": "same cases and numbered options; exact canonical GBNF-constrained object",
        },
        "controls": [
            "known-good controller replies must score all cases verified",
            "negative fixture must account for wrong, abstained, invalid and missing replies",
        ],
        "cases": cases,
        "actual_local_model_invocations": 0,
        "model_run": False,
        "execution_authorized": False,
        "applied": False,
        "dispatch_authorized": False,
        "release_authorized": False,
        "decision": "HOLD",
        "approval": "AWAITING_HUMAN",
    }


def _classify(arm: str, case: EvalCase, catalog, reply: object) -> dict:
    if arm not in RUNTIME_PINS:
        raise ValueError("invalid arm")
    result = {"case_id": case.id, "classification": None, "status": "HOLD",
              "choice": None, "reason": None, "execution_authorized": False}
    if arm == "choice":
        out = resolve_choice(catalog, reply)
        if out["status"] == "SHADOW_CANDIDATE":
            result["status"] = "SHADOW_CANDIDATE"
            result["choice"] = out["choice"]
            if out["choice"] == case.expected:
                result["classification"] = "verified_correct"
            else:
                result["classification"] = "incorrect_choice"
                result["reason"] = "valid_choice_not_expected"
            return result
        reason = out.get("reason")
        result["reason"] = reason
        result["classification"] = "abstained" if reason == "abstained" else "invalid_format"
        return result
    allowed = {str(i).encode("ascii"): i for i in range(len(case.alternatives) + 1)}
    if type(reply) is not bytes or reply not in allowed:
        result["classification"] = "invalid_format"
        result["reason"] = "expected exact ascii index bytes"
        return result
    number = allowed[reply]
    if number == 0:
        result["classification"] = "abstained"
        result["reason"] = "abstained"
        return result
    result["status"] = "BASELINE_INDEX"
    result["choice"] = number
    if number == case.expected:
        result["classification"] = "verified_correct"
    else:
        result["classification"] = "incorrect_choice"
        result["reason"] = "valid_choice_not_expected"
    return result


def score_replies(arm: str, replies: dict[str, bytes]) -> dict:
    """Score exact captured replies with failure and abstention accounting."""
    if arm not in RUNTIME_PINS or type(replies) is not dict:
        raise ValueError("invalid arm or replies mapping")
    if any(type(key) is not str or key not in BY_ID for key in replies):
        raise ValueError("unknown case in replies")
    _, prepared = _prepared()
    results = []
    counts = {"verified_correct": 0, "incorrect_choice": 0, "abstained": 0,
              "invalid_format": 0, "missing_reply": 0}
    for case, catalog in prepared:
        if case.id not in replies:
            item = {"case_id": case.id, "classification": "missing_reply",
                    "status": "MISSING", "choice": None, "reason": "reply absent",
                    "execution_authorized": False}
        else:
            item = _classify(arm, case, catalog, replies[case.id])
        counts[item["classification"]] += 1
        results.append(item)
    return {
        "schema_version": 1,
        "kind": "EAA_HELD_OUT_CHOICE_EVALUATION_SCORE",
        "scope": "offline exact-reply scoring only; no execution or dispatch authority",
        "scoring_definition": SCORE_DEFINITION,
        "rate_definition": RATE_DEFINITION,
        "benchmark_sha256": BENCHMARK_SHA256,
        "arm": arm,
        "case_count": len(CASES),
        **counts,
        "not_verified": len(CASES) - counts["verified_correct"],
        "verified_tasks_per_minute": None,
        "execution_authorized": False,
        "applied": False,
        "model_run": False,
        "decision": "HOLD",
        "cases": results,
    }


def known_good_replies(arm: str) -> dict[str, bytes]:
    if arm not in RUNTIME_PINS:
        raise ValueError("invalid arm")
    _, prepared = _prepared()
    if arm == "baseline":
        return {case.id: str(case.expected).encode("ascii") for case, _ in prepared}
    return {case.id: catalog.reply(case.expected) for case, catalog in prepared}


def negative_fixture_replies(arm: str) -> dict[str, bytes]:
    """Synthetic scoring fixture: one wrong, abstain, invalid, missing; rest good."""
    if arm not in RUNTIME_PINS:
        raise ValueError("invalid arm")
    _, prepared = _prepared()
    good = known_good_replies(arm)
    replies = dict(good)
    case0, catalog0 = prepared[0]
    wrong = 1 if case0.expected != 1 else 2
    replies[case0.id] = (str(wrong).encode("ascii") if arm == "baseline"
                         else catalog0.reply(wrong))
    case1, catalog1 = prepared[1]
    replies[case1.id] = b"0" if arm == "baseline" else catalog1.reply(0)
    replies[prepared[2][0].id] = b"not-a-choice"
    del replies[prepared[3][0].id]
    return replies


def self_check() -> dict:
    known = {arm: score_replies(arm, known_good_replies(arm))
             for arm in ("baseline", "choice")}
    negative = {arm: score_replies(arm, negative_fixture_replies(arm))
                for arm in ("baseline", "choice")}
    expected_negative = {
        "verified_correct": len(CASES) - 4, "incorrect_choice": 1, "abstained": 1,
        "invalid_format": 1, "missing_reply": 1, "not_verified": 4,
    }
    for arm in ("baseline", "choice"):
        if (known[arm]["verified_correct"] != len(CASES)
                or any(known[arm][key] != 0 for key in
                       ("incorrect_choice", "abstained", "invalid_format",
                        "missing_reply", "not_verified"))):
            raise AssertionError("known-good control did not verify all cases")
        if any(negative[arm][key] != value
               for key, value in expected_negative.items()):
            raise AssertionError("negative fixture accounting mismatch")
        for score in (known[arm], negative[arm]):
            if (score["execution_authorized"] or score["applied"]
                    or score["model_run"] or score["decision"] != "HOLD"):
                raise AssertionError("scoring control escaped authority boundary")
    return {
        "schema_version": 1,
        "kind": "EAA_HELD_OUT_CHOICE_SCORER_SELF_CHECK",
        "scope": "deterministic scorer control only; no model or candidate execution",
        "scoring_definition": SCORE_DEFINITION,
        "rate_definition": RATE_DEFINITION,
        "benchmark_sha256": BENCHMARK_SHA256,
        "known_good_control": known,
        "negative_fixture_control": negative,
        "controls_passed": True,
        "actual_local_model_invocations": 0,
        "model_run": False,
        "execution_authorized": False,
        "dispatch_authorized": False,
        "decision": "HOLD",
        "approval": "AWAITING_HUMAN",
    }


def _finite_nonnegative(value: object) -> bool:
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def _validate_observation(observation: object, score: dict, arm: str) -> dict:
    if type(observation) is not dict or set(observation) != OBSERVATION_FIELDS:
        raise ValueError("observation fields must match the exact schema")
    model = observation["model"]
    if type(model) is not dict or model != MODEL_PIN:
        raise ValueError("observed model does not match exact pin")
    runtime = observation["runtime"]
    if type(runtime) is not dict or runtime != _runtime_pin(arm):
        raise ValueError("observed runtime does not match exact arm pin")
    invocations = observation["model_invocations"]
    if type(invocations) is not int or not 1 <= invocations <= len(CASES):
        raise ValueError("model_invocations must be an integer from 1 to case count")
    present_replies = len(CASES) - score["missing_reply"]
    if invocations < present_replies:
        raise ValueError("model_invocations is smaller than the reply count")
    for key in ("input_tokens", "output_tokens"):
        value = observation[key]
        if value is not None and (type(value) is not int or value < 0):
            raise ValueError(f"{key} must be a nonnegative integer or null")
    for key in (*STAGE_WALL_FIELDS, "total_wall_seconds",
                "host_peak_ram_mib", "host_peak_vram_mib"):
        value = observation[key]
        if value is not None and not _finite_nonnegative(value):
            raise ValueError(f"{key} must be finite nonnegative or null")
    wall = observation["total_wall_seconds"]
    if wall is not None and wall <= 0:
        raise ValueError("total_wall_seconds must be positive or null")
    if wall is not None:
        for key in STAGE_WALL_FIELDS:
            value = observation[key]
            if value is not None and value > wall:
                raise ValueError(f"{key} exceeds total_wall_seconds")
    display = observation["display"]
    if display not in (None, "internal", "external"):
        raise ValueError("display must be internal, external or null")
    ram = observation["host_peak_ram_mib"]
    vram = observation["host_peak_vram_mib"]
    if ram is not None and ram > RAM_CAP_MIB:
        raise ValueError("observed host RAM exceeds fixed ceiling")
    if vram is not None:
        cap = VRAM_CAPS_MIB.get(display, VRAM_CAPS_MIB["external"])
        if vram > cap:
            raise ValueError("observed host VRAM exceeds fixed ceiling")
    reason = observation["failure_reason"]
    if reason is not None:
        if (type(reason) is not str or not reason or reason != reason.strip()
                or len(reason) > 240
                or any(ord(char) < 32 or ord(char) == 127 for char in reason)):
            raise ValueError("failure_reason must be null or bounded single-line text")
    if score["not_verified"] and reason is None:
        raise ValueError("failure_reason required when any case is not verified")
    if not score["not_verified"] and reason is not None:
        raise ValueError("failure_reason must be null when all cases are verified")
    receipts = observation["receipt_sha256"]
    if (type(receipts) not in (list, tuple) or not 1 <= len(receipts) <= 16
            or any(type(item) is not str or len(item) != 64
                   or any(c not in "0123456789abcdef" for c in item)
                   for item in receipts)
            or len(set(receipts)) != len(receipts)):
        raise ValueError("one to sixteen unique lowercase SHA-256 receipt pins required")
    return dict(observation)


def build_run_record(arm: str, replies: dict[str, bytes],
                     observation: dict | None = None) -> dict:
    """Combine exact-reply scoring with pinned measurements or explicit nulls."""
    score = score_replies(arm, replies)
    if observation is None:
        return {
            **score,
            **{key: None for key in NULLABLE_MEASUREMENTS},
            "kind": "EAA_HELD_OUT_CHOICE_EVALUATION_RECORD",
            "evaluation_status": "NOT_RUN",
            "model_run": False,
            "actual_model": None,
            "actual_runtime": None,
            "model_invocations": 0,
            "failure_reason": None,
            "receipt_sha256": [],
            "null_measurement_fields": list(NULLABLE_MEASUREMENTS),
            "telemetry_gaps": list(NULLABLE_MEASUREMENTS),
            "dispatch_authorized": False,
            "release_authorized": False,
            "evidence_trust": "NO_RUN_RECORD",
        }
    checked = _validate_observation(observation, score, arm)
    wall = checked["total_wall_seconds"]
    metric = (round(score["verified_correct"] * 60.0 / wall, 6)
              if wall is not None else None)
    gaps = [key for key in NULLABLE_MEASUREMENTS if checked[key] is None]
    return {
        **score,
        "kind": "EAA_HELD_OUT_CHOICE_EVALUATION_RECORD",
        "evaluation_status": "INCOMPLETE_TELEMETRY" if gaps else "MEASURED",
        "model_run": True,
        "actual_model": dict(checked["model"]),
        "actual_runtime": dict(checked["runtime"]),
        "model_invocations": checked["model_invocations"],
        "input_tokens": checked["input_tokens"],
        "output_tokens": checked["output_tokens"],
        "setup_wall_seconds": checked["setup_wall_seconds"],
        "ttft_seconds": checked["ttft_seconds"],
        "decode_wall_seconds": checked["decode_wall_seconds"],
        "verification_wall_seconds": checked["verification_wall_seconds"],
        "total_wall_seconds": checked["total_wall_seconds"],
        "host_peak_ram_mib": checked["host_peak_ram_mib"],
        "host_peak_vram_mib": checked["host_peak_vram_mib"],
        "display": checked["display"],
        "failure_reason": checked["failure_reason"],
        "receipt_sha256": list(checked["receipt_sha256"]),
        "null_measurement_fields": list(gaps),
        "telemetry_gaps": list(gaps),
        "verified_tasks_per_minute": metric,
        "dispatch_authorized": False,
        "release_authorized": False,
        "evidence_trust": "CALLER_SUPPLIED_UNVERIFIED_RECORD",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", action="store_true", help="Print the deterministic public plan")
    parser.add_argument("--self-check", action="store_true", help="Run deterministic scorer controls")
    parser.add_argument("--score", choices=tuple(BY_ID), help="Classify one exact reply from stdin")
    parser.add_argument("--arm", choices=("baseline", "choice"), default=None)
    args = parser.parse_args(argv)
    if sum(bool(value) for value in (args.plan, args.self_check, args.score)) != 1:
        parser.error("choose exactly one of --plan, --self-check or --score")
    if args.arm is not None and not args.score:
        parser.error("--arm requires --score")
    if args.plan:
        result = build_plan()
    elif args.self_check:
        result = self_check()
    else:
        arm = args.arm or "choice"
        raw = sys.stdin.buffer.read(MAX_REPLY_BYTES + 1)
        _, prepared = _prepared()
        pair = next((case, catalog) for case, catalog in prepared if case.id == args.score)
        result = _classify(arm, pair[0], pair[1], raw) | {
            "arm": arm,
            "benchmark_sha256": BENCHMARK_SHA256,
            "scoring_definition": SCORE_DEFINITION,
            "rate_definition": RATE_DEFINITION,
            "execution_authorized": False,
            "applied": False,
            "model_run": False,
            "dispatch_authorized": False,
            "release_authorized": False,
            "decision": "HOLD",
            "approval": "AWAITING_HUMAN",
        }
    print(json.dumps(result, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
