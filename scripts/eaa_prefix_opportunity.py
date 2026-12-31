"""Offline synthetic Forge prompt-prefix opportunity; no runtime cache observation."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace

from tools.ai_forge.engine import ForgeEngine
from tools.ai_forge.queue import TaskTicket


def _pair(left: str, right: str) -> dict:
    a, b = left.encode("utf-8"), right.encode("utf-8")
    n = 0
    while n < min(len(a), len(b)) and a[n] == b[n]:
        n += 1
    return {"first_bytes": len(a), "second_bytes": len(b), "common_prefix_bytes": n,
            "first_sha256": hashlib.sha256(a).hexdigest(),
            "second_sha256": hashlib.sha256(b).hexdigest(),
            "common_prefix_sha256": hashlib.sha256(a[:n]).hexdigest()}


def benchmark() -> dict:
    """Compare actual build_prompt output on five fixed synthetic contexts.

    Do not initialize a Forge queue, runtime ledger or execution backend. Only
    temporary synthetic policy/source are written; output contains counts and
    hashes, never prompt contents. Byte prefixes are not tokenizer prefixes.
    """
    with tempfile.TemporaryDirectory(prefix="aios-prefix-fixture-") as directory:
        root = Path(directory).resolve()
        target, policy = root / "example.py", root / "llms.txt"
        original_source = "# byte fixture \u03b1\u03b2\u03b3\nvalue = 1\n"
        original_policy = "FIXTURE_POLICY_ALPHA\n"
        target.write_text(original_source, encoding="utf-8")
        policy.write_text(original_policy, encoding="utf-8")
        engine = object.__new__(ForgeEngine)
        engine.repo_root = root
        engine.ledger = SimpleNamespace(learning_summary=lambda: {"failure_taxonomy": {}})
        ticket = TaskTicket("PREFIX-FIXTURE", "Synthetic retry", "tier2_builder", ["example.py"],
                            "FIXTURE_TASK_ALPHA", ["Keep fixture deterministic"], "python -B -m unittest")
        initial = engine.build_prompt(ticket)
        retry = engine.build_prompt(ticket, previous_error="FIXTURE_ERROR_ALPHA")
        pair = _pair(initial, retry)
        # Exact prefix of a same-task retry must reach unchanged source text.
        if pair["common_prefix_bytes"] < initial.encode("utf-8").index(original_source.encode("utf-8")) + len(original_source.encode("utf-8")):
            raise ValueError("synthetic retry prefix no longer reaches source")
        variants = {}
        target.write_text(original_source.replace("value = 1", "value = 2"), encoding="utf-8")
        variants["source_changed"] = _pair(initial, engine.build_prompt(ticket))
        target.write_text(original_source, encoding="utf-8")
        policy.write_text("FIXTURE_POLICY_BETA\n", encoding="utf-8")
        variants["policy_changed"] = _pair(initial, engine.build_prompt(ticket))
        policy.write_text(original_policy, encoding="utf-8")
        changed = replace(ticket, goal="FIXTURE_TASK_BETA")
        variants["task_changed"] = _pair(initial, engine.build_prompt(changed))
        if any(v["first_sha256"] == v["second_sha256"]
               or v["common_prefix_bytes"] >= pair["common_prefix_bytes"] for v in variants.values()):
            raise ValueError("changed synthetic context did not shorten exact prefix")
    return {"schema_version": 1, "scope": "PREFIX_OPPORTUNITY_ONLY",
            "source": "ForgeEngine.build_prompt; fixed synthetic inputs; stub ledger; UTF-8 bytes",
            "same_task_retry": pair, "changed_context": variants,
            "actual_cached_tokens": None, "actual_uncached_tokens": None,
            "cache_hit": None, "cost": None, "runtime_latency": None,
            "cache_enabled": None, "dispatch_authorized": False, "release_evidence": False}


if __name__ == "__main__":
    print(json.dumps(benchmark(), indent=2, allow_nan=False))
