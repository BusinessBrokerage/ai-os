"""Offline paired benchmark comparison; validates supplied evidence, never dispatches."""
from __future__ import annotations

import re
from typing import Any

MAX_SAMPLE_GAP_NS = 1_000_000_000
MAX_TASKS = 1000
MAX_SAMPLES = 100_000
MAX_INT = 2**63 - 1


def _integer(value: Any, minimum: int = 0) -> int:
    if type(value) is not int or not minimum <= value <= MAX_INT:
        raise ValueError("invalid bounded integer evidence")
    return value


def _digest(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value) or value == "0" * 64:
        raise ValueError("required evidence digest missing")
    return value


def _run(run: Any, mode: str) -> dict:
    if not isinstance(run, dict) or run.get("mode") != mode:
        raise ValueError("wrong or missing run mode")
    context = _digest(run.get("context_sha256"))
    run_receipt = _digest(run.get("run_receipt_sha256"))
    ceiling = run.get("vram_ceiling_mib")
    if type(ceiling) is not int or ceiling not in (4800, 5300):
        raise ValueError("missing display-specific VRAM ceiling")
    start = _integer(run.get("start_ns"))
    end = _integer(run.get("end_ns"), 1)
    if end <= start:
        raise ValueError("invalid batch interval")
    tasks = run.get("tasks")
    if not isinstance(tasks, list) or not 2 <= len(tasks) <= MAX_TASKS:
        raise ValueError("missing or too many tasks")
    identities, intervals, receipts = {}, [], set()
    counts = dict(input_tokens=0, output_tokens=0, cost_usd_micros=0)
    for task in tasks:
        if not isinstance(task, dict):
            raise ValueError("malformed task")
        ident = task.get("task_id")
        if not isinstance(ident, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", ident) or ident in identities:
            raise ValueError("missing or duplicate task identity")
        identities[ident] = (_digest(task.get("input_sha256")), _digest(task.get("verifier_sha256")))
        receipt = _digest(task.get("verification_receipt_sha256"))
        if receipt in receipts or task.get("verification_status") != "PASS":
            raise ValueError("duplicate or nonpassing verification evidence")
        receipts.add(receipt)
        a, b = _integer(task.get("start_ns")), _integer(task.get("end_ns"), 1)
        if not start <= a < b <= end:
            raise ValueError("task interval outside batch")
        intervals.append((a, b))
        for key in counts:
            counts[key] = _integer(counts[key] + _integer(task.get(key)))
    # Batch and task intervals must share one explicitly declared monotonic clock per run.
    if run.get("clock_scope") != "controller_monotonic_ns":
        raise ValueError("unmatched clock scope")
    intervals.sort()
    union, first, last = 0, *intervals[0]
    for a, b in intervals[1:]:
        if a >= last:
            union += last - first
            first, last = a, b
        else:
            last = max(last, b)
    union += last - first
    summed = sum(b - a for a, b in intervals)
    overlap = summed - union
    if (mode == "sequential" and overlap != 0) or (mode == "parallel" and overlap <= 0):
        raise ValueError("task intervals do not demonstrate requested mode")
    if run.get("telemetry_scope") != "whole_host_sampled":
        raise ValueError("missing whole-host sampled telemetry scope")
    samples = run.get("samples")
    if not isinstance(samples, list) or not 2 <= len(samples) <= MAX_SAMPLES:
        raise ValueError("missing or excessive telemetry samples")
    stamps, ram_peak, vram_peak = [], 0, 0
    for sample in samples:
        if not isinstance(sample, dict):
            raise ValueError("malformed telemetry")
        stamp = _integer(sample.get("stamp_ns"))
        if stamps and not 0 < stamp - stamps[-1] <= MAX_SAMPLE_GAP_NS:
            raise ValueError("unordered telemetry or sampling gap")
        stamps.append(stamp)
        ram_peak = max(ram_peak, _integer(sample.get("host_ram_mib"), 1))
        vram_peak = max(vram_peak, _integer(sample.get("host_vram_mib")))
    if not stamps[0] <= start < end <= stamps[-1]:
        raise ValueError("telemetry does not bracket batch")
    if start - stamps[0] > MAX_SAMPLE_GAP_NS or stamps[-1] - end > MAX_SAMPLE_GAP_NS:
        raise ValueError("telemetry extends beyond bounded run envelope")
    if ram_peak > 13500 or vram_peak > ceiling:
        raise ValueError("sampled resource ceiling exceeded")
    return dict(context=context, run_receipt=run_receipt, identities=identities,
                receipts=receipts, vram_ceiling_mib=ceiling, wall_ns=end-start,
                task_sum_ns=summed, task_union_ns=union,
                overlap_task_ns=overlap, verified_tasks=len(tasks),
                host_ram_sampled_peak_mib=ram_peak, host_vram_sampled_peak_mib=vram_peak,
                samples=len(samples), **counts)


def compare(sequential: Any, parallel: Any) -> dict:
    """Compare two complete supplied receipts; neither authenticate nor authorize."""
    base = dict(advisory_only=True, evidence_authenticated=False,
                authorizes_dispatch=False, authorizes_promotion=False)
    try:
        s, p = _run(sequential, "sequential"), _run(parallel, "parallel")
        if s["context"] != p["context"] or s["vram_ceiling_mib"] != p["vram_ceiling_mib"]:
            raise ValueError("incomparable execution context")
        if s["identities"] != p["identities"]:
            raise ValueError("task/input/verifier set differs")
        if s["run_receipt"] == p["run_receipt"] or s["receipts"] & p["receipts"]:
            raise ValueError("reused evidence across runs")
    except ValueError as exc:
        return dict(base, status="HOLD", reason=str(exc))
    private = {"context", "identities", "run_receipt", "receipts"}
    public = lambda data: {k: v for k, v in data.items() if k not in private}
    return dict(base, status="COMPARABLE_SUPPLIED_EVIDENCE",
                sequential=public(s), parallel=public(p),
                wall_time_saved_ns=s["wall_ns"] - p["wall_ns"],
                input_tokens_saved=s["input_tokens"] - p["input_tokens"],
                output_tokens_saved=s["output_tokens"] - p["output_tokens"],
                cost_usd_micros_saved=s["cost_usd_micros"] - p["cost_usd_micros"])
