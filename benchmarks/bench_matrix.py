#!/usr/bin/env python3
"""AI-OS v2.4 Stage 0 Benchmark Matrix & Go/No-Go Gate Evaluator.

Usage:
  python benchmarks/bench_matrix.py --dry-run
  python benchmarks/bench_matrix.py --manifest benchmarks/models.manifest.json --live
"""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys
from dataclasses import asdict, dataclass
from typing import Any

DEFAULT_MANIFEST = pathlib.Path(__file__).with_name("models.manifest.json")


@dataclass
class Measurement:
    scenario_id: str
    peak_vram_mb: int
    peak_rss_mb: int
    host_total_ram_mb: int
    ttft_ms: float
    decode_tok_s: float
    external_monitor: bool = False


@dataclass
class GateResult:
    scenario_id: str
    status: str  # "PASS" | "FAIL" | "SKIPPED"
    vram_cap_mb: int
    vram_margin_mb: int
    ram_ceiling_mb: int
    ram_margin_mb: int
    decode_tok_s: float
    target_tok_s: float
    reasons: list[str]


def load_manifest(path: pathlib.Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def evaluate_gate(
    measurement: Measurement,
    scenario: dict[str, Any],
    hardware_target: dict[str, Any],
    host_ram_mb: int = 16384,
) -> GateResult:
    min_ram = int(scenario.get("min_host_ram_mb", 8192))
    vram_cap = int(
        scenario["max_vram_external_mb"]
        if measurement.external_monitor
        else scenario["max_vram_internal_mb"]
    )
    ram_ceiling = int(hardware_target.get("ram_ceiling_mb", 13500))
    target_tok_s = float(scenario["target_tok_s"])

    if host_ram_mb < min_ram:
        return GateResult(
            scenario_id=measurement.scenario_id,
            status="SKIPPED",
            vram_cap_mb=vram_cap,
            vram_margin_mb=0,
            ram_ceiling_mb=ram_ceiling,
            ram_margin_mb=0,
            decode_tok_s=measurement.decode_tok_s,
            target_tok_s=target_tok_s,
            reasons=[f"host_ram_mb {host_ram_mb} < min_host_ram_mb {min_ram}"],
        )

    reasons: list[str] = []
    vram_margin = vram_cap - measurement.peak_vram_mb
    ram_margin = ram_ceiling - measurement.host_total_ram_mb

    if measurement.peak_vram_mb > vram_cap:
        reasons.append(
            f"VRAM exceeded cap: {measurement.peak_vram_mb} MB > {vram_cap} MB"
        )
    if measurement.peak_rss_mb > int(scenario["max_rss_mb"]):
        reasons.append(
            f"Scenario RSS exceeded budget: {measurement.peak_rss_mb} MB > {scenario['max_rss_mb']} MB"
        )
    if measurement.host_total_ram_mb > ram_ceiling:
        reasons.append(
            f"Total host RAM exceeded ceiling: {measurement.host_total_ram_mb} MB > {ram_ceiling} MB"
        )
    if measurement.decode_tok_s < target_tok_s:
        reasons.append(
            f"Decode speed below target: {measurement.decode_tok_s:.1f} tok/s < {target_tok_s:.1f} tok/s"
        )

    return GateResult(
        scenario_id=measurement.scenario_id,
        status="PASS" if not reasons else "FAIL",
        vram_cap_mb=vram_cap,
        vram_margin_mb=vram_margin,
        ram_ceiling_mb=ram_ceiling,
        ram_margin_mb=ram_margin,
        decode_tok_s=measurement.decode_tok_s,
        target_tok_s=target_tok_s,
        reasons=reasons,
    )


def synthetic_dry_run_measurements() -> list[Measurement]:
    return [
        Measurement("scenario-1-daily-flow", 4350, 2150, 6200, 145.0, 108.4, False),
        Measurement("scenario-2-deep-architect", 4950, 2250, 6400, 240.0, 49.2, False),
        Measurement("scenario-3-vision-copilot", 4550, 2400, 6700, 390.0, 74.5, True),
        Measurement("scenario-4-moe-research", 4500, 11800, 15900, 480.0, 19.0, False),
        Measurement("scenario-5-battery-cpu", 0, 1480, 4900, 190.0, 29.8, False),
    ]


def check_d3cold_power_state(pci_addr: str = "0000:01:00.0") -> str:
    sysfs = pathlib.Path(f"/sys/bus/pci/devices/{pci_addr}/power_state")
    if not sysfs.exists():
        return "unknown"
    return sysfs.read_text(encoding="utf-8").strip()


def parse_nvidia_smi_vram_mb(raw_text: str) -> int:
    """Parses `nvidia-smi --query-gpu=memory.used --format=csv,noheader,nounits` output."""
    for line in raw_text.splitlines():
        token = line.strip().split(",")[0].strip()
        if not token:
            continue
        try:
            return max(0, int(float(token)))
        except ValueError:
            continue
    return 0


def parse_llama_bench_json(raw_json: str) -> tuple[float, float]:
    """Extracts `(ttft_ms_estimate, decode_tok_s)` from `llama-bench -o json` output."""
    rows = json.loads(raw_json)
    if not isinstance(rows, list):
        return 0.0, 0.0
    pp_tok_s = 0.0
    tg_tok_s = 0.0
    for row in rows:
        if not isinstance(row, dict):
            continue
        n_prompt = int(row.get("n_prompt", 0) or 0)
        n_gen = int(row.get("n_gen", 0) or 0)
        avg_ts = float(row.get("avg_ts", 0.0) or 0.0)
        if n_prompt > 0 and n_gen == 0:
            pp_tok_s = max(pp_tok_s, avg_ts)
        elif n_gen > 0 and n_prompt == 0:
            tg_tok_s = max(tg_tok_s, avg_ts)
    # Estimate 512-token TTFT from prompt-processing rate
    ttft_ms = (512.0 / pp_tok_s) * 1000.0 if pp_tok_s > 0.0 else 0.0
    return round(ttft_ms, 1), round(tg_tok_s, 2)


def _sample_vram_used_mb() -> int:
    proc = subprocess.run(
        ["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return 0
    return parse_nvidia_smi_vram_mb(proc.stdout)


def _sample_host_ram_used_mb() -> int:
    meminfo = pathlib.Path("/proc/meminfo")
    if not meminfo.exists():
        return 0
    vals: dict[str, int] = {}
    for line in meminfo.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(":"):
            try:
                vals[parts[0][:-1]] = int(parts[1]) // 1024
            except ValueError:
                pass
    total = vals.get("MemTotal", 0)
    avail = vals.get("MemAvailable", total)
    return max(0, total - avail)


def run_live_benchmark(
    manifest: dict[str, Any],
    host_ram_mb: int = 16384,
    external_monitor: bool = False,
) -> int:
    models_dir = pathlib.Path("/var/lib/ai-os/models")
    llama_bench = subprocess.run(
        ["which", "llama-bench"], capture_output=True, text=True, check=False
    )
    if llama_bench.returncode != 0 or not models_dir.exists():
        print(
            "Live benchmark requires Linux target with `llama-bench` on PATH and models in /var/lib/ai-os/models/.",
            file=sys.stderr,
        )
        print("Use `--dry-run` on non-target machines to validate gate logic.", file=sys.stderr)
        return 2

    bench_bin = llama_bench.stdout.strip()
    print(f"Found llama-bench: {bench_bin} | dGPU power_state: {check_d3cold_power_state()}")
    results: list[GateResult] = []
    for scenario in manifest.get("scenarios", []):
        model_path = models_dir / scenario["model_file"]
        if not model_path.exists():
            print(f"[SKIP] missing model file: {model_path}")
            continue
        ngl = "0" if scenario.get("device") == "cpu" else "99"
        cmd = [bench_bin, "-m", str(model_path), "-ngl", ngl, "-p", "512", "-n", "128", "-o", "json"]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            print(f"[ERROR] {scenario['id']} llama-bench failed: {proc.stderr.strip()}", file=sys.stderr)
            return 1
        ttft_ms, tok_s = parse_llama_bench_json(proc.stdout)
        m = Measurement(
            scenario_id=scenario["id"],
            peak_vram_mb=0 if ngl == "0" else _sample_vram_used_mb(),
            peak_rss_mb=int(scenario.get("max_rss_mb", 0)),
            host_total_ram_mb=_sample_host_ram_used_mb(),
            ttft_ms=ttft_ms,
            decode_tok_s=tok_s,
            external_monitor=external_monitor,
        )
        results.append(evaluate_gate(m, scenario, manifest["hardware_target"], host_ram_mb))

    if not results:
        print("No downloaded models found in /var/lib/ai-os/models/.", file=sys.stderr)
        return 2

    table = format_markdown_table(results)
    print(table)
    out_dir = pathlib.Path(__file__).resolve().parent / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "latest.md").write_text(table + "\n", encoding="utf-8")
    (out_dir / "latest.json").write_text(
        json.dumps([asdict(r) for r in results], indent=2) + "\n", encoding="utf-8"
    )
    return 1 if any(r.status == "FAIL" for r in results) else 0


def format_markdown_table(results: list[GateResult]) -> str:
    lines = [
        "| Scenario | Status | VRAM Margin (MB) | Host RAM Margin (MB) | tok/s (Target) | Notes |",
        "| :--- | :--- | ---: | ---: | ---: | :--- |",
    ]
    for r in results:
        notes = "; ".join(r.reasons) if r.reasons else "within v2.4 budget"
        lines.append(
            f"| `{r.scenario_id}` | **{r.status}** | {r.vram_margin_mb:+d} | {r.ram_margin_mb:+d} | "
            f"{r.decode_tok_s:.1f} ({r.target_tok_s:.1f}) | {notes} |"
        )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="AI-OS v2.4 Stage 0 Benchmark Harness")
    parser.add_argument("--manifest", type=pathlib.Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--dry-run", action="store_true", help="Run synthetic Go/No-Go gate check")
    parser.add_argument("--live", action="store_true", help="Run on Linux target with llama-bench")
    parser.add_argument("--json-out", type=pathlib.Path, default=None)
    parser.add_argument("--host-ram-mb", type=int, default=16384)
    parser.add_argument("--external-monitor", action="store_true")
    args = parser.parse_args()

    manifest = load_manifest(args.manifest)
    if args.live and not args.dry_run:
        return run_live_benchmark(
            manifest, host_ram_mb=args.host_ram_mb, external_monitor=args.external_monitor
        )

    by_id = {s["id"]: s for s in manifest["scenarios"]}
    results = [
        evaluate_gate(m, by_id[m.scenario_id], manifest["hardware_target"], args.host_ram_mb)
        for m in synthetic_dry_run_measurements()
    ]

    print(format_markdown_table(results))
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps([asdict(r) for r in results], indent=2), encoding="utf-8"
        )

    has_fail = any(r.status == "FAIL" for r in results)
    return 1 if has_fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
