#!/usr/bin/env python3
"""AI-OS v2.4 Stage 0 Benchmark Matrix & Go/No-Go Gate Evaluator.

Usage:
  python benchmarks/bench_matrix.py --dry-run
  python benchmarks/bench_matrix.py --manifest benchmarks/models.manifest.json --live

All measurements are fail-closed: missing tools, malformed output, or incomplete
samples produce ERROR/UNVERIFIED status, never zero or passing values.
"""

from __future__ import annotations

import argparse
import configparser
import hashlib
import http.client
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from typing import Any

DEFAULT_MANIFEST = pathlib.Path(__file__).with_name("models.manifest.json")

SAMPLING_INTERVAL_MS = 1000  # 1 second between samples during inference


class MeasurementError(Exception):
    """Raised when a required measurement cannot be obtained."""


@dataclass
class TelemetrySample:
    """Single instantaneous telemetry sample."""
    timestamp_ms: int
    vram_mb: int
    rss_mb: int
    host_ram_mb: int
    temp_c: float | None = None
    power_w: float | None = None


@dataclass
class TelemetrySeries:
    """Time-ordered telemetry samples collected during inference."""
    samples: list[TelemetrySample] = field(default_factory=list)
    interval_ms: int = SAMPLING_INTERVAL_MS
    start_ts: int = 0
    end_ts: int = 0

    @property
    def sample_count(self) -> int:
        return len(self.samples)

    @property
    def peak_vram_mb(self) -> int:
        return max((s.vram_mb for s in self.samples), default=0)

    @property
    def peak_rss_mb(self) -> int:
        return max((s.rss_mb for s in self.samples), default=0)

    @property
    def peak_host_ram_mb(self) -> int:
        return max((s.host_ram_mb for s in self.samples), default=0)

    @property
    def peak_temp_c(self) -> float | None:
        vals = [s.temp_c for s in self.samples if s.temp_c is not None]
        return max(vals) if vals else None

    @property
    def peak_power_w(self) -> float | None:
        vals = [s.power_w for s in self.samples if s.power_w is not None]
        return max(vals) if vals else None


@dataclass
class Provenance:
    """Immutable provenance record for a benchmark run."""
    model_sha256: str
    model_filename: str
    command_line: list[str]
    scenario_id: str
    kernel_version: str
    driver_version: str | None
    bazzite_release: str | None
    host_identifier: str
    external_monitor: bool


@dataclass
class Measurement:
    """Complete measurement record for one benchmark scenario."""
    scenario_id: str
    peak_vram_mb: int
    peak_rss_mb: int
    peak_host_ram_mb: int
    peak_temp_c: float | None
    peak_power_w: float | None
    sampling_interval_ms: int
    sample_count: int
    ttft_ms: float | None
    decode_tok_s: float
    external_monitor: bool
    provenance: Provenance
    sample_timeseries: list[TelemetrySample] = field(default_factory=list)
    model_load_ms: float | None = None
    routing_overhead_ms: float | None = None


@dataclass
class GateResult:
    scenario_id: str
    status: str  # "PASS" | "FAIL" | "SKIPPED" | "ERROR" | "UNVERIFIED"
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
    ram_margin = ram_ceiling - measurement.peak_host_ram_mb

    if measurement.peak_vram_mb > vram_cap:
        reasons.append(
            f"VRAM exceeded cap: {measurement.peak_vram_mb} MB > {vram_cap} MB"
        )
    if measurement.peak_rss_mb > int(scenario["max_rss_mb"]):
        reasons.append(
            f"Scenario RSS exceeded budget: {measurement.peak_rss_mb} MB > {scenario['max_rss_mb']} MB"
        )
    if measurement.peak_host_ram_mb > ram_ceiling:
        reasons.append(
            f"Total host RAM exceeded ceiling: {measurement.peak_host_ram_mb} MB > {ram_ceiling} MB"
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


def parse_nvidia_smi_vram_mb(raw_text: str) -> int:
    """Parses `nvidia-smi --query-gpu=memory.used --format=csv,noheader,nounits` output.

    Raises MeasurementError if no parseable value is found.
    """
    for line in raw_text.splitlines():
        token = line.strip().split(",")[0].strip()
        if not token:
            continue
        try:
            val = int(float(token))
            if val > 0:
                return val
        except ValueError:
            continue
    raise MeasurementError("nvidia-smi output contained no parseable VRAM value")


def parse_llama_bench_json(raw_json: str) -> tuple[None, float]:
    """Extract decode throughput. Batch output has no first-token timestamp.

    Raises MeasurementError if the JSON is malformed or missing required fields.
    """
    try:
        rows = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise MeasurementError(f"llama-bench JSON parse error: {exc}") from exc

    if not isinstance(rows, list) or not rows:
        raise MeasurementError("llama-bench output: expected non-empty JSON array")

    tg_tok_s = 0.0
    for row in rows:
        if not isinstance(row, dict):
            continue
        n_prompt = int(row.get("n_prompt", 0) or 0)
        n_gen = int(row.get("n_gen", 0) or 0)
        avg_ts = float(row.get("avg_ts", 0.0) or 0.0)
        if n_gen > 0 and n_prompt == 0:
            tg_tok_s = max(tg_tok_s, avg_ts)

    return None, round(tg_tok_s, 2)


def sample_vram_mb() -> int:
    """Sample current GPU VRAM usage via nvidia-smi.

    Raises MeasurementError if nvidia-smi is missing or output is unparseable.
    """
    try:
        proc = subprocess.run(
            ["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except FileNotFoundError:
        raise MeasurementError("nvidia-smi not found on PATH")
    except subprocess.TimeoutExpired:
        raise MeasurementError("nvidia-smi timed out")
    if proc.returncode != 0:
        raise MeasurementError(f"nvidia-smi failed with code {proc.returncode}: {proc.stderr.strip()}")
    return parse_nvidia_smi_vram_mb(proc.stdout)


def sample_host_ram_mb() -> int:
    """Sample current host RAM usage from /proc/meminfo.

    Raises MeasurementError if /proc/meminfo is missing or unparseable.
    """
    meminfo_path = pathlib.Path("/proc/meminfo")
    if not meminfo_path.exists():
        raise MeasurementError("/proc/meminfo not found")
    try:
        txt = meminfo_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise MeasurementError(f"cannot read /proc/meminfo: {exc}") from exc

    vals: dict[str, int] = {}
    for line in txt.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(":"):
            try:
                vals[parts[0][:-1]] = int(parts[1]) // 1024
            except ValueError:
                pass
    total = vals.get("MemTotal")
    avail = vals.get("MemAvailable")
    if total is None or avail is None:
        raise MeasurementError("MemTotal or MemAvailable missing from /proc/meminfo")
    return max(0, total - avail)


def sample_temp_c() -> float:
    """Sample GPU temperature via nvidia-smi.

    Raises MeasurementError if nvidia-smi is missing, fails, or returns
    unparseable output. Temperature is a required measurement; it must never
    silently degrade to None.
    """
    try:
        proc = subprocess.run(
            ["nvidia-smi", "--query-gpu=temperature.gpu", "--format=csv,noheader,nounits"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except FileNotFoundError:
        raise MeasurementError("nvidia-smi not found on PATH")
    except subprocess.TimeoutExpired:
        raise MeasurementError("nvidia-smi timed out")
    if proc.returncode != 0:
        raise MeasurementError(f"nvidia-smi failed with code {proc.returncode}: {proc.stderr.strip()}")
    for line in proc.stdout.splitlines():
        token = line.strip().split(",")[0].strip()
        if not token:
            continue
        try:
            return float(token)
        except ValueError:
            continue
    raise MeasurementError("nvidia-smi output contained no parseable temperature value")


def sample_power_w() -> float:
    """Sample GPU power draw via nvidia-smi.

    Raises MeasurementError if nvidia-smi is missing, fails, or returns
    unparseable output. Power is a required measurement; it must never
    silently degrade to None.
    """
    try:
        proc = subprocess.run(
            ["nvidia-smi", "--query-gpu=power.draw", "--format=csv,noheader,nounits"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except FileNotFoundError:
        raise MeasurementError("nvidia-smi not found on PATH")
    except subprocess.TimeoutExpired:
        raise MeasurementError("nvidia-smi timed out")
    if proc.returncode != 0:
        raise MeasurementError(f"nvidia-smi failed with code {proc.returncode}: {proc.stderr.strip()}")
    for line in proc.stdout.splitlines():
        token = line.strip().split(",")[0].strip()
        if not token:
            continue
        try:
            return float(token)
        except ValueError:
            continue
    raise MeasurementError("nvidia-smi output contained no parseable power value")


def process_rss_mb(pid: int, proc: pathlib.Path = pathlib.Path("/proc")) -> int:
    try:
        for line in (proc / str(pid) / "status").read_text().splitlines():
            fields = line.split()
            if len(fields) == 3 and fields[0] == "VmRSS:" and fields[2] == "kB":
                return (int(fields[1]) + 1023) // 1024
    except (OSError, ValueError) as exc:
        raise MeasurementError(f"Cannot read VmRSS for PID {pid}: {exc}") from exc
    raise MeasurementError(f"Missing VmRSS for PID {pid}")


def sample_all(pid: int | None = None) -> TelemetrySample:
    """Sample all telemetry metrics at once.

    Raises MeasurementError if any required sample (VRAM, RSS, host RAM,
    temperature, power) cannot be obtained. All five metrics are required;
    none may silently degrade to None.
    """
    vram = sample_vram_mb()
    rss = process_rss_mb(pid or os.getpid())
    total_ram = sample_host_ram_mb()
    temp = sample_temp_c()
    power = sample_power_w()
    return TelemetrySample(
        timestamp_ms=int(time.time() * 1000),
        vram_mb=vram,
        rss_mb=rss,
        host_ram_mb=total_ram,
        temp_c=temp,
        power_w=power,
    )


def sample_kernel_version() -> str:
    """Read kernel version from /proc/version."""
    try:
        return pathlib.Path("/proc/version").read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"


def sample_driver_version() -> str | None:
    """Read NVIDIA driver version via nvidia-smi."""
    try:
        proc = subprocess.run(
            ["nvidia-smi", "--query-gpu=driver_version", "--format=csv,noheader,nounits"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if proc.returncode != 0:
            return None
        return proc.stdout.strip().splitlines()[0].strip() if proc.stdout.strip() else None
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None


def sample_bazzite_release() -> str | None:
    """Read Bazzite OS release info if available."""
    for path in ("/etc/bazzite-release", "/etc/os-release"):
        try:
            txt = pathlib.Path(path).read_text(encoding="utf-8")
            for line in txt.splitlines():
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')
        except OSError:
            continue
    return None


def sample_host_identifier() -> str:
    """Read stable host identifier from /etc/machine-id or /var/lib/dbus/machine-id."""
    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            return pathlib.Path(p).read_text(encoding="utf-8").strip()[:16]
        except OSError:
            continue
    return "unknown"


def sample_model_sha256(model_path: pathlib.Path) -> str:
    """Compute SHA256 of a model file."""
    h = hashlib.sha256()
    with model_path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sample_during_inference(
    cmd: list[str],
    interval_ms: int = SAMPLING_INTERVAL_MS,
) -> tuple[TelemetrySeries, None, float]:
    """Run a subprocess while sampling telemetry at the given interval.

    Returns (TelemetrySeries, ttft_ms, decode_tok_s).

    Raises MeasurementError if the subprocess fails or sampling fails.
    """
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except FileNotFoundError as exc:
        raise MeasurementError(f"command not found: {cmd[0]}") from exc
    except OSError as exc:
        raise MeasurementError(f"failed to start process: {exc}") from exc

    samples: list[TelemetrySample] = []
    start_ts = int(time.time() * 1000)
    last_sample_ts = 0.0

    try:
        while True:
            # Check if process has exited
            ret = proc.poll()
            if ret is not None:
                break

            now = time.time()
            if now - last_sample_ts >= interval_ms / 1000.0:
                try:
                    sample = sample_all(proc.pid)
                except MeasurementError as exc:
                    proc.kill()
                    proc.wait()
                    raise MeasurementError(f"telemetry sampling failed: {exc}") from exc
                samples.append(sample)
                last_sample_ts = now

            time.sleep(0.05)  # 50ms poll interval for responsiveness

        stdout, stderr = proc.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise MeasurementError("llama-bench timed out") from None

    end_ts = int(time.time() * 1000)

    if proc.returncode != 0:
        raise MeasurementError(
            f"llama-bench exited with code {proc.returncode}: {stderr.strip()}"
        )

    ttft_ms, tok_s = parse_llama_bench_json(stdout)

    ts = TelemetrySeries(
        samples=samples,
        interval_ms=interval_ms,
        start_ts=start_ts,
        end_ts=end_ts,
    )
    return ts, ttft_ms, tok_s


def stream_completion(port: int, model: str) -> tuple[float, float]:
    """Time the first non-empty SSE content, including the HTTP round trip."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
    payload = json.dumps({"model": model, "prompt": "Count from one to one hundred.",
                          "stream": True, "n_predict": 128, "cache_prompt": False})
    first = None
    speed = 0.0
    try:
        start = time.monotonic()
        conn.request("POST", "/completion", payload, {"Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise MeasurementError(f"Completion HTTP {response.status}")
        for line in response:
            if not line.startswith(b"data:"):
                continue
            data = line[5:].strip()
            if data == b"[DONE]":
                break
            event = json.loads(data)
            if event.get("error"):
                raise MeasurementError(str(event["error"]))
            if first is None and event.get("content"):
                first = (time.monotonic() - start) * 1000
            if event.get("stop"):
                speed = float(event.get("timings", {}).get("predicted_per_second", 0))
                break
        if first is None or not 0 < speed < float("inf"):
            raise MeasurementError("Incomplete streamed content or decode timings")
        return first, speed
    finally:
        conn.close()


def router_request(port: int, path: str, model: str | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
    try:
        body = json.dumps({"model": model}) if model else None
        conn.request("POST" if model else "GET", path, body, {"Content-Type": "application/json"})
        response = conn.getresponse()
        if not 200 <= response.status < 300:
            raise MeasurementError(f"{path}: HTTP {response.status}")
        return json.load(response) if not model else None
    finally:
        conn.close()


def _wait_for_router_model(port: int, model: str, started: float) -> None:
    while True:
        rows = router_request(port, "/models")["data"]
        if any(row["id"] == model and row["status"]["value"] == "loaded" for row in rows):
            return
        if time.monotonic() - started > 120:
            raise MeasurementError("Model did not become ready")
        time.sleep(0.05)


def _collect_stream_samples(port: int, model: str, pid: int, samples: list[TelemetrySample]):
    with ThreadPoolExecutor(max_workers=1) as pool:
        request = pool.submit(stream_completion, port, model)
        while True:
            samples.append(sample_all(pid))
            try:
                return request.result(timeout=SAMPLING_INTERVAL_MS / 1000)
            except TimeoutError:
                if request.done():
                    raise


def sample_router(port: int, model: str, pid: int):
    """Route by file, time cold load separately and leave preloaded models alone."""
    started = time.monotonic()
    inventory = router_request(port, "/models")["data"]
    matches = [row for row in inventory if row["id"] == model]
    if len(matches) != 1:
        raise MeasurementError(f"Expected one router preset for {model}")
    state = matches[0]["status"]["value"]
    if state not in ("loaded", "unloaded"):
        raise MeasurementError(f"Router preset unavailable: {state}")
    cold = state == "unloaded"
    if port == 8080 and any(row["id"] != model and row["status"]["value"] != "unloaded"
                            for row in inventory):
        raise MeasurementError("Another GPU model is resident; refusing to replace it")
    routing_ms = (time.monotonic() - started) * 1000
    load_ms = None
    samples = []
    requested = False
    try:
        if cold:
            started = time.monotonic()
            router_request(port, "/models/load", model)
            requested = True
            _wait_for_router_model(port, model, started)
            load_ms = (time.monotonic() - started) * 1000
        start_ms = int(time.time() * 1000)
        ttft, speed = _collect_stream_samples(port, model, pid, samples)
        series = TelemetrySeries(samples=samples, interval_ms=SAMPLING_INTERVAL_MS,
                                 start_ts=start_ms, end_ts=int(time.time() * 1000))
        return series, ttft, speed, load_ms, routing_ms
    finally:
        if requested:
            router_request(port, "/models/unload", model)


def _executable(name: str, fallback: str) -> str:
    found = shutil.which(name)
    return found if found and os.path.isabs(found) else fallback


def resolve_scenario_variant(
    scenario: dict[str, Any],
    external_monitor: bool,
    total_vram_mb: int = 6144,
) -> dict[str, Any]:
    """Apply pinned external_variant metadata using the same VRAM threshold as hardware.rs."""
    ext = scenario.get("external_variant")
    if external_monitor and isinstance(ext, dict):
        max_vram = int(ext.get("max_total_vram_mb", 6144))
        if total_vram_mb <= max_vram:
            merged = dict(scenario)
            merged.update(ext)
            return merged
    return scenario


def parse_router_preset_ini(text: str) -> configparser.ConfigParser:
    """Parse llama-server router presets that include top-level `version = 1` before sections."""
    config = configparser.ConfigParser(interpolation=None)
    config.read_string(f"[__preamble__]\n{text}")
    return config


def verify_model_pin(model_path: pathlib.Path, expected_sha: str, actual_sha: str) -> None:
    """Fail closed unless expected_sha is a 64-hex pin matching the measured file digest."""
    expected = expected_sha.strip().lower()
    actual = actual_sha.strip().lower()
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        raise MeasurementError(f"Missing or invalid SHA256 pin for {model_path.name}: {expected_sha!r}")
    if actual != expected:
        raise MeasurementError(
            f"SHA256 mismatch for {model_path.name}: expected {expected}, got {actual}"
        )


def _prepare_live_scenario(
    models_dir: pathlib.Path,
    scenario: dict[str, Any],
    host_ram_mb: int,
    external_monitor: bool,
    total_vram_mb: int = 6144,
) -> tuple[pathlib.Path, str, int, str, Provenance, dict[str, Any]] | None:
    active = resolve_scenario_variant(scenario, external_monitor, total_vram_mb)
    model_path = models_dir / active["model_file"]
    if host_ram_mb < active["min_host_ram_mb"]:
        print(f"[SKIP] insufficient RAM for {active['id']}", file=sys.stderr)
        return None
    if not model_path.exists():
        print(f"[SKIP] missing model file: {model_path}", file=sys.stderr)
        return None

    device = "cpu" if active["device"] == "cpu" else "gpu"
    port = 8081 if device == "cpu" else 8080
    service = f"ai-{device}-router.service"
    provenance = Provenance(
        model_sha256=sample_model_sha256(model_path),
        model_filename=active["model_file"],
        command_line=[service, f"http://127.0.0.1:{port}/completion", str(model_path)],
        scenario_id=active["id"],
        kernel_version=sample_kernel_version(),
        driver_version=sample_driver_version(),
        bazzite_release=sample_bazzite_release(),
        host_identifier=sample_host_identifier(),
        external_monitor=external_monitor,
    )
    return model_path, device, port, service, provenance, active


def _failed_live_gate(
    scenario: dict[str, Any],
    manifest: dict[str, Any],
    host_ram_mb: int,
    external_monitor: bool,
    provenance: Provenance,
    error: Exception,
) -> GateResult:
    print(f"[ERROR] {scenario['id']}: {error}", file=sys.stderr)
    measurement = Measurement(
        scenario_id=scenario["id"],
        peak_vram_mb=0,
        peak_rss_mb=0,
        peak_host_ram_mb=0,
        peak_temp_c=None,
        peak_power_w=None,
        sampling_interval_ms=SAMPLING_INTERVAL_MS,
        sample_count=0,
        ttft_ms=0.0,
        decode_tok_s=0.0,
        external_monitor=external_monitor,
        provenance=provenance,
    )
    result = evaluate_gate(measurement, scenario, manifest["hardware_target"], host_ram_mb)
    result.status = "ERROR"
    result.reasons.insert(0, str(error))
    return result


def _read_live_total_vram_mb(
    hw_json_path: pathlib.Path = pathlib.Path("/run/ai-os/hardware.json"),
) -> int | None:
    if not hw_json_path.is_file():
        return None
    try:
        hw_info = json.loads(hw_json_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise MeasurementError(f"Unreadable or invalid hardware JSON {hw_json_path}: {exc}") from exc
    if not isinstance(hw_info, dict):
        raise MeasurementError(
            f"Invalid hardware JSON schema in {hw_json_path}: expected object, got {type(hw_info).__name__}"
        )
    measured = hw_info.get("total_vram_mb")
    if isinstance(measured, int) and not isinstance(measured, bool) and measured > 0:
        return measured
    raise MeasurementError(
        f"Invalid or missing total_vram_mb in {hw_json_path}: {measured!r}"
    )


def _missing_vram_provenance(scenario: dict[str, Any], external_monitor: bool) -> Provenance:
    """Build provenance for a fail-closed scenario lacking measured VRAM."""
    return Provenance(
        model_sha256="",
        model_filename=str(scenario.get("model_file", "")),
        command_line=[],
        scenario_id=str(scenario.get("id", "unknown")),
        kernel_version=sample_kernel_version(),
        driver_version=sample_driver_version(),
        bazzite_release=sample_bazzite_release(),
        host_identifier=sample_host_identifier(),
        external_monitor=external_monitor,
    )


def _execute_live_sample(
    model_path: pathlib.Path,
    device: str,
    port: int,
    service: str,
    provenance: Provenance,
    active: dict[str, Any],
    systemctl: str,
) -> tuple[Any, float, float, float, float]:
    """Verify model pin, active router PID, and preset match, then sample router."""
    verify_model_pin(model_path, str(active.get("sha256", "")), provenance.model_sha256)
    pid = int(subprocess.check_output(
        [systemctl, "show", "-p", "MainPID", "--value", service], timeout=5))
    if pid <= 0:
        raise MeasurementError(f"{service} inactive")
    preset = active["id"].split("-", 2)[2]
    preset_text = pathlib.Path(f"/run/ai-os/{device}_preset.ini").read_text(encoding="utf-8")
    config = parse_router_preset_ini(preset_text)
    if config.get(preset, "model", fallback=None) != str(model_path):
        raise MeasurementError(f"Preset {preset} does not match {model_path}")
    return sample_router(port, preset, pid)


def _manifest_target_vram_mb(manifest: dict[str, Any]) -> int | None:
    """Extract configured target VRAM (MB) from manifest hardware_target without hardcoding."""
    target = manifest.get("hardware_target")
    if not isinstance(target, dict):
        return None
    for key in ("total_vram_mb", "vram_mb"):
        val = target.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            return val
    gpu_desc = target.get("gpu")
    if isinstance(gpu_desc, str):
        import re

        match = re.search(r"(?<![-\d,])([1-9]\d{0,2}(?:,\d{3})*|[1-9]\d*)\s*MB\b", gpu_desc, flags=re.IGNORECASE)
        if match:
            try:
                parsed = int(match.group(1).replace(",", ""))
            except ValueError:
                return None
            if parsed > 0:
                return parsed
    return None


def _run_single_live_scenario(
    scenario: dict[str, Any],
    manifest: dict[str, Any],
    models_dir: pathlib.Path,
    host_ram_mb: int,
    external_monitor: bool,
    systemctl: str,
    total_vram_mb: int | None,
    hw_error: MeasurementError | None,
) -> tuple[GateResult | None, Measurement | None]:
    """Prepare, execute, and evaluate a single live benchmark scenario."""
    needs_measured_vram = external_monitor and isinstance(scenario.get("external_variant"), dict)
    if needs_measured_vram and (hw_error is not None or total_vram_mb is None):
        err = hw_error or MeasurementError(
            "Missing measured total_vram_mb in /run/ai-os/hardware.json for external-display variant"
        )
        empty_prov = _missing_vram_provenance(scenario, external_monitor)
        return _failed_live_gate(scenario, manifest, host_ram_mb, external_monitor, empty_prov, err), None

    if total_vram_mb is not None:
        effective_vram = total_vram_mb
    else:
        manifest_vram = _manifest_target_vram_mb(manifest)
        if hw_error is not None or manifest_vram is None:
            err = hw_error or MeasurementError(
                "Missing measured total_vram_mb and manifest hardware_target VRAM"
            )
            empty_prov = _missing_vram_provenance(scenario, external_monitor)
            return _failed_live_gate(scenario, manifest, host_ram_mb, external_monitor, empty_prov, err), None
        effective_vram = manifest_vram
    prepared = _prepare_live_scenario(
        models_dir, scenario, host_ram_mb, external_monitor, effective_vram
    )
    if prepared is None:
        return None, None
    model_path, device, port, service, provenance, active = prepared

    print(f"[RUN] {active['id']}: {active['model_file']}")
    try:
        series, ttft_ms, tok_s, load_ms, routing_ms = _execute_live_sample(
            model_path, device, port, service, provenance, active, systemctl
        )
    except (MeasurementError, OSError, ValueError, KeyError, TypeError, configparser.Error,
            subprocess.SubprocessError, http.client.HTTPException) as exc:
        return _failed_live_gate(active, manifest, host_ram_mb, external_monitor, provenance, exc), None

    measurement = Measurement(
        scenario_id=scenario["id"],
        peak_vram_mb=series.peak_vram_mb,
        peak_rss_mb=series.peak_rss_mb,
        peak_host_ram_mb=series.peak_host_ram_mb,
        peak_temp_c=series.peak_temp_c,
        peak_power_w=series.peak_power_w,
        sampling_interval_ms=series.interval_ms,
        sample_count=series.sample_count,
        ttft_ms=ttft_ms,
        decode_tok_s=tok_s,
        external_monitor=external_monitor,
        provenance=provenance,
        sample_timeseries=series.samples,
        model_load_ms=load_ms,
        routing_overhead_ms=routing_ms,
    )
    return evaluate_gate(measurement, scenario, manifest["hardware_target"], host_ram_mb), measurement


def _write_live_benchmark_results(
    results: list[GateResult],
    measurements: dict[str, Any],
) -> None:
    """Print the Markdown summary table and persist benchmark artifacts."""
    table = format_markdown_table(results)
    print(table)
    out_dir = pathlib.Path(__file__).resolve().parent / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "latest.md").write_text(table + "\n", encoding="utf-8")
    (out_dir / "latest.json").write_text(
        json.dumps([asdict(r) for r in results], indent=2) + "\n", encoding="utf-8"
    )
    detail = {
        "schema_version": "2.4.0",
        "results": [asdict(r) for r in results],
        "measurements": measurements,
        "sample_timeseries": {key: m["sample_timeseries"] for key, m in measurements.items()},
    }
    (out_dir / "latest_detail.json").write_text(
        json.dumps(detail, indent=2), encoding="utf-8"
    )


def run_live_benchmark(
    manifest: dict[str, Any],
    host_ram_mb: int = 16384,
    external_monitor: bool = False,
) -> int:
    models_dir = pathlib.Path("/var/lib/ai-os/models")
    if not sys.platform.startswith("linux") or not models_dir.exists():
        print(
            "Live benchmark requires Linux routers and models in /var/lib/ai-os/models/.",
            file=sys.stderr,
        )
        print("Use `--dry-run` on non-target machines to validate gate logic.", file=sys.stderr)
        return 2

    measurements: dict[str, Any] = {}
    results: list[GateResult] = []
    systemctl = _executable("systemctl", "/usr/bin/systemctl")
    hw_error: MeasurementError | None = None
    total_vram_mb: int | None = None
    try:
        total_vram_mb = _read_live_total_vram_mb()
    except MeasurementError as exc:
        hw_error = exc

    for scenario in manifest.get("scenarios", []):
        result, measurement = _run_single_live_scenario(
            scenario, manifest, models_dir, host_ram_mb,
            external_monitor, systemctl, total_vram_mb, hw_error,
        )
        if result is not None:
            results.append(result)
        if measurement is not None:
            measurements[measurement.scenario_id] = asdict(measurement)

    if not results:
        print("No models found in /var/lib/ai-os/models/.", file=sys.stderr)
        return 2

    _write_live_benchmark_results(results, measurements)
    return 1 if any(r.status in ("FAIL", "ERROR") for r in results) else 0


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


def synthetic_dry_run_measurements() -> list[Measurement]:
    """Return synthetic (dry-run) measurements for offline validation.

    These are clearly marked as synthetic and do not represent real hardware
    measurements. Used only to verify gate logic on non-target machines.
    """
    provenance = Provenance(
        model_sha256="synthetic-dry-run",
        model_filename="synthetic.gguf",
        command_line=["llama-bench", "-m", "synthetic.gguf", "-p", "512", "-n", "128", "-o", "json"],
        scenario_id="dry-run",
        kernel_version="synthetic",
        driver_version=None,
        bazzite_release=None,
        host_identifier="synthetic-host",
        external_monitor=False,
    )
    return [
        Measurement(
            scenario_id="scenario-1-daily-flow",
            peak_vram_mb=4350,
            peak_rss_mb=2150,
            peak_host_ram_mb=6200,
            peak_temp_c=None,
            peak_power_w=None,
            sampling_interval_ms=SAMPLING_INTERVAL_MS,
            sample_count=60,
            ttft_ms=145.0,
            decode_tok_s=108.4,
            external_monitor=False,
            provenance=provenance,
        ),
        Measurement(
            scenario_id="scenario-2-deep-architect",
            peak_vram_mb=4950,
            peak_rss_mb=2250,
            peak_host_ram_mb=6400,
            peak_temp_c=None,
            peak_power_w=None,
            sampling_interval_ms=SAMPLING_INTERVAL_MS,
            sample_count=120,
            ttft_ms=240.0,
            decode_tok_s=49.2,
            external_monitor=False,
            provenance=provenance,
        ),
        Measurement(
            scenario_id="scenario-3-vision-copilot",
            peak_vram_mb=4550,
            peak_rss_mb=2400,
            peak_host_ram_mb=6700,
            peak_temp_c=None,
            peak_power_w=None,
            sampling_interval_ms=SAMPLING_INTERVAL_MS,
            sample_count=90,
            ttft_ms=390.0,
            decode_tok_s=74.5,
            external_monitor=True,
            provenance=provenance,
        ),
        Measurement(
            scenario_id="scenario-4-moe-research",
            peak_vram_mb=4500,
            peak_rss_mb=11800,
            peak_host_ram_mb=15900,
            peak_temp_c=None,
            peak_power_w=None,
            sampling_interval_ms=SAMPLING_INTERVAL_MS,
            sample_count=240,
            ttft_ms=480.0,
            decode_tok_s=19.0,
            external_monitor=False,
            provenance=provenance,
        ),
        Measurement(
            scenario_id="scenario-5-battery-cpu",
            peak_vram_mb=0,
            peak_rss_mb=1480,
            peak_host_ram_mb=4900,
            peak_temp_c=None,
            peak_power_w=None,
            sampling_interval_ms=SAMPLING_INTERVAL_MS,
            sample_count=190,
            ttft_ms=190.0,
            decode_tok_s=29.8,
            external_monitor=False,
            provenance=provenance,
        ),
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description="AI-OS v2.4 Stage 0 Benchmark Harness")
    parser.add_argument("--manifest", type=pathlib.Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--dry-run", action="store_true", help="Run synthetic Go/No-Go gate check")
    parser.add_argument("--live", action="store_true", help="Stream from Linux llama-server routers")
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

    print("[DRY-RUN] Synthetic measurements - not from live hardware")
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
