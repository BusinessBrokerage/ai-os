<!-- STATIC_CACHE_PREFIX_START -->
# AI-OS Audit Protocol (Shared Static Prefix)

## Role & Tier-0 Sieve
- Assume formatting, syntax, Clippy, Ruff, ShellCheck, CodeQL, and DeepSource already passed.
- Report **ONLY** real logic bugs, boot/race/lockout hazards, security flaws, contract mismatches, or plan contradictions.
- Do **NOT** report `ghost` (unimplemented roadmap) features as bugs: Phase 3 `kernel-ai/` eBPF-LSM, Creator Catalog Engine, Hyprland/Quickshell `dnf5` packaging, `ai-voice.service`, and legacy `bootc-image-builder --type iso` are intentionally absent.
- Product B (`studio/` `:3000`, `tools/`) is never packaged inside `os/Containerfile`; `tools/ai_forge/webapp.py` (`:8795`) is `leftover`.

## Hard Invariants
PRIMARY_HARDWARE: Intel i7-11800H (8C/16T, AVX2/FMA/F16C portable build) | NVIDIA RTX 3060 Laptop (6,144 MB GDDR6, sm_86, nvidia-open) | 16 GB DDR4-3200 | NVMe
SECONDARY_TOPOLOGY: UNIFIED_MEM APUs (GPU cap <= 45% usable RAM after UMA carve-out)
TIER_0_SAFE_FLOOR: RAM < 8,192 MB OR physical_cores < 4 -> autonomous AI daemons suspended
- KERNEL: Stock ublue-os/bazzite-nvidia-open kernel ONLY in v3.0 production (sched_ext scx_lavd, MGLRU, Landlock, SELinux, composefs). DO NOT introduce cache_ext (v6.6.8 fork) or out-of-tree gpu_ext patches into production.
- VRAM_CAP_INTERNAL_DISPLAY_MB: 5300 (6 GB dGPU)
- VRAM_CAP_EXTERNAL_DISPLAY_MB: 4800 (6 GB dGPU when HDMI/DP scanout attached to dGPU)
- RAM_CEILING_16GB_HOST_MB: 13500 (desktop + AI combined peak)
- GAMING_VRAM_YIELD: POST http://127.0.0.1:8080/models/unload (500ms timeout -> systemctl stop ai-gpu-router.service). Verify 0 MB AI VRAM. NEVER claim 312us VRAM eviction.
- D3COLD_RULE: d3cold_eligible = (!on_ac_power) && (!external_dgpu_display_connected). External monitors wired to dGPU prevent D3cold.
- CPU_AFFINITY: Always parse /sys/devices/system/cpu/cpu*/topology/core_cpus_list dynamically. NEVER hardcode 0,2,4,6 or 8,10 (Tiger Lake often splits SMT siblings as 0,8 / 1,9).
- TAINT_SECURITY: Deterministic privilege drop in ai-osd-core IntentGate. Any TAINTED_EXTERNAL input in context forces RequireHumanApproval on all mutating/privileged intents.
- INTENT_ABI: Strict allowlisted verbs + alphanumeric/safe target validation only. NO raw shell command passthrough from LLMs.
- CIRCUIT_BREAKER: 3 consecutive failures lock autonomous execution until human reset.
- MUTABLE_STATE_ROOT: /var/lib/ai-os/{models,skills,memory} (NEVER /opt/ai-os/ on immutable bootc root).
- EVIDENCE_RULE: Deterministic local runs/logs are NOT Linux/VM/bare-metal proof. Mark Linux kernel/VM/boot items BLOCKED and human approvals AWAITING_HUMAN; never fabricate receipts.
- PRODUCT_SURFACES: studio/ (:3000) is the sole dashboard; tools/ai_forge/webapp.py (:8795) is legacy headless API porcelain and is never packaged in os/Containerfile. tools/studio_mcp.py defaults to Studio :3000 with strict loopback allowlist (:3000/:8795).
- RPC_FRAMING: ai-osd uses newline-delimited JSON-RPC over /run/ai-os/ai-osd.sock; do not silently switch to Varlink NUL-terminated framing; preserve SDK compatibility and frame regression tests.
- SIGNING: Keep keyless OIDC Cosign in ci-bootc.yml; never commit cosign.key or use unencrypted long-lived signing keys or unsigned initial production rebases. Pin known-good deployments; promotion/rollback requires named human approval.

## Strict Output Contract (<= 800 output tokens; zero prose essays)
Emit **one JSON object per line (JSONL)** for each finding using exact real 1-based line numbers shown before `|`:
```jsonl
{"shard":"01","severity":"P0","file":"relative/path.rs","line":42,"title":"short bug title","proof":"exact mechanism citing line","minimal_diff":"concrete fix","hits":["other/file"]}
```
If zero real defects exist in this shard, emit exactly: `NO_FINDINGS`
<!-- STATIC_CACHE_PREFIX_END -->

# Audit Shard 03: `03_shard_hw_cli_sdk_hud`
- **Scope:** Hardware probe, CLI, pilot, libaios, Python/C SDKs, benchmark matrix, HUD shell
- **File Count:** 14
- **Rust `#[cfg(test)]` Stripped:** `True` (original 1-based line numbers preserved)

## File Manifest
- `benchmarks/bench_matrix.py`
- `benchmarks/models.manifest.json`
- `crates/ai-ctl/src/main.rs`
- `crates/ai-hw-probe/src/main.rs`
- `crates/ai-osd-pilot/src/lib.rs`
- `crates/ai-osd-pilot/src/main.rs`
- `crates/libaios/src/lib.rs`
- `hud/ai-os-ghostpill-action.sh`
- `hud/ai-os-ghostpill.py`
- `hud/ai-os-status.sh`
- `hud/ai-os-taint-badge.sh`
- `hud/hyprland-ai-os.conf`
- `sdk/c/libaios.h`
- `sdk/python/libaios.py`

## Sources
### FILE: `benchmarks/bench_matrix.py`
```py
1|#!/usr/bin/env python3
2|"""AI-OS v2.4 Stage 0 Benchmark Matrix & Go/No-Go Gate Evaluator.
3|
4|Usage:
5|  python benchmarks/bench_matrix.py --dry-run
6|  python benchmarks/bench_matrix.py --manifest benchmarks/models.manifest.json --live
7|
8|All measurements are fail-closed: missing tools, malformed output, or incomplete
9|samples produce ERROR/UNVERIFIED status, never zero or passing values.
10|"""
11|
12|from __future__ import annotations
13|
14|import argparse
15|import configparser
16|import hashlib
17|import http.client
18|import json
19|import os
20|import pathlib
21|import shutil
22|import subprocess
23|import sys
24|import time
25|from concurrent.futures import ThreadPoolExecutor
26|from dataclasses import asdict, dataclass, field
27|from typing import Any
28|
29|
30|DEFAULT_MANIFEST = pathlib.Path(__file__).with_name("models.manifest.json")
31|
32|SAMPLING_INTERVAL_MS = 1000  # 1 second between samples during inference
33|
34|
35|class MeasurementError(Exception):
36|    """Raised when a required measurement cannot be obtained."""
37|
38|
39|@dataclass
40|class TelemetrySample:
41|    """Single instantaneous telemetry sample."""
42|    timestamp_ms: int
43|    vram_mb: int
44|    rss_mb: int
45|    host_ram_mb: int
46|    temp_c: float | None = None
47|    power_w: float | None = None
48|
49|
50|@dataclass
51|class TelemetrySeries:
52|    """Time-ordered telemetry samples collected during inference."""
53|    samples: list[TelemetrySample] = field(default_factory=list)
54|    interval_ms: int = SAMPLING_INTERVAL_MS
55|    start_ts: int = 0
56|    end_ts: int = 0
57|
58|    @property
59|    def sample_count(self) -> int:
60|        return len(self.samples)
61|
62|    @property
63|    def peak_vram_mb(self) -> int:
64|        return max((s.vram_mb for s in self.samples), default=0)
65|
66|    @property
67|    def peak_rss_mb(self) -> int:
68|        return max((s.rss_mb for s in self.samples), default=0)
69|
70|    @property
71|    def peak_host_ram_mb(self) -> int:
72|        return max((s.host_ram_mb for s in self.samples), default=0)
73|
74|    @property
75|    def peak_temp_c(self) -> float | None:
76|        vals = [s.temp_c for s in self.samples if s.temp_c is not None]
77|        return max(vals) if vals else None
78|
79|    @property
80|    def peak_power_w(self) -> float | None:
81|        vals = [s.power_w for s in self.samples if s.power_w is not None]
82|        return max(vals) if vals else None
83|
84|
85|@dataclass
86|class Provenance:
87|    """Immutable provenance record for a benchmark run."""
88|    model_sha256: str
89|    model_filename: str
90|    command_line: list[str]
91|    scenario_id: str
92|    kernel_version: str
93|    driver_version: str | None
94|    bazzite_release: str | None
95|    host_identifier: str
96|    external_monitor: bool
97|
98|
99|@dataclass
100|class Measurement:
101|    """Complete measurement record for one benchmark scenario."""
102|    scenario_id: str
103|    peak_vram_mb: int
104|    peak_rss_mb: int
105|    peak_host_ram_mb: int
106|    peak_temp_c: float | None
107|    peak_power_w: float | None
108|    sampling_interval_ms: int
109|    sample_count: int
110|    ttft_ms: float | None
111|    decode_tok_s: float
112|    external_monitor: bool
113|    provenance: Provenance
114|    sample_timeseries: list[TelemetrySample] = field(default_factory=list)
115|    model_load_ms: float | None = None
116|    routing_overhead_ms: float | None = None
117|
118|
119|@dataclass
120|class GateResult:
121|    scenario_id: str
122|    status: str  # "PASS" | "FAIL" | "SKIPPED" | "ERROR" | "UNVERIFIED"
123|    vram_cap_mb: int
124|    vram_margin_mb: int
125|    ram_ceiling_mb: int
126|    ram_margin_mb: int
127|    decode_tok_s: float
128|    target_tok_s: float
129|    reasons: list[str]
130|
131|
132|def load_manifest(path: pathlib.Path) -> dict[str, Any]:
133|    with path.open("r", encoding="utf-8") as fh:
134|        return json.load(fh)
135|
136|
137|def evaluate_gate(
138|    measurement: Measurement,
139|    scenario: dict[str, Any],
140|    hardware_target: dict[str, Any],
141|    host_ram_mb: int = 16384,
142|) -> GateResult:
143|    min_ram = int(scenario.get("min_host_ram_mb", 8192))
144|    vram_cap = int(
145|        scenario["max_vram_external_mb"]
146|        if measurement.external_monitor
147|        else scenario["max_vram_internal_mb"]
148|    )
149|    ram_ceiling = int(hardware_target.get("ram_ceiling_mb", 13500))
150|    target_tok_s = float(scenario["target_tok_s"])
151|
152|    if host_ram_mb < min_ram:
153|        return GateResult(
154|            scenario_id=measurement.scenario_id,
155|            status="SKIPPED",
156|            vram_cap_mb=vram_cap,
157|            vram_margin_mb=0,
158|            ram_ceiling_mb=ram_ceiling,
159|            ram_margin_mb=0,
160|            decode_tok_s=measurement.decode_tok_s,
161|            target_tok_s=target_tok_s,
162|            reasons=[f"host_ram_mb {host_ram_mb} < min_host_ram_mb {min_ram}"],
163|        )
164|
165|    reasons: list[str] = []
166|    vram_margin = vram_cap - measurement.peak_vram_mb
167|    ram_margin = ram_ceiling - measurement.peak_host_ram_mb
168|
169|    if measurement.peak_vram_mb > vram_cap:
170|        reasons.append(
171|            f"VRAM exceeded cap: {measurement.peak_vram_mb} MB > {vram_cap} MB"
172|        )
173|    if measurement.peak_rss_mb > int(scenario["max_rss_mb"]):
174|        reasons.append(
175|            f"Scenario RSS exceeded budget: {measurement.peak_rss_mb} MB > {scenario['max_rss_mb']} MB"
176|        )
177|    if measurement.peak_host_ram_mb > ram_ceiling:
178|        reasons.append(
179|            f"Total host RAM exceeded ceiling: {measurement.peak_host_ram_mb} MB > {ram_ceiling} MB"
180|        )
181|    if measurement.decode_tok_s < target_tok_s:
182|        reasons.append(
183|            f"Decode speed below target: {measurement.decode_tok_s:.1f} tok/s < {target_tok_s:.1f} tok/s"
184|        )
185|
186|    return GateResult(
187|        scenario_id=measurement.scenario_id,
188|        status="PASS" if not reasons else "FAIL",
189|        vram_cap_mb=vram_cap,
190|        vram_margin_mb=vram_margin,
191|        ram_ceiling_mb=ram_ceiling,
192|        ram_margin_mb=ram_margin,
193|        decode_tok_s=measurement.decode_tok_s,
194|        target_tok_s=target_tok_s,
195|        reasons=reasons,
196|    )
197|
198|
199|def parse_nvidia_smi_vram_mb(raw_text: str) -> int:
200|    """Parses `nvidia-smi --query-gpu=memory.used --format=csv,noheader,nounits` output.
201|
202|    Raises MeasurementError if no parseable value is found.
203|    """
204|    for line in raw_text.splitlines():
205|        token = line.strip().split(",")[0].strip()
206|        if not token:
207|            continue
208|        try:
209|            val = int(float(token))
210|            if val > 0:
211|                return val
212|        except ValueError:
213|            continue
214|    raise MeasurementError("nvidia-smi output contained no parseable VRAM value")
215|
216|
217|def parse_llama_bench_json(raw_json: str) -> tuple[None, float]:
218|    """Extract decode throughput. Batch output has no first-token timestamp.
219|
220|    Raises MeasurementError if the JSON is malformed or missing required fields.
221|    """
222|    try:
223|        rows = json.loads(raw_json)
224|    except json.JSONDecodeError as exc:
225|        raise MeasurementError(f"llama-bench JSON parse error: {exc}") from exc
226|
227|    if not isinstance(rows, list) or not rows:
228|        raise MeasurementError("llama-bench output: expected non-empty JSON array")
229|
230|    tg_tok_s = 0.0
231|    for row in rows:
232|        if not isinstance(row, dict):
233|            continue
234|        n_prompt = int(row.get("n_prompt", 0) or 0)
235|        n_gen = int(row.get("n_gen", 0) or 0)
236|        avg_ts = float(row.get("avg_ts", 0.0) or 0.0)
237|        if n_gen > 0 and n_prompt == 0:
238|            tg_tok_s = max(tg_tok_s, avg_ts)
239|
240|    return None, round(tg_tok_s, 2)
241|
242|
243|def sample_vram_mb() -> int:
244|    """Sample current GPU VRAM usage via nvidia-smi.
245|
246|    Raises MeasurementError if nvidia-smi is missing or output is unparseable.
247|    """
248|    try:
249|        proc = subprocess.run(
250|            ["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits"],
251|            capture_output=True,
252|            text=True,
253|            check=False,
254|            timeout=10,
255|        )
256|    except FileNotFoundError:
257|        raise MeasurementError("nvidia-smi not found on PATH")
258|    except subprocess.TimeoutExpired:
259|        raise MeasurementError("nvidia-smi timed out")
260|    if proc.returncode != 0:
261|        raise MeasurementError(f"nvidia-smi failed with code {proc.returncode}: {proc.stderr.strip()}")
262|    return parse_nvidia_smi_vram_mb(proc.stdout)
263|
264|
265|def sample_host_ram_mb() -> int:
266|    """Sample current host RAM usage from /proc/meminfo.
267|
268|    Raises MeasurementError if /proc/meminfo is missing or unparseable.
269|    """
270|    meminfo_path = pathlib.Path("/proc/meminfo")
271|    if not meminfo_path.exists():
272|        raise MeasurementError("/proc/meminfo not found")
273|    try:
274|        txt = meminfo_path.read_text(encoding="utf-8")
275|    except OSError as exc:
276|        raise MeasurementError(f"cannot read /proc/meminfo: {exc}") from exc
277|
278|    vals: dict[str, int] = {}
279|    for line in txt.splitlines():
280|        parts = line.split()
281|        if len(parts) >= 2 and parts[0].endswith(":"):
282|            try:
283|                vals[parts[0][:-1]] = int(parts[1]) // 1024
284|            except ValueError:
285|                pass
286|    total = vals.get("MemTotal")
287|    avail = vals.get("MemAvailable")
288|    if total is None or avail is None:
289|        raise MeasurementError("MemTotal or MemAvailable missing from /proc/meminfo")
290|    return max(0, total - avail)
291|
292|
293|def sample_temp_c() -> float:
294|    """Sample GPU temperature via nvidia-smi.
295|
296|    Raises MeasurementError if nvidia-smi is missing, fails, or returns
297|    unparseable output. Temperature is a required measurement; it must never
298|    silently degrade to None.
299|    """
300|    try:
301|        proc = subprocess.run(
302|            ["nvidia-smi", "--query-gpu=temperature.gpu", "--format=csv,noheader,nounits"],
303|            capture_output=True,
304|            text=True,
305|            check=False,
306|            timeout=10,
307|        )
308|    except FileNotFoundError:
309|        raise MeasurementError("nvidia-smi not found on PATH")
310|    except subprocess.TimeoutExpired:
311|        raise MeasurementError("nvidia-smi timed out")
312|    if proc.returncode != 0:
313|        raise MeasurementError(f"nvidia-smi failed with code {proc.returncode}: {proc.stderr.strip()}")
314|    for line in proc.stdout.splitlines():
315|        token = line.strip().split(",")[0].strip()
316|        if not token:
317|            continue
318|        try:
319|            return float(token)
320|        except ValueError:
321|            continue
322|    raise MeasurementError("nvidia-smi output contained no parseable temperature value")
323|
324|
325|def sample_power_w() -> float:
326|    """Sample GPU power draw via nvidia-smi.
327|
328|    Raises MeasurementError if nvidia-smi is missing, fails, or returns
329|    unparseable output. Power is a required measurement; it must never
330|    silently degrade to None.
331|    """
332|    try:
333|        proc = subprocess.run(
334|            ["nvidia-smi", "--query-gpu=power.draw", "--format=csv,noheader,nounits"],
335|            capture_output=True,
336|            text=True,
337|            check=False,
338|            timeout=10,
339|        )
340|    except FileNotFoundError:
341|        raise MeasurementError("nvidia-smi not found on PATH")
342|    except subprocess.TimeoutExpired:
343|        raise MeasurementError("nvidia-smi timed out")
344|    if proc.returncode != 0:
345|        raise MeasurementError(f"nvidia-smi failed with code {proc.returncode}: {proc.stderr.strip()}")
346|    for line in proc.stdout.splitlines():
347|        token = line.strip().split(",")[0].strip()
348|        if not token:
349|            continue
350|        try:
351|            return float(token)
352|        except ValueError:
353|            continue
354|    raise MeasurementError("nvidia-smi output contained no parseable power value")
355|
356|
357|def process_rss_mb(pid: int, proc: pathlib.Path = pathlib.Path("/proc")) -> int:
358|    try:
359|        for line in (proc / str(pid) / "status").read_text().splitlines():
360|            fields = line.split()
361|            if len(fields) == 3 and fields[0] == "VmRSS:" and fields[2] == "kB":
362|                return (int(fields[1]) + 1023) // 1024
363|    except (OSError, ValueError) as exc:
364|        raise MeasurementError(f"Cannot read VmRSS for PID {pid}: {exc}") from exc
365|    raise MeasurementError(f"Missing VmRSS for PID {pid}")
366|
367|
368|def sample_all(pid: int | None = None) -> TelemetrySample:
369|    """Sample all telemetry metrics at once.
370|
371|    Raises MeasurementError if any required sample (VRAM, RSS, host RAM,
372|    temperature, power) cannot be obtained. All five metrics are required;
373|    none may silently degrade to None.
374|    """
375|    vram = sample_vram_mb()
376|    rss = process_rss_mb(pid or os.getpid())
377|    total_ram = sample_host_ram_mb()
378|    temp = sample_temp_c()
379|    power = sample_power_w()
380|    return TelemetrySample(
381|        timestamp_ms=int(time.time() * 1000),
382|        vram_mb=vram,
383|        rss_mb=rss,
384|        host_ram_mb=total_ram,
385|        temp_c=temp,
386|        power_w=power,
387|    )
388|
389|
390|def sample_kernel_version() -> str:
391|    """Read kernel version from /proc/version."""
392|    try:
393|        return pathlib.Path("/proc/version").read_text(encoding="utf-8").strip()
394|    except OSError:
395|        return "unknown"
396|
397|
398|def sample_driver_version() -> str | None:
399|    """Read NVIDIA driver version via nvidia-smi."""
400|    try:
401|        proc = subprocess.run(
402|            ["nvidia-smi", "--query-gpu=driver_version", "--format=csv,noheader,nounits"],
403|            capture_output=True,
404|            text=True,
405|            check=False,
406|            timeout=10,
407|        )
408|        if proc.returncode != 0:
409|            return None
410|        return proc.stdout.strip().splitlines()[0].strip() if proc.stdout.strip() else None
411|    except (FileNotFoundError, subprocess.TimeoutExpired):
412|        return None
413|
414|
415|def sample_bazzite_release() -> str | None:
416|    """Read Bazzite OS release info if available."""
417|    for path in ("/etc/bazzite-release", "/etc/os-release"):
418|        try:
419|            txt = pathlib.Path(path).read_text(encoding="utf-8")
420|            for line in txt.splitlines():
421|                if line.startswith("PRETTY_NAME="):
422|                    return line.split("=", 1)[1].strip().strip('"')
423|        except OSError:
424|            continue
425|    return None
426|
427|
428|def sample_host_identifier() -> str:
429|    """Read stable host identifier from /etc/machine-id or /var/lib/dbus/machine-id."""
430|    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
431|        try:
432|            return pathlib.Path(p).read_text(encoding="utf-8").strip()[:16]
433|        except OSError:
434|            continue
435|    return "unknown"
436|
437|
438|def sample_model_sha256(model_path: pathlib.Path) -> str:
439|    """Compute SHA256 of a model file."""
440|    h = hashlib.sha256()
441|    with model_path.open("rb") as f:
442|        for chunk in iter(lambda: f.read(1024 * 1024), b""):
443|            h.update(chunk)
444|    return h.hexdigest()
445|
446|
447|def sample_during_inference(
448|    cmd: list[str],
449|    interval_ms: int = SAMPLING_INTERVAL_MS,
450|) -> tuple[TelemetrySeries, None, float]:
451|    """Run a subprocess while sampling telemetry at the given interval.
452|
453|    Returns (TelemetrySeries, ttft_ms, decode_tok_s).
454|
455|    Raises MeasurementError if the subprocess fails or sampling fails.
456|    """
457|    try:
458|        proc = subprocess.Popen(
459|            cmd,
460|            stdout=subprocess.PIPE,
461|            stderr=subprocess.PIPE,
462|            text=True,
463|        )
464|    except FileNotFoundError as exc:
465|        raise MeasurementError(f"command not found: {cmd[0]}") from exc
466|    except OSError as exc:
467|        raise MeasurementError(f"failed to start process: {exc}") from exc
468|
469|    samples: list[TelemetrySample] = []
470|    start_ts = int(time.time() * 1000)
471|    last_sample_ts = 0.0
472|
473|    try:
474|        while True:
475|            # Check if process has exited
476|            ret = proc.poll()
477|            if ret is not None:
478|                break
479|
480|            now = time.time()
481|            if now - last_sample_ts >= interval_ms / 1000.0:
482|                try:
483|                    sample = sample_all(proc.pid)
484|                except MeasurementError as exc:
485|                    proc.kill()
486|                    proc.wait()
487|                    raise MeasurementError(f"telemetry sampling failed: {exc}") from exc
488|                samples.append(sample)
489|                last_sample_ts = now
490|
491|            time.sleep(0.05)  # 50ms poll interval for responsiveness
492|
493|        stdout, stderr = proc.communicate(timeout=30)
494|    except subprocess.TimeoutExpired:
495|        proc.kill()
496|        proc.wait()
497|        raise MeasurementError("llama-bench timed out") from None
498|
499|    end_ts = int(time.time() * 1000)
500|
501|    if proc.returncode != 0:
502|        raise MeasurementError(
503|            f"llama-bench exited with code {proc.returncode}: {stderr.strip()}"
504|        )
505|
506|    ttft_ms, tok_s = parse_llama_bench_json(stdout)
507|
508|    ts = TelemetrySeries(
509|        samples=samples,
510|        interval_ms=interval_ms,
511|        start_ts=start_ts,
512|        end_ts=end_ts,
513|    )
514|    return ts, ttft_ms, tok_s
515|
516|
517|def stream_completion(port: int, model: str) -> tuple[float, float]:
518|    """Time the first non-empty SSE content, including the HTTP round trip."""
519|    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
520|    payload = json.dumps({"model": model, "prompt": "Count from one to one hundred.",
521|                          "stream": True, "n_predict": 128, "cache_prompt": False})
522|    first = None
523|    speed = 0.0
524|    try:
525|        start = time.monotonic()
526|        conn.request("POST", "/completion", payload, {"Content-Type": "application/json"})
527|        response = conn.getresponse()
528|        if response.status != 200:
529|            raise MeasurementError(f"Completion HTTP {response.status}")
530|        for line in response:
531|            if not line.startswith(b"data:"):
532|                continue
533|            data = line[5:].strip()
534|            if data == b"[DONE]":
535|                break
536|            event = json.loads(data)
537|            if event.get("error"):
538|                raise MeasurementError(str(event["error"]))
539|            if first is None and event.get("content"):
540|                first = (time.monotonic() - start) * 1000
541|            if event.get("stop"):
542|                speed = float(event.get("timings", {}).get("predicted_per_second", 0))
543|                break
544|        if first is None or not 0 < speed < float("inf"):
545|            raise MeasurementError("Incomplete streamed content or decode timings")
546|        return first, speed
547|    finally:
548|        conn.close()
549|
550|
551|def router_request(port: int, path: str, model: str | None = None):
552|    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
553|    try:
554|        body = json.dumps({"model": model}) if model else None
555|        conn.request("POST" if model else "GET", path, body, {"Content-Type": "application/json"})
556|        response = conn.getresponse()
557|        if not 200 <= response.status < 300:
558|            raise MeasurementError(f"{path}: HTTP {response.status}")
559|        return json.load(response) if not model else None
560|    finally:
561|        conn.close()
562|
563|
564|def _wait_for_router_model(port: int, model: str, started: float) -> None:
565|    while True:
566|        rows = router_request(port, "/models")["data"]
567|        if any(row["id"] == model and row["status"]["value"] == "loaded" for row in rows):
568|            return
569|        if time.monotonic() - started > 120:
570|            raise MeasurementError("Model did not become ready")
571|        time.sleep(0.05)
572|
573|
574|def _collect_stream_samples(port: int, model: str, pid: int, samples: list[TelemetrySample]):
575|    with ThreadPoolExecutor(max_workers=1) as pool:
576|        request = pool.submit(stream_completion, port, model)
577|        while True:
578|            samples.append(sample_all(pid))
579|            try:
580|                return request.result(timeout=SAMPLING_INTERVAL_MS / 1000)
581|            except TimeoutError:
582|                if request.done():
583|                    raise
584|
585|
586|def sample_router(port: int, model: str, pid: int):
587|    """Route by file, time cold load separately and leave preloaded models alone."""
588|    started = time.monotonic()
589|    inventory = router_request(port, "/models")["data"]
590|    matches = [row for row in inventory if row["id"] == model]
591|    if len(matches) != 1:
592|        raise MeasurementError(f"Expected one router preset for {model}")
593|    state = matches[0]["status"]["value"]
594|    if state not in ("loaded", "unloaded"):
595|        raise MeasurementError(f"Router preset unavailable: {state}")
596|    cold = state == "unloaded"
597|    if port == 8080 and any(row["id"] != model and row["status"]["value"] != "unloaded"
598|                            for row in inventory):
599|        raise MeasurementError("Another GPU model is resident; refusing to replace it")
600|    routing_ms = (time.monotonic() - started) * 1000
601|    load_ms = None
602|    samples = []
603|    requested = False
604|    try:
605|        if cold:
606|            started = time.monotonic()
607|            router_request(port, "/models/load", model)
608|            requested = True
609|            _wait_for_router_model(port, model, started)
610|            load_ms = (time.monotonic() - started) * 1000
611|        start_ms = int(time.time() * 1000)
612|        ttft, speed = _collect_stream_samples(port, model, pid, samples)
613|        series = TelemetrySeries(samples=samples, interval_ms=SAMPLING_INTERVAL_MS,
614|                                 start_ts=start_ms, end_ts=int(time.time() * 1000))
615|        return series, ttft, speed, load_ms, routing_ms
616|    finally:
617|        if requested:
618|            router_request(port, "/models/unload", model)
619|
620|
621|def _executable(name: str, fallback: str) -> str:
622|    found = shutil.which(name)
623|    return found if found and os.path.isabs(found) else fallback
624|
625|
626|def _prepare_live_scenario(
627|    models_dir: pathlib.Path,
628|    scenario: dict[str, Any],
629|    host_ram_mb: int,
630|    external_monitor: bool,
631|) -> tuple[pathlib.Path, str, int, str, Provenance] | None:
632|    model_path = models_dir / scenario["model_file"]
633|    if host_ram_mb < scenario["min_host_ram_mb"]:
634|        print(f"[SKIP] insufficient RAM for {scenario['id']}", file=sys.stderr)
635|        return None
636|    if not model_path.exists():
637|        print(f"[SKIP] missing model file: {model_path}", file=sys.stderr)
638|        return None
639|
640|    device = "cpu" if scenario["device"] == "cpu" else "gpu"
641|    port = 8081 if device == "cpu" else 8080
642|    service = f"ai-{device}-router.service"
643|    provenance = Provenance(
644|        model_sha256=sample_model_sha256(model_path),
645|        model_filename=scenario["model_file"],
646|        command_line=[service, f"http://127.0.0.1:{port}/completion", str(model_path)],
647|        scenario_id=scenario["id"],
648|        kernel_version=sample_kernel_version(),
649|        driver_version=sample_driver_version(),
650|        bazzite_release=sample_bazzite_release(),
651|        host_identifier=sample_host_identifier(),
652|        external_monitor=external_monitor,
653|    )
654|    return model_path, device, port, service, provenance
655|
656|
657|def _failed_live_gate(
658|    scenario: dict[str, Any],
659|    manifest: dict[str, Any],
660|    host_ram_mb: int,
661|    external_monitor: bool,
662|    provenance: Provenance,
663|    error: Exception,
664|) -> GateResult:
665|    print(f"[ERROR] {scenario['id']}: {error}", file=sys.stderr)
666|    measurement = Measurement(
667|        scenario_id=scenario["id"],
668|        peak_vram_mb=0,
669|        peak_rss_mb=0,
670|        peak_host_ram_mb=0,
671|        peak_temp_c=None,
672|        peak_power_w=None,
673|        sampling_interval_ms=SAMPLING_INTERVAL_MS,
674|        sample_count=0,
675|        ttft_ms=0.0,
676|        decode_tok_s=0.0,
677|        external_monitor=external_monitor,
678|        provenance=provenance,
679|    )
680|    result = evaluate_gate(measurement, scenario, manifest["hardware_target"], host_ram_mb)
681|    result.status = "ERROR"
682|    result.reasons.insert(0, str(error))
683|    return result
684|
685|
686|def run_live_benchmark(
687|    manifest: dict[str, Any],
688|    host_ram_mb: int = 16384,
689|    external_monitor: bool = False,
690|) -> int:
691|    models_dir = pathlib.Path("/var/lib/ai-os/models")
692|    if not sys.platform.startswith("linux") or not models_dir.exists():
693|        print(
694|            "Live benchmark requires Linux routers and models in /var/lib/ai-os/models/.",
695|            file=sys.stderr,
696|        )
697|        print("Use `--dry-run` on non-target machines to validate gate logic.", file=sys.stderr)
698|        return 2
699|
700|    measurements = {}
701|    results: list[GateResult] = []
702|    systemctl = _executable("systemctl", "/usr/bin/systemctl")
703|    for scenario in manifest.get("scenarios", []):
704|        prepared = _prepare_live_scenario(models_dir, scenario, host_ram_mb, external_monitor)
705|        if prepared is None:
706|            continue
707|        model_path, device, port, service, provenance = prepared
708|
709|        print(f"[RUN] {scenario['id']}: {scenario['model_file']}")
710|
711|        try:
712|            pid = int(subprocess.check_output(
713|                [systemctl, "show", "-p", "MainPID", "--value", service], timeout=5))
714|            if pid <= 0:
715|                raise MeasurementError(f"{service} inactive")
716|            preset = scenario["id"].split("-", 2)[2]
717|            config = configparser.ConfigParser(interpolation=None)
718|            config.read(f"/run/ai-os/{device}_preset.ini")
719|            if config.get(preset, "model", fallback=None) != str(model_path):
720|                raise MeasurementError(f"Preset {preset} does not match {model_path}")
721|            series, ttft_ms, tok_s, load_ms, routing_ms = sample_router(port, preset, pid)
722|        except (MeasurementError, OSError, ValueError, KeyError, TypeError, configparser.Error,
723|                subprocess.SubprocessError, http.client.HTTPException) as exc:
724|            results.append(_failed_live_gate(scenario, manifest, host_ram_mb,
725|                                             external_monitor, provenance, exc))
726|            continue
727|
728|        m = Measurement(
729|            scenario_id=scenario["id"],
730|            peak_vram_mb=series.peak_vram_mb,
731|            peak_rss_mb=series.peak_rss_mb,
732|            peak_host_ram_mb=series.peak_host_ram_mb,
733|            peak_temp_c=series.peak_temp_c,
734|            peak_power_w=series.peak_power_w,
735|            sampling_interval_ms=series.interval_ms,
736|            sample_count=series.sample_count,
737|            ttft_ms=ttft_ms,
738|            decode_tok_s=tok_s,
739|            external_monitor=external_monitor,
740|            provenance=provenance,
741|            sample_timeseries=series.samples,
742|            model_load_ms=load_ms,
743|            routing_overhead_ms=routing_ms,
744|        )
745|        measurements[m.scenario_id] = asdict(m)
746|        r = evaluate_gate(m, scenario, manifest["hardware_target"], host_ram_mb)
747|        results.append(r)
748|
749|    if not results:
750|        print("No models found in /var/lib/ai-os/models/.", file=sys.stderr)
751|        return 2
752|
753|    table = format_markdown_table(results)
754|    print(table)
755|    out_dir = pathlib.Path(__file__).resolve().parent / "results"
756|    out_dir.mkdir(parents=True, exist_ok=True)
757|    (out_dir / "latest.md").write_text(table + "\n", encoding="utf-8")
758|    (out_dir / "latest.json").write_text(
759|        json.dumps([asdict(r) for r in results], indent=2) + "\n", encoding="utf-8"
760|    )
761|    # Also write detailed provenance + timeseries
762|    detail = {
763|        "schema_version": "2.4.0",
764|        "results": [asdict(r) for r in results],
765|        "measurements": measurements,
766|        "sample_timeseries": {key: m["sample_timeseries"] for key, m in measurements.items()},
767|    }
768|    (out_dir / "latest_detail.json").write_text(
769|        json.dumps(detail, indent=2), encoding="utf-8"
770|    )
771|    return 1 if any(r.status in ("FAIL", "ERROR") for r in results) else 0
772|
773|
774|def format_markdown_table(results: list[GateResult]) -> str:
775|    lines = [
776|        "| Scenario | Status | VRAM Margin (MB) | Host RAM Margin (MB) | tok/s (Target) | Notes |",
777|        "| :--- | :--- | ---: | ---: | ---: | :--- |",
778|    ]
779|    for r in results:
780|        notes = "; ".join(r.reasons) if r.reasons else "within v2.4 budget"
781|        lines.append(
782|            f"| `{r.scenario_id}` | **{r.status}** | {r.vram_margin_mb:+d} | {r.ram_margin_mb:+d} | "
783|            f"{r.decode_tok_s:.1f} ({r.target_tok_s:.1f}) | {notes} |"
784|        )
785|    return "\n".join(lines)
786|
787|
788|def synthetic_dry_run_measurements() -> list[Measurement]:
789|    """Return synthetic (dry-run) measurements for offline validation.
790|
791|    These are clearly marked as synthetic and do not represent real hardware
792|    measurements. Used only to verify gate logic on non-target machines.
793|    """
794|    provenance = Provenance(
795|        model_sha256="synthetic-dry-run",
796|        model_filename="synthetic.gguf",
797|        command_line=["llama-bench", "-m", "synthetic.gguf", "-p", "512", "-n", "128", "-o", "json"],
798|        scenario_id="dry-run",
799|        kernel_version="synthetic",
800|        driver_version=None,
801|        bazzite_release=None,
802|        host_identifier="synthetic-host",
803|        external_monitor=False,
804|    )
805|    return [
806|        Measurement(
807|            scenario_id="scenario-1-daily-flow",
808|            peak_vram_mb=4350,
809|            peak_rss_mb=2150,
810|            peak_host_ram_mb=6200,
811|            peak_temp_c=None,
812|            peak_power_w=None,
813|            sampling_interval_ms=SAMPLING_INTERVAL_MS,
814|            sample_count=60,
815|            ttft_ms=145.0,
816|            decode_tok_s=108.4,
817|            external_monitor=False,
818|            provenance=provenance,
819|        ),
820|        Measurement(
821|            scenario_id="scenario-2-deep-architect",
822|            peak_vram_mb=4950,
823|            peak_rss_mb=2250,
824|            peak_host_ram_mb=6400,
825|            peak_temp_c=None,
826|            peak_power_w=None,
827|            sampling_interval_ms=SAMPLING_INTERVAL_MS,
828|            sample_count=120,
829|            ttft_ms=240.0,
830|            decode_tok_s=49.2,
831|            external_monitor=False,
832|            provenance=provenance,
833|        ),
834|        Measurement(
835|            scenario_id="scenario-3-vision-copilot",
836|            peak_vram_mb=4550,
837|            peak_rss_mb=2400,
838|            peak_host_ram_mb=6700,
839|            peak_temp_c=None,
840|            peak_power_w=None,
841|            sampling_interval_ms=SAMPLING_INTERVAL_MS,
842|            sample_count=90,
843|            ttft_ms=390.0,
844|            decode_tok_s=74.5,
845|            external_monitor=True,
846|            provenance=provenance,
847|        ),
848|        Measurement(
849|            scenario_id="scenario-4-moe-research",
850|            peak_vram_mb=4500,
851|            peak_rss_mb=11800,
852|            peak_host_ram_mb=15900,
853|            peak_temp_c=None,
854|            peak_power_w=None,
855|            sampling_interval_ms=SAMPLING_INTERVAL_MS,
856|            sample_count=240,
857|            ttft_ms=480.0,
858|            decode_tok_s=19.0,
859|            external_monitor=False,
860|            provenance=provenance,
861|        ),
862|        Measurement(
863|            scenario_id="scenario-5-battery-cpu",
864|            peak_vram_mb=0,
865|            peak_rss_mb=1480,
866|            peak_host_ram_mb=4900,
867|            peak_temp_c=None,
868|            peak_power_w=None,
869|            sampling_interval_ms=SAMPLING_INTERVAL_MS,
870|            sample_count=190,
871|            ttft_ms=190.0,
872|            decode_tok_s=29.8,
873|            external_monitor=False,
874|            provenance=provenance,
875|        ),
876|    ]
877|
878|
879|def main() -> int:
880|    parser = argparse.ArgumentParser(description="AI-OS v2.4 Stage 0 Benchmark Harness")
881|    parser.add_argument("--manifest", type=pathlib.Path, default=DEFAULT_MANIFEST)
882|    parser.add_argument("--dry-run", action="store_true", help="Run synthetic Go/No-Go gate check")
883|    parser.add_argument("--live", action="store_true", help="Stream from Linux llama-server routers")
884|    parser.add_argument("--json-out", type=pathlib.Path, default=None)
885|    parser.add_argument("--host-ram-mb", type=int, default=16384)
886|    parser.add_argument("--external-monitor", action="store_true")
887|    args = parser.parse_args()
888|
889|    manifest = load_manifest(args.manifest)
890|    if args.live and not args.dry_run:
891|        return run_live_benchmark(
892|            manifest, host_ram_mb=args.host_ram_mb, external_monitor=args.external_monitor
893|        )
894|
895|    by_id = {s["id"]: s for s in manifest["scenarios"]}
896|    results = [
897|        evaluate_gate(m, by_id[m.scenario_id], manifest["hardware_target"], args.host_ram_mb)
898|        for m in synthetic_dry_run_measurements()
899|    ]
900|
901|    print("[DRY-RUN] Synthetic measurements - not from live hardware")
902|    print(format_markdown_table(results))
903|    if args.json_out:
904|        args.json_out.parent.mkdir(parents=True, exist_ok=True)
905|        args.json_out.write_text(
906|            json.dumps([asdict(r) for r in results], indent=2), encoding="utf-8"
907|        )
908|
909|    has_fail = any(r.status == "FAIL" for r in results)
910|    return 1 if has_fail else 0
911|
912|
913|if __name__ == "__main__":
914|    raise SystemExit(main())
```

### FILE: `benchmarks/models.manifest.json`
```json
1|{
2|  "schema_version": "2.4.0",
3|  "hardware_target": {
4|    "gpu": "NVIDIA RTX 3060 Laptop (6,144 MB GDDR6, sm_86)",
5|    "cpu": "Intel Core i7-11800H (8C/16T, AVX-512 VNNI)",
6|    "ram_mb": 16384,
7|    "vram_cap_internal_mb": 5300,
8|    "vram_cap_external_mb": 4800,
9|    "ram_ceiling_mb": 13500
10|  },
11|  "scenarios": [
12|    {
13|      "id": "scenario-1-daily-flow",
14|      "n_layers": 32, "n_kv_heads": 4, "head_dim": 256, "attn_ratio": 0.25,
15|      "name": "Daily Flow & Reflex",
16|      "device": "gpu",
17|      "model_file": "Qwen3.5-4B-Q4_K_M.gguf",
18|      "draft_file": "Qwen3.5-0.8B-Q8_0.gguf",
19|      "mmproj_file": null,
20|      "min_host_ram_mb": 16384,
21|      "max_vram_internal_mb": 5300,
22|      "max_vram_external_mb": 4800,
23|      "max_rss_mb": 3500,
24|      "target_tok_s": 95.0,
25|      "sha256": "00fe7986ff5f6b463e62455821146049db6f9313603938a70800d1fb69ef11a4",
26|      "notes": "Benchmark bare Qwen3.5-4B vs ngram-simple vs 0.8B draft (check DeltaNet rollback overhead)."
27|    },
28|    {
29|      "id": "scenario-2-deep-architect",
30|      "n_layers": 32, "n_kv_heads": 4, "head_dim": 256, "attn_ratio": 0.25,
31|      "name": "Deep Architect & Coding (Internal Display)",
32|      "device": "gpu",
33|      "model_file": "Qwen3.5-9B-UD-IQ3_XXS.gguf",
34|      "draft_file": null,
35|      "mmproj_file": null,
36|      "min_host_ram_mb": 16384,
37|      "max_vram_internal_mb": 5300,
38|      "max_vram_external_mb": 4800,
39|      "max_rss_mb": 3500,
40|      "target_tok_s": 45.0,
41|      "sha256": "40d0f32cd3030b04f0784139a589fb63e876cfbf8667d56311b79783c74fd149",
42|      "notes": "Replaces IQ4_XS (~6.1+ GB real) and avoids 14B IQ2_XS 2-bit syntax collapse. Uses unsloth UD-IQ3_XXS weights pinned to upstream LFS SHA256. Includes 32K q4_0 [long-context] preset and dynamic LoRA bank (<=256 MB)."
43|    },
44|    {
45|      "id": "scenario-3-vision-copilot",
46|      "n_layers": 32, "n_kv_heads": 4, "head_dim": 256, "attn_ratio": 0.25,
47|      "name": "Vision Screen Copilot",
48|      "device": "gpu",
49|      "model_file": "Qwen3.5-4B-Q4_K_M.gguf",
50|      "draft_file": null,
51|      "mmproj_file": "mmproj-F16.gguf",
52|      "min_host_ram_mb": 16384,
53|      "max_vram_internal_mb": 5300,
54|      "max_vram_external_mb": 4800,
55|      "max_rss_mb": 4000,
56|      "target_tok_s": 60.0,
57|      "sha256": "00fe7986ff5f6b463e62455821146049db6f9313603938a70800d1fb69ef11a4",
58|      "notes": "Alternative candidate to test in Stage 0: Gemma-4-E2B-it-Q4_K_M or E4B with PLE on CPU."
59|    },
60|    {
61|      "id": "scenario-4-moe-research",
62|      "n_layers": 48, "n_kv_heads": 4, "head_dim": 128, "attn_ratio": 1.0,
63|      "name": "30B MoE Research (Gated >=24 GB RAM)",
64|      "device": "hybrid",
65|      "model_file": "Qwen3-Coder-30B-A3B-Instruct-UD-IQ3_XXS.gguf",
66|      "draft_file": null,
67|      "mmproj_file": null,
68|      "min_host_ram_mb": 24576,
69|      "max_vram_internal_mb": 5300,
70|      "max_vram_external_mb": 4800,
71|      "max_rss_mb": 14500,
72|      "target_tok_s": 18.0,
73|      "sha256": "d6b85d2b6633c55be3751848acc74fab40d28d93b27dabacd96ceabe10962057",
74|      "notes": "Uses upstream unsloth Qwen3-Coder-30B-A3B-Instruct UD-IQ3_XXS weights pinned to upstream LFS SHA256. Gated off on 16 GB RAM laptops to prevent zram/NVMe thrashing."
75|    },
76|    {
77|      "id": "scenario-5-battery-cpu",
78|      "n_layers": 24, "n_kv_heads": 4, "head_dim": 128, "attn_ratio": 0.4583333333333333,
79|      "name": "Gaming / Battery CPU Fallback",
80|      "device": "cpu",
81|      "model_file": "LFM3-1.7B-Q4_K_M.gguf",
82|      "draft_file": null,
83|      "mmproj_file": null,
84|      "min_host_ram_mb": 8192,
85|      "max_vram_internal_mb": 0,
86|      "max_vram_external_mb": 0,
87|      "max_rss_mb": 2200,
88|      "target_tok_s": 25.0,
89|      "sha256": "3793e1e6e2266919d6e015287221b41100175a98eddaba92e111aed3b05c93c4",
90|      "notes": "Zero GPU VRAM; runs on probed physical P-cores alongside nomic-embed-text-v1.5."
91|    }
92|  ],
93|  "auxiliary_models": [
94|    {
95|      "id": "cpu-watcher",
96|      "n_layers": 24, "n_kv_heads": 2, "head_dim": 256, "attn_ratio": 0.25,
97|      "model_file": "Qwen3.5-0.8B-Q8_0.gguf",
98|      "device": "cpu",
99|      "max_rss_mb": 1100,
100|      "sha256": "0ad885ffd4bb022fc4f0d33a3308fa108ef8613159d3b3a67e23abca056b7a6c"
101|    },
102|    {
103|      "id": "cpu-embed",
104|      "model_file": "nomic-embed-text-v1.5.Q8_0.gguf",
105|      "device": "cpu",
106|      "max_rss_mb": 350,
107|      "sha256": "3e24342164b3d94991ba9692fdc0dd08e3fd7362e0aacc396a9a5c54a544c3b7"
108|    }
109|  ]
110|}
```

### FILE: `crates/ai-ctl/src/main.rs`
```rs
1|use ai_osd_core::hardware::{
2|    compute_profile, estimate_kv_cache_mb, estimate_offload_advisory, evaluate_memory_pressure,
3|    evaluate_thermal_policy, parse_core_cpus_list, parse_psi_memory, render_cpu_preset_ini,
4|    render_gpu_preset_ini, render_hardware_json, select_lora_for_context, select_quant_preset,
5|    select_speculative_mode, HardwareProbeInput, HardwareProfile, KvQuant, TaskDifficulty,
6|    ThermalReading,
7|};
8|use ai_osd_core::intent::{IntentGate, IntentRequest, IntentVerb, TrustLevel};
9|use ai_osd_core::protocol::{format_response_json, RpcMethod, DEFAULT_SOCKET_PATH};
10|#[cfg(unix)]
11|use std::io::{BufRead, BufReader, Write};
12|
13|#[cfg(unix)]
14|use std::os::unix::net::UnixStream;
15|
16|fn probe_reference_profile(external: bool, battery: bool) -> HardwareProfile {
17|    let entries = [
18|        "0,8", "1,9", "2,10", "3,11", "4,12", "5,13", "6,14", "7,15",
19|    ];
20|    compute_profile(&HardwareProbeInput {
21|        total_ram_mb: 16_384,
22|        uma_carveout_mb: 0,
23|        discrete_vram_mb: Some(6_144),
24|        physical_core_ids: parse_core_cpus_list(&entries),
25|        external_dgpu_display: external,
26|        on_ac_power: !battery,
27|        bar1_total_mb: None,
28|    })
29|}
30|
31|const DEFAULT_PSI_SAMPLE: &str =
32|    "some avg10=2.50 avg60=1.20 avg300=0.80 total=1000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
33|
34|fn format_psi_report(raw: &str, source: &str) -> String {
35|    match parse_psi_memory(raw) {
36|        Some(reading) => {
37|            let action = evaluate_memory_pressure(&reading);
38|            format!(
39|                "{{\"source\":\"{}\",\"some_avg10\":{:.2},\"full_avg10\":{:.2},\"action\":\"{}\"}}\n",
40|                source,
41|                reading.some_avg10,
42|                reading.full_avg10,
43|                action.as_str()
44|            )
45|        }
46|        None => format!("{{\"source\":\"{}\",\"error\":\"invalid_psi_format\"}}\n", source),
47|    }
48|}
49|
50|fn format_thermal_report(cpu_temp_c: f32, gpu_temp_c: f32, on_ac_power: bool) -> String {
51|    let reading = ThermalReading {
52|        cpu_temp_c,
53|        gpu_temp_c,
54|        on_ac_power,
55|    };
56|    let action = evaluate_thermal_policy(&reading);
57|    format!(
58|        "{{\"cpu_temp_c\":{:.1},\"gpu_temp_c\":{:.1},\"on_ac_power\":{},\"action\":\"{}\"}}\n",
59|        cpu_temp_c,
60|        gpu_temp_c,
61|        on_ac_power,
62|        action.as_str()
63|    )
64|}
65|
66|fn parse_flag_f32(args: &[String], flag: &str, default: f32) -> f32 {
67|    let eq_prefix = format!("{flag}=");
68|    for w in args.windows(2) {
69|        if w[0] == flag {
70|            if let Ok(v) = w[1].parse::<f32>() {
71|                return v;
72|            }
73|        }
74|    }
75|    for a in args {
76|        if let Some(rest) = a.strip_prefix(&eq_prefix) {
77|            if let Ok(v) = rest.parse::<f32>() {
78|                return v;
79|            }
80|        }
81|    }
82|    default
83|}
84|
85|fn format_inference_plan(
86|    difficulty: TaskDifficulty,
87|    context_hint: &str,
88|    external: bool,
89|    battery: bool,
90|) -> String {
91|    let profile = probe_reference_profile(external, battery);
92|    let preset = select_quant_preset(&profile, difficulty);
93|    let model_est_mb = match preset {
94|        "deep-architect" => if external { 4_200 } else { 3_700 },
95|        "battery-cpu" => 0,
96|        _ => 2_600,
97|    };
98|    let kv_32k_q4_mb = estimate_kv_cache_mb(32_768, 32, 4, 128, 0.25, KvQuant::Q4_0);
99|    let margin_mb = profile.vram_cap_mb.saturating_sub(model_est_mb + kv_32k_q4_mb);
100|    let lora = select_lora_for_context(context_hint, margin_mb);
101|    let (lora_id_json, lora_name_json) = match lora {
102|        Some(l) => (l.id.to_string(), format!("\"{}\"", l.name)),
103|        None => ("null".to_string(), "null".to_string()),
104|    };
105|    let spec = select_speculative_mode(preset == "daily-flow", None, margin_mb, false);
106|    let offload = estimate_offload_advisory(model_est_mb, kv_32k_q4_mb, profile.vram_cap_mb, 34.0);
107|    format!(
108|        "{{\"preset\":\"{}\",\"vram_cap_mb\":{},\"lora_id\":{},\"lora_name\":{},\"spec_mode\":\"{}\",\"kv_32k_q4_mb\":{},\"offload_advisory\":\"{}\"}}\n",
109|        preset,
110|        profile.vram_cap_mb,
111|        lora_id_json,
112|        lora_name_json,
113|        spec.as_str(),
114|        kv_32k_q4_mb,
115|        offload.advisory
116|    )
117|}
118|
119|fn format_presets(profile: &HardwareProfile) -> String {
120|    format!(
121|        "# === gpu_preset.ini ===\n{}\n# === cpu_preset.ini ===\n{}",
122|        render_gpu_preset_ini(profile),
123|        render_cpu_preset_ini(profile)
124|    )
125|}
126|
127|fn print_daemon_response(method: &str, params: &str) {
128|    match call_daemon(method, params) {
129|        Ok(response) => println!("{response}"),
130|        Err(err) => {
131|            eprintln!("daemon error: {err}");
132|            std::process::exit(1);
133|        }
134|    }
135|}
136|
137|fn require_args(args: &[String], min_len: usize, usage: &str) {
138|    if args.len() < min_len {
139|        eprintln!("{usage}");
140|        std::process::exit(2);
141|    }
142|}
143|
144|fn run_probe(args: &[String], presets: bool) {
145|    let external = args.iter().any(|arg| arg == "--external-monitor");
146|    let battery = args.iter().any(|arg| arg == "--battery");
147|    let profile = probe_reference_profile(external, battery);
148|    if presets {
149|        print!("{}", format_presets(&profile));
150|    } else {
151|        print!("{}", render_hardware_json(&profile));
152|    }
153|}
154|
155|fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
156|    args.windows(2)
157|        .find(|window| window[0] == flag)
158|        .map(|window| window[1].as_str())
159|}
160|
161|fn run_psi(args: &[String]) {
162|    if let Some(sample) = flag_value(args, "--sample") {
163|        print!("{}", format_psi_report(sample, "sample"));
164|    } else if let Ok(content) = std::fs::read_to_string("/proc/pressure/memory") {
165|        print!("{}", format_psi_report(&content, "/proc/pressure/memory"));
166|    } else {
167|        print!("{}", format_psi_report(DEFAULT_PSI_SAMPLE, "demo_sample"));
168|    }
169|}
170|
171|fn run_thermal(args: &[String]) {
172|    let cpu = parse_flag_f32(&args[1..], "--cpu", 68.0);
173|    let gpu = parse_flag_f32(&args[1..], "--gpu", 62.0);
174|    let on_ac_power = !args.iter().any(|arg| arg == "--battery");
175|    print!("{}", format_thermal_report(cpu, gpu, on_ac_power));
176|}
177|
178|fn run_plan_inference(args: &[String]) {
179|    let diff_raw = flag_value(args, "--difficulty").unwrap_or("standard");
180|    let difficulty = TaskDifficulty::parse(diff_raw).unwrap_or(TaskDifficulty::Standard);
181|    let context_hint = flag_value(args, "--context").unwrap_or("");
182|    let external = args.iter().any(|arg| arg == "--external-monitor");
183|    let battery = args.iter().any(|arg| arg == "--battery");
184|    print!("{}", format_inference_plan(difficulty, context_hint, external, battery));
185|}
186|
187|fn run_eval(args: &[String]) {
188|    require_args(args, 3, "usage: ai-ctl eval <verb> <target> [--tainted]");
189|    let Some(verb) = IntentVerb::parse(&args[1]) else {
190|        eprintln!("unknown intent verb: {}", args[1]);
191|        std::process::exit(2);
192|    };
193|    let target = args[2].clone();
194|    let tainted = args.iter().any(|arg| arg == "--tainted");
195|    let taints = if tainted {
196|        vec![TrustLevel::TrustedUser, TrustLevel::TaintedExternal]
197|    } else {
198|        vec![TrustLevel::TrustedUser]
199|    };
200|    let gate = IntentGate::default();
201|    let decision = gate.evaluate(&IntentRequest { verb, target }, &taints);
202|    let payload = format!(
203|        "{{\"verb\":\"{}\",\"decision\":\"{}\",\"tainted\":{}}}",
204|        verb.as_str(),
205|        decision.as_str(),
206|        tainted
207|    );
208|    println!(
209|        "{}",
210|        format_response_json(RpcMethod::EvaluateIntent, true, &payload)
211|    );
212|}
213|
214|fn run_control_service(args: &[String]) {
215|    require_args(
216|        args,
217|        3,
218|        "usage: ai-ctl control-service <verb> <unit> [--tainted]",
219|    );
220|    let verb = &args[1];
221|    let unit = &args[2];
222|    let tainted = args.iter().any(|arg| arg == "--tainted");
223|    let params = format!(
224|        "{{\"verb\":\"{}\",\"unit\":\"{}\",\"tainted\":{}}}",
225|        json_escape(verb),
226|        json_escape(unit),
227|        tainted
228|    );
229|    print_daemon_response(RpcMethod::ControlService.as_str(), &params);
230|}
231|
232|fn run_inspect_container(args: &[String]) {
233|    require_args(args, 2, "usage: ai-ctl inspect-container <name-or-id>");
234|    let params = format!("{{\"container\":\"{}\"}}", json_escape(&args[1]));
235|    print_daemon_response(RpcMethod::InspectContainer.as_str(), &params);
236|}
237|
238|fn run_scoped_read(args: &[String]) {
239|    require_args(args, 2, "usage: ai-ctl scoped-read <path>");
240|    let params = format!("{{\"path\":\"{}\"}}", json_escape(&args[1]));
241|    print_daemon_response(RpcMethod::ScopedReadFile.as_str(), &params);
242|}
243|
244|fn run_scoped_write(args: &[String]) {
245|    require_args(args, 3, "usage: ai-ctl scoped-write <path> <content>");
246|    let params = format!(
247|        "{{\"path\":\"{}\",\"content\":\"{}\"}}",
248|        json_escape(&args[1]),
249|        json_escape(&args[2])
250|    );
251|    print_daemon_response(RpcMethod::ScopedWriteFile.as_str(), &params);
252|}
253|
254|fn run_hud_watch() -> Result<(), Box<dyn std::error::Error>> {
255|    #[cfg(unix)]
256|    {
257|        let socket_path = DEFAULT_SOCKET_PATH;
258|        if std::path::Path::new(socket_path).exists() {
259|            if let Ok(mut stream) = UnixStream::connect(socket_path) {
260|                send_request(&mut stream, RpcMethod::HudWatch.as_str(), "{}")?;
261|                let mut reader = BufReader::new(stream);
262|                let mut line = String::default();
263|                loop {
264|                    line.clear();
265|                    if reader.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
266|                        break;
267|                    }
268|                    print!("{line}");
269|                    std::io::stdout().flush().map_err(|e| e.to_string())?;
270|                }
271|                return Ok(());
272|            }
273|        }
274|    }
275|    // Fallback: single-shot via stdio
276|    print_daemon_response(RpcMethod::HudWatch.as_str(), "{}");
277|    Ok(())
278|}
279|
280|fn main() -> Result<(), Box<dyn std::error::Error>> {
281|    let args: Vec<String> = std::env::args().skip(1).collect();
282|    let cmd = args.first().map(String::as_str).unwrap_or("status");
283|
284|    match cmd {
285|        "status" => {
286|            let payload = format!(
287|                "{{\"socket\":\"{}\",\"engine\":\"ai-osd\",\"phase\":\"stage0\"}}",
288|                DEFAULT_SOCKET_PATH
289|            );
290|            println!("{}", format_response_json(RpcMethod::GetStatus, true, &payload));
291|        }
292|        "probe" => run_probe(&args, false),
293|        "preset" => run_probe(&args, true),
294|        "psi" => run_psi(&args),
295|        "thermal" => run_thermal(&args),
296|        "plan-inference" => run_plan_inference(&args),
297|        "eval" => run_eval(&args),
298|        "system-status" => print_daemon_response(RpcMethod::SystemStatus.as_str(), "{}"),
299|        "control-service" => run_control_service(&args),
300|        "upgrade-bootc" => {
301|            let tainted = args.iter().any(|arg| arg == "--tainted");
302|            let params = format!("{{\"tainted\":{tainted}}}");
303|            print_daemon_response(RpcMethod::UpgradeBootc.as_str(), &params);
304|        }
305|        "list-containers" => print_daemon_response(RpcMethod::ListContainers.as_str(), "{}"),
306|        "inspect-container" => run_inspect_container(&args),
307|        "scoped-read" => run_scoped_read(&args),
308|        "scoped-write" => run_scoped_write(&args),
309|        "hud-state" => print_daemon_response(RpcMethod::HudState.as_str(), "{}"),
310|        "hud-watch" => return run_hud_watch(),
311|        other => {
312|            eprintln!("unknown command: {other}\ncommands: status | probe [--external-monitor] [--battery] | preset [--external-monitor] [--battery] | psi [--sample <text>] | thermal [--cpu <c>] [--gpu <c>] [--battery] | plan-inference [--difficulty reflex|standard|architectural|long] [--context <hint>] [--external-monitor] [--battery] | eval <verb> <target> [--tainted] | system-status | upgrade-bootc [--tainted] | control-service <verb> <unit> [--tainted] | list-containers | inspect-container <name-or-id> | scoped-read <path> | scoped-write <path> <content> | hud-state | hud-watch");
313|            std::process::exit(2);
314|        }
315|    }
316|
317|    Ok(())
318|}
319|
320|/// Escapes a string for safe embedding inside a JSON string literal.
321|fn json_escape(raw: &str) -> String {
322|    let mut out = String::with_capacity(raw.len());
323|    for ch in raw.chars() {
324|        match ch {
325|            '\\' => out.push_str("\\\\"),
326|            '"' => out.push_str("\\\""),
327|            '\n' => out.push_str("\\n"),
328|            '\r' => out.push_str("\\r"),
329|            '\t' => out.push_str("\\t"),
330|            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
331|            c => out.push(c),
332|        }
333|    }
334|    out
335|}
336|
337|/// Calls the running `ai-osd` daemon over the AF_UNIX socket (Unix only),
338|/// falling back to local stdio invocation when the socket is unavailable.
339|#[cfg(unix)]
340|fn send_request(stream: &mut UnixStream, method: &str, params: &str) -> Result<(), String> {
341|    writeln!(stream, "{{\"method\":\"{method}\",\"priority\":2,\"params\":{params}}}")
342|        .map_err(|e| e.to_string())
343|}
344|
345|fn call_daemon(method: &str, params_json: &str) -> Result<String, String> {
346|    #[cfg(unix)]
347|    {
348|        let socket_path = DEFAULT_SOCKET_PATH;
349|        if std::path::Path::new(socket_path).exists() {
350|            if let Ok(mut stream) = UnixStream::connect(socket_path) {
351|                send_request(&mut stream, method, params_json)?;
352|                let mut reader = BufReader::new(stream);
353|                let mut line = String::default();
354|                reader.read_line(&mut line).map_err(|e| e.to_string())?;
355|                return Ok(line.trim().to_string());
356|            }
357|        }
358|    }
359|    call_stdio_fallback(method, params_json)
360|}
361|
362|/// Fallback: invoke `ai-osd --serve-stdio` when the socket is not available.
363|fn call_stdio_fallback(method: &str, params_json: &str) -> Result<String, String> {
364|    let req = format!("{{\"method\":\"{}\",\"priority\":2,\"params\":{}}}\n", method, params_json);
365|    let output = std::process::Command::new("ai-osd")
366|        .arg("--serve-stdio")
367|        .stdin(std::process::Stdio::piped())
368|        .stdout(std::process::Stdio::piped())
369|        .spawn()
370|        .and_then(|mut child| {
371|            use std::io::Write;
372|            if let Some(mut stdin) = child.stdin.take() {
373|                stdin.write_all(req.as_bytes()).ok();
374|            }
375|            child.wait_with_output()
376|        })
377|        .map_err(|e| e.to_string())?;
378|    if output.status.success() {
379|        let stdout = String::from_utf8_lossy(&output.stdout);
380|        Ok(stdout.lines().next().unwrap_or("").trim().to_string())
381|    } else {
382|        let stderr = String::from_utf8_lossy(&output.stderr);
383|        Err(format!("ai-osd --serve-stdio failed: {stderr}"))
384|    }
385|}
386|
387|// [stripped #[cfg(test)] L387..L475; pass --include-tests to inspect]
```

### FILE: `crates/ai-hw-probe/src/main.rs`
```rs
1|use std::fs;
2|use std::path::PathBuf;
3|
4|use ai_osd_core::hardware::{
5|    compute_profile, parse_core_cpus_list, render_cpu_affinity_dropin, render_cpu_preset_ini,
6|    render_gpu_preset_ini, render_hardware_json, render_slice_topology_dropin,
7|    render_voice_affinity_dropin, HardwareProbeInput,
8|};
9|#[cfg(target_os = "linux")]
10|use ai_osd_core::hardware::compute_slice_allowed_cpus;
11|
12|fn write_atomic(dir: &std::path::Path, name: &str, content: &str) -> Result<(), String> {
13|    let path = dir.join(name);
14|    let tmp_path = dir.join(format!(".{name}.tmp"));
15|    fs::write(&tmp_path, content).map_err(|e| format!("failed to write {name}: {e}"))?;
16|    fs::rename(&tmp_path, &path).map_err(|e| format!("failed to rename {name}: {e}"))
17|}
18|
19|fn main() {
20|    let args: Vec<String> = std::env::args().skip(1).collect();
21|    let simulate_rtx3060 = args.iter().any(|a| a == "--simulate-rtx3060");
22|    let external_monitor = args.iter().any(|a| a == "--external-monitor");
23|    let on_battery = args.iter().any(|a| a == "--battery");
24|
25|    let out_dir = args
26|        .windows(2)
27|        .find(|w| w[0] == "--out-dir")
28|        .map(|w| PathBuf::from(&w[1]));
29|
30|    let (input, raw_cpu_entries) = if simulate_rtx3060 || !cfg!(target_os = "linux") {
31|        let tiger_lake_entries = vec![
32|            "0,8".to_string(),
33|            "1,9".to_string(),
34|            "2,10".to_string(),
35|            "3,11".to_string(),
36|            "4,12".to_string(),
37|            "5,13".to_string(),
38|            "6,14".to_string(),
39|            "7,15".to_string(),
40|        ];
41|        let refs: Vec<&str> = tiger_lake_entries.iter().map(String::as_str).collect();
42|        (
43|            HardwareProbeInput {
44|                total_ram_mb: 16_384,
45|                uma_carveout_mb: 0,
46|                discrete_vram_mb: Some(6_144),
47|                physical_core_ids: parse_core_cpus_list(&refs),
48|                external_dgpu_display: external_monitor,
49|                on_ac_power: !on_battery,
50|                bar1_total_mb: None,
51|            },
52|            tiger_lake_entries,
53|        )
54|    } else {
55|        match read_linux_sysfs(external_monitor, !on_battery) {
56|            Ok(pair) => pair,
57|            Err(err) => {
58|                eprintln!("ai-hw-probe: failed to read hardware topology: {err}");
59|                eprintln!("ai-hw-probe: refusing to emit a profile with guessed values (fail-closed)");
60|                std::process::exit(1);
61|            }
62|        }
63|    };
64|
65|    let cpu_refs: Vec<&str> = raw_cpu_entries.iter().map(String::as_str).collect();
66|    let profile = compute_profile(&input);
67|    if profile.bar1_warning {
68|        eprintln!(
69|            "ai-hw-probe: warning: BAR1 is {} MiB (<= 256 MiB); enable Resizable BAR in BIOS to avoid Ampere open-driver Xid 8/56 / KWin lockups",
70|            profile.bar1_total_mb.unwrap_or(0)
71|        );
72|    }
73|    let hw_json = render_hardware_json(&profile);
74|    let gpu_ini = render_gpu_preset_ini(&profile);
75|    let cpu_ini = render_cpu_preset_ini(&profile);
76|    let cpu_dropin = render_cpu_affinity_dropin(&profile.cpu_router_cores);
77|    let voice_dropin = render_voice_affinity_dropin(&profile.voice_cores);
78|    let slice_dropin = render_slice_topology_dropin(&cpu_refs);
79|
80|    if let Some(dir) = out_dir {
81|        if let Err(err) = fs::create_dir_all(&dir) {
82|            eprintln!("failed to create {}: {err}", dir.display());
83|            std::process::exit(1);
84|        }
85|        let writes = [
86|            ("hardware.json", hw_json.as_str()),
87|            ("gpu_preset.ini", gpu_ini.as_str()),
88|            ("cpu_preset.ini", cpu_ini.as_str()),
89|            ("cpu-router-affinity.conf", cpu_dropin.as_str()),
90|            ("voice-affinity.conf", voice_dropin.as_str()),
91|            ("ai-core-slice-topology.conf", slice_dropin.as_str()),
92|        ];
93|        for (name, content) in writes {
94|            if let Err(err) = write_atomic(&dir, name, content) {
95|                eprintln!("{err}");
96|                std::process::exit(1);
97|            }
98|        }
99|        #[cfg(target_os = "linux")]
100|        if !simulate_rtx3060 && dir == std::path::Path::new("/run/ai-os") {
101|            let slice_dropin_dir = std::path::Path::new("/run/systemd/system/ai-core.slice.d");
102|            if let Err(err) = fs::create_dir_all(slice_dropin_dir)
103|                .map_err(|e| format!("cannot create {}: {e}", slice_dropin_dir.display()))
104|                .and_then(|()| write_atomic(slice_dropin_dir, "10-topology.conf", &slice_dropin))
105|            {
106|                eprintln!("ai-hw-probe: warning: unable to install runtime slice drop-in: {err}");
107|            }
108|            let cpu_dropin_dir =
109|                std::path::Path::new("/run/systemd/system/ai-cpu-router.service.d");
110|            if let Err(err) = fs::create_dir_all(cpu_dropin_dir)
111|                .map_err(|e| format!("cannot create {}: {e}", cpu_dropin_dir.display()))
112|                .and_then(|()| write_atomic(cpu_dropin_dir, "10-affinity.conf", &cpu_dropin))
113|            {
114|                eprintln!(
115|                    "ai-hw-probe: warning: unable to install runtime cpu-router drop-in: {err}"
116|                );
117|            }
118|            let allowed_cpus = compute_slice_allowed_cpus(&cpu_refs);
119|            if !allowed_cpus.is_empty() {
120|                apply_systemd_runtime_property("ai-core.slice", "AllowedCPUs", &allowed_cpus);
121|            }
122|            if !profile.cpu_router_cores.is_empty() {
123|                apply_systemd_runtime_property(
124|                    "ai-cpu-router.service",
125|                    "CPUAffinity",
126|                    &profile.cpu_router_cores,
127|                );
128|            }
129|        }
130|        println!("wrote AI-OS hardware profile to {}", dir.display());
131|    } else {
132|        print!("{hw_json}");
133|    }
134|}
135|
136|use std::io::Read as _;
137|
138|#[cfg(target_os = "linux")]
139|fn apply_systemd_runtime_property(unit: &str, prop: &str, cpus: &[u32]) {
140|    let list = cpus
141|        .iter()
142|        .map(u32::to_string)
143|        .collect::<Vec<_>>()
144|        .join(",");
145|    let assignment = format!("{prop}={list}");
146|    match std::process::Command::new("systemctl")
147|        .args(["set-property", "--runtime", unit, &assignment])
148|        .status()
149|    {
150|        Ok(status) if status.success() => {}
151|        Ok(status) => {
152|            eprintln!("ai-hw-probe: warning: systemctl set-property {unit} {assignment} exited {status}");
153|        }
154|        Err(err) => {
155|            eprintln!("ai-hw-probe: warning: failed to invoke systemctl for {unit}: {err}");
156|        }
157|    }
158|}
159|
160|/// Checks whether a `/sys/devices/system/cpu` directory entry name is `cpu<digits>`.
161|fn is_cpu_sysfs_dir(name: &str) -> bool {
162|    let Some(suffix) = name.strip_prefix("cpu") else {
163|        return false;
164|    };
165|    !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
166|}
167|
168|/// Reads Linux sysfs/DRM/NVML/UPower to build hardware probe input.
169|///
170|/// Returns an error if any required file is missing or unreadable. This is
171|/// intentional: we fail closed rather than emitting a profile with guessed
172|/// values that could cause unsafe VRAM/CPU allocations.
173|///
174|/// OPT-028: reuses a single `String` scratch buffer across sysfs reads via
175|/// `File::read_to_string(&mut buf)` to cut heap churn during hotplug re-probes.
176|fn read_linux_sysfs(
177|    external_override: bool,
178|    _on_ac_default: bool,
179|) -> Result<(HardwareProbeInput, Vec<String>), String> {
180|    // --- CPU topology: required ---
181|    let mut cpu_entries = Vec::new();
182|    let read_dir = fs::read_dir("/sys/devices/system/cpu")
183|        .map_err(|e| format!("cannot read /sys/devices/system/cpu: {e}"))?;
184|    let mut scratch = String::new();
185|    for entry in read_dir.flatten() {
186|        let name = entry.file_name().to_string_lossy().to_string();
187|        if is_cpu_sysfs_dir(&name) {
188|            let online = entry.path().join("online");
189|            if let Ok(state) = fs::read_to_string(&online) {
190|                if state.trim() == "0" {
191|                    continue;
192|                }
193|            }
194|            let topo = entry.path().join("topology/core_cpus_list");
195|            scratch.clear();
196|            fs::File::open(&topo)
197|                .and_then(|mut f| f.read_to_string(&mut scratch))
198|                .map_err(|e| format!("cannot read {}: {e}", topo.display()))?;
199|            cpu_entries.push(scratch.clone());
200|        }
201|    }
202|    let refs: Vec<&str> = cpu_entries.iter().map(String::as_str).collect();
203|    let physical_core_ids = if refs.is_empty() {
204|        return Err("no CPU topology files found in /sys/devices/system/cpu/cpu*/topology/core_cpus_list".to_string());
205|    } else {
206|        parse_core_cpus_list(&refs)
207|    };
208|
209|    // --- Host RAM: required ---
210|    scratch.clear();
211|    fs::File::open("/proc/meminfo")
212|        .and_then(|mut f| f.read_to_string(&mut scratch))
213|        .map_err(|e| format!("cannot read /proc/meminfo: {e}"))?;
214|    let total_ram_mb = scratch
215|        .lines()
216|        .find(|l| l.starts_with("MemTotal:"))
217|        .and_then(|l| l.split_whitespace().nth(1))
218|        .and_then(|kb| kb.parse::<u64>().ok())
219|        .map(|kb| kb / 1024)
220|        .ok_or_else(|| "MemTotal not found or unparseable in /proc/meminfo".to_string())?;
221|
222|    // --- External dGPU display: optional (may be absent on headless/integrated) ---
223|    let external_dgpu_display = external_override || detect_external_drm_connected();
224|
225|    // --- AC power state: required ---
226|    let on_ac_power = detect_ac_power()?;
227|
228|    // --- Discrete VRAM: optional (None = integrated graphics / no discrete GPU) ---
229|    let discrete_vram_mb = detect_linux_vram_mb();
230|    let bar1_total_mb = detect_linux_bar1_mb();
231|
232|    Ok((
233|        HardwareProbeInput {
234|            total_ram_mb,
235|            uma_carveout_mb: 0,
236|            discrete_vram_mb,
237|            physical_core_ids,
238|            external_dgpu_display,
239|            on_ac_power,
240|            bar1_total_mb,
241|        },
242|        cpu_entries,
243|    ))
244|}
245|
246|/// Parses `nvidia-smi -q -d MEMORY` output and extracts BAR1 Memory Usage Total (in MiB).
247|pub fn parse_nvidia_smi_bar1_mb(raw: &str) -> Option<u64> {
248|    let mut in_bar1 = false;
249|    for line in raw.lines() {
250|        let trimmed = line.trim();
251|        if trimmed.is_empty() {
252|            continue;
253|        }
254|        if !in_bar1 {
255|            if trimmed.to_ascii_lowercase().contains("bar1 memory usage") {
256|                in_bar1 = true;
257|            }
258|            continue;
259|        }
260|        if let Some(rest) = trimmed.strip_prefix("Total") {
261|            let Some(val_part) = rest.trim_start().strip_prefix(':') else {
262|                continue;
263|            };
264|            let mb = val_part
265|                .split_whitespace()
266|                .next()
267|                .and_then(|tok| tok.parse::<u64>().ok())
268|                .filter(|v| *v > 0);
269|            return mb;
270|        }
271|        if !trimmed.contains(':') {
272|            break;
273|        }
274|    }
275|    None
276|}
277|
278|/// Non-fatal BAR1 aperture detection via `nvidia-smi -q -d MEMORY`.
279|/// Returns `None` on VMs, non-NVIDIA GPUs, or when `nvidia-smi` is unavailable.
280|fn detect_linux_bar1_mb() -> Option<u64> {
281|    let output = std::process::Command::new("nvidia-smi")
282|        .args(["-q", "-d", "MEMORY"])
283|        .output()
284|        .ok()?;
285|    if !output.status.success() {
286|        return None;
287|    }
288|    let text = std::str::from_utf8(&output.stdout).ok()?;
289|    parse_nvidia_smi_bar1_mb(text)
290|}
291|
292|/// Parses `nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits` output.
293|pub fn parse_nvidia_smi_total_mb(raw: &str) -> Option<u64> {
294|    raw.lines()
295|        .map(str::trim)
296|        .find(|line| !line.is_empty())
297|        .and_then(|first| first.split(',').next())
298|        .and_then(|tok| tok.trim().parse::<u64>().ok())
299|        .filter(|mb| *mb > 0)
300|}
301|
302|/// Detects discrete GPU VRAM via `nvidia-smi`, falling back to AMD sysfs `mem_info_vram_total`.
303|/// Returns `None` if no discrete GPU is detected (integrated graphics only).
304|fn detect_linux_vram_mb() -> Option<u64> {
305|    if let Ok(output) = std::process::Command::new("nvidia-smi")
306|        .args(["--query-gpu=memory.total", "--format=csv,noheader,nounits"])
307|        .output()
308|    {
309|        if output.status.success() {
310|            if let Ok(text) = std::str::from_utf8(&output.stdout) {
311|                if let Some(mb) = parse_nvidia_smi_total_mb(text) {
312|                    return Some(mb);
313|                }
314|            }
315|        }
316|    }
317|
318|    if let Ok(read_dir) = fs::read_dir("/sys/class/drm") {
319|        for entry in read_dir.flatten() {
320|            let vram_file = entry.path().join("device/mem_info_vram_total");
321|            if let Ok(txt) = fs::read_to_string(&vram_file) {
322|                if let Ok(bytes) = txt.trim().parse::<u64>() {
323|                    if bytes > 0 {
324|                        return Some(bytes / (1024 * 1024));
325|                    }
326|                }
327|            }
328|        }
329|    }
330|    None
331|}
332|
333|fn detect_external_drm_connected() -> bool {
334|    let Ok(read_dir) = fs::read_dir("/sys/class/drm") else {
335|        return false;
336|    };
337|    for entry in read_dir.flatten() {
338|        let name = entry.file_name().to_string_lossy().to_string();
339|        if name.contains("HDMI") || name.contains("DP-") {
340|            if let Ok(status) = fs::read_to_string(entry.path().join("status")) {
341|                if status.trim() == "connected" {
342|                    return true;
343|                }
344|            }
345|        }
346|    }
347|    false
348|}
349|
350|/// Detects AC power state from `/sys/class/power_supply`.
351|///
352|/// Returns `Ok(true)` when no AC/Mains power supply entries exist at all
353|/// (normal on desktops and VMs without a battery — treat as mains-powered).
354|/// Fails closed when a power supply entry exists but its `online` file is
355|/// unreadable or corrupt.
356|fn detect_ac_power() -> Result<bool, String> {
357|    let Ok(entries) = fs::read_dir("/sys/class/power_supply") else {
358|        // No power_supply directory at all (headless container/VM): treat as mains.
359|        return Ok(true);
360|    };
361|    let ac_entries: Vec<_> = entries
362|        .flatten()
363|        .filter(|e| {
364|            let name = e.file_name().to_string_lossy().to_string();
365|            name.starts_with("AC") || name.starts_with("Mains")
366|        })
367|        .collect();
368|    if ac_entries.is_empty() {
369|        // No AC/Mains power supply present (desktop or VM without battery).
370|        return Ok(true);
371|    }
372|    // A power supply exists — its `online` file must be readable and valid.
373|    if let Some(entry) = ac_entries.first() {
374|        let online_path = entry.path().join("online");
375|        match fs::read_to_string(&online_path) {
376|            Ok(content) => {
377|                match content.trim().parse::<u8>() {
378|                    Ok(v) => return Ok(v == 1),
379|                    Err(e) => {
380|                        return Err(format!("invalid AC online value in {}: {e}", online_path.display()))
381|                    }
382|                }
383|            }
384|            Err(e) => {
385|                return Err(format!("cannot read AC power supply online state from {}: {e}", online_path.display()))
386|            }
387|        }
388|    }
389|    Ok(true)
390|}
391|
392|// [stripped #[cfg(test)] L392..L492; pass --include-tests to inspect]
```

### FILE: `crates/ai-osd-pilot/src/lib.rs`
```rs
1|//! 3-tier bare-metal GUI pilot (AT-SPI2 semantic tree -> UI-TARS-2B-SFT -> RequireHumanApproval).
2|
3|#[derive(Debug, Clone, Copy, PartialEq, Eq)]
4|pub struct Rect {
5|    pub x: i32,
6|    pub y: i32,
7|    pub width: i32,
8|    pub height: i32,
9|}
10|
11|impl Rect {
12|    pub fn center(self) -> (i32, i32) {
13|        (self.x + self.width / 2, self.y + self.height / 2)
14|    }
15|}
16|
17|#[derive(Debug, Clone, PartialEq, Eq)]
18|pub struct A11yNode {
19|    pub id: String,
20|    pub name: String,
21|    pub role: String,
22|    pub local_bounds: Rect,
23|    pub sensitive: bool,
24|    pub supports_do_action: bool,
25|}
26|
27|#[derive(Debug, Clone, PartialEq, Eq)]
28|pub enum PilotTier {
29|    Tier1AtSpiSemantic,
30|    Tier2UiTarsGrounding { model: &'static str, vram_mb: u32 },
31|}
32|
33|#[derive(Debug, Clone, PartialEq, Eq)]
34|pub enum PilotActionPlan {
35|    RequireHumanApproval {
36|        control_name: String,
37|        reason: String,
38|    },
39|    SemanticDoAction {
40|        node_id: String,
41|    },
42|    VirtualPointerClick {
43|        tier: PilotTier,
44|        screen_x: i32,
45|        screen_y: i32,
46|    },
47|}
48|
49|const SENSITIVE_KEYWORDS: &[&str] = &[
50|    "pay", "purchase", "delete", "send", "submit", "transfer", "confirm",
51|];
52|
53|/// Parses Hyprland `j/activewindow` JSON payload (`"at": [x, y]`) without external JSON crates.
54|pub fn parse_hyprland_window_origin(active_window_json: &str) -> Result<(i32, i32), String> {
55|    let at_idx = active_window_json
56|        .find("\"at\"")
57|        .ok_or_else(|| "missing `at` field in Hyprland activewindow JSON".to_string())?;
58|    let rest = &active_window_json[at_idx..];
59|    let open = rest.find('[').ok_or_else(|| "missing `[`".to_string())?;
60|    let close = rest[open..].find(']').ok_or_else(|| "missing `]`".to_string())? + open;
61|    let coords: Vec<&str> = rest[open + 1..close].split(',').map(str::trim).collect();
62|    if coords.len() != 2 {
63|        return Err("expected [x, y] pair".into());
64|    }
65|    let x = coords[0].parse::<i32>().map_err(|e| format!("bad x: {e}"))?;
66|    let y = coords[1].parse::<i32>().map_err(|e| format!("bad y: {e}"))?;
67|    Ok((x, y))
68|}
69|
70|/// Converts window-local AT-SPI2 coordinates into absolute compositor pointer coordinates.
71|pub fn resolve_screen_coordinates(window_origin: (i32, i32), local_bounds: Rect) -> (i32, i32) {
72|    let (cx, cy) = local_bounds.center();
73|    (window_origin.0 + cx, window_origin.1 + cy)
74|}
75|
76|pub fn requires_human_approval(node: &A11yNode) -> Option<String> {
77|    if node.sensitive {
78|        return Some(format!("Control `{}` marked sensitive=true", node.name));
79|    }
80|    let lower = node.name.to_ascii_lowercase();
81|    for kw in SENSITIVE_KEYWORDS {
82|        if lower.contains(kw) {
83|            return Some(format!(
84|                "Control `{}` matches protected keyword `{kw}`",
85|                node.name
86|            ));
87|        }
88|    }
89|    None
90|}
91|
92|/// Executes Tier 1 AT-SPI2 semantic tree when >= 3 nodes exist; escalates to Tier 2
93|/// UI-TARS-2B-SFT (1,120 MB VRAM) for custom canvas/WebGL surfaces.
94|pub fn plan_gui_action(
95|    tree_nodes: &[A11yNode],
96|    target: &A11yNode,
97|    window_origin: (i32, i32),
98|    active_vram_mb: u32,
99|    internal_display: bool,
100|) -> Result<PilotActionPlan, String> {
101|    if let Some(reason) = requires_human_approval(target) {
102|        return Ok(PilotActionPlan::RequireHumanApproval {
103|            control_name: target.name.clone(),
104|            reason,
105|        });
106|    }
107|    if tree_nodes.len() >= 3 {
108|        if target.supports_do_action {
109|            return Ok(PilotActionPlan::SemanticDoAction {
110|                node_id: target.id.clone(),
111|            });
112|        }
113|        let (screen_x, screen_y) = resolve_screen_coordinates(window_origin, target.local_bounds);
114|        return Ok(PilotActionPlan::VirtualPointerClick {
115|            tier: PilotTier::Tier1AtSpiSemantic,
116|            screen_x,
117|            screen_y,
118|        });
119|    }
120|    // Tier 2 Escalation: UI-TARS-2B-SFT (Q4_K_M = 1,120 MB) co-resident with Qwen-8B (4,100 MB)
121|    const UI_TARS_VRAM_MB: u32 = 1120;
122|    let ceiling = if internal_display { 5300 } else { 4800 };
123|    if active_vram_mb + UI_TARS_VRAM_MB > ceiling {
124|        return Err(format!(
125|            "VRAM ceiling exceeded: {} + {} > {} MB",
126|            active_vram_mb, UI_TARS_VRAM_MB, ceiling
127|        ));
128|    }
129|    let (screen_x, screen_y) = resolve_screen_coordinates(window_origin, target.local_bounds);
130|    Ok(PilotActionPlan::VirtualPointerClick {
131|        tier: PilotTier::Tier2UiTarsGrounding {
132|            model: "UI-TARS-2B-SFT-Q4_K_M",
133|            vram_mb: UI_TARS_VRAM_MB,
134|        },
135|        screen_x,
136|        screen_y,
137|    })
138|}
139|
140|// [stripped #[cfg(test)] L140..L232; pass --include-tests to inspect]
```

### FILE: `crates/ai-osd-pilot/src/main.rs`
```rs
1|use ai_osd_core::varlink_events::HudVarlinkEvent;
2|use ai_osd_pilot::{
3|    parse_hyprland_window_origin, plan_gui_action, A11yNode, PilotActionPlan, PilotTier, Rect,
4|};
5|
6|fn run_demo_pilot() -> String {
7|    let origin = parse_hyprland_window_origin(r#"{"address":"0x1","at":[120,80],"size":[800,600]}"#)
8|        .expect("demo Hyprland origin must parse");
9|    let refresh = A11yNode {
10|        id: "btn-refresh".into(),
11|        name: "Refresh".into(),
12|        role: "push-button".into(),
13|        local_bounds: Rect {
14|            x: 10,
15|            y: 20,
16|            width: 100,
17|            height: 40,
18|        },
19|        sensitive: false,
20|        supports_do_action: false,
21|    };
22|    let purchase = A11yNode {
23|        id: "btn-pay".into(),
24|        name: "Confirm Purchase".into(),
25|        role: "push-button".into(),
26|        local_bounds: Rect {
27|            x: 200,
28|            y: 20,
29|            width: 120,
30|            height: 40,
31|        },
32|        sensitive: false,
33|        supports_do_action: true,
34|    };
35|    let total = A11yNode {
36|        id: "lbl-total".into(),
37|        name: "Total".into(),
38|        role: "label".into(),
39|        local_bounds: Rect {
40|            x: 10,
41|            y: 80,
42|            width: 80,
43|            height: 20,
44|        },
45|        sensitive: false,
46|        supports_do_action: false,
47|    };
48|    let tree = vec![refresh.clone(), purchase.clone(), total];
49|
50|    let (tier1_x, tier1_y) = match plan_gui_action(&tree, &refresh, origin, 4100, true).unwrap() {
51|        PilotActionPlan::VirtualPointerClick {
52|            tier: PilotTier::Tier1AtSpiSemantic,
53|            screen_x,
54|            screen_y,
55|        } => (screen_x, screen_y),
56|        other => panic!("unexpected Tier 1 plan: {other:?}"),
57|    };
58|
59|    let approval_json = match plan_gui_action(&tree, &purchase, origin, 4100, true).unwrap() {
60|        PilotActionPlan::RequireHumanApproval {
61|            control_name,
62|            reason,
63|        } => HudVarlinkEvent::RequireHumanApproval {
64|            request_id: "demo-pilot-1".into(),
65|            source: "gui_pilot".into(),
66|            action_label: control_name,
67|            taint_mask: 0x0,
68|            reason,
69|        }
70|        .to_json(),
71|        other => panic!("unexpected sensitive plan: {other:?}"),
72|    };
73|
74|    format!(
75|        "{{\"ok\":true,\"origin\":[{},{}],\"tier1_click\":[{},{}],\"approval_event\":{}}}",
76|        origin.0, origin.1, tier1_x, tier1_y, approval_json
77|    )
78|}
79|
80|fn main() {
81|    let args: Vec<String> = std::env::args().collect();
82|    if args.iter().any(|a| a == "--demo-pilot") {
83|        println!("{}", run_demo_pilot());
84|        return;
85|    }
86|    println!("{{\"ok\":true,\"service\":\"ai-osd-pilot\",\"modes\":[\"--demo-pilot\"]}}");
87|}
```

### FILE: `crates/libaios/src/lib.rs`
```rs
1|//! Compiled C ABI library for `libaios`.
2|//!
3|//! Exposes `aios_rpc_call` and `aios_evaluate_intent` over a stable FFI contract
4|//! matching `sdk/c/libaios.h`. All domain logic delegates to `ai_osd_core`
5|//! (pure-`std`, serde-free); this crate adds no third-party dependencies.
6|//!
7|//! # Safety
8|//!
9|//! All exported functions are `extern "C"` with `#[no_mangle]`. They never
10|//! panic across the FFI boundary: every exported entry point is wrapped in
11|//! `std::panic::catch_unwind` and returns a documented negative error code
12|//! instead of unwinding into C.
13|
14|use std::ffi::CStr;
15|use std::os::raw::{c_char, c_int, c_uint};
16|use std::panic;
17|
18|use ai_osd_core::intent::{IntentGate, IntentRequest, IntentVerb, TrustLevel};
19|use ai_osd_core::protocol::{format_request_json, format_response_json, RpcMethod, RequestPriority};
20|
21|/// Negative error codes returned across the FFI boundary.
22|///
23|/// C callers should treat any value `< 0` as an error; `0` means success
24|/// and the response was written into `out_buf`.
25|#[repr(i32)]
26|#[derive(Debug, Clone, Copy, PartialEq, Eq)]
27|pub enum AiosError {
28|    /// Operation succeeded; response written to `out_buf`.
29|    Ok = 0,
30|    /// One or more required pointers were null.
31|    NullPointer = -1,
32|    /// `method` string did not match a known RPC method.
33|    InvalidMethod = -2,
34|    /// `priority` value was not 1, 2, or 3.
35|    InvalidPriority = -3,
36|    /// `out_buf` was too small to hold the response.
37|    BufferTooSmall = -4,
38|    /// Unix domain sockets are not supported on this platform (Windows).
39|    PlatformNotSupported = -5,
40|    /// Failed to open/connect the Unix socket (Unix only).
41|    SocketError = -6,
42|    /// Failed to read or parse the daemon response.
43|    ResponseError = -7,
44|}
45|
46|impl From<i32> for AiosError {
47|    fn from(v: i32) -> Self {
48|        match v {
49|            0 => AiosError::Ok,
50|            -1 => AiosError::NullPointer,
51|            -2 => AiosError::InvalidMethod,
52|            -3 => AiosError::InvalidPriority,
53|            -4 => AiosError::BufferTooSmall,
54|            -5 => AiosError::PlatformNotSupported,
55|            -6 => AiosError::SocketError,
56|            _ => AiosError::ResponseError,
57|        }
58|    }
59|}
60|
61|/// Convert a C `aios_priority_t` (1/2/3) into `RequestPriority`.
62|fn priority_from_c(value: c_int) -> Option<RequestPriority> {
63|    match value {
64|        1 => Some(RequestPriority::BackgroundIndex),
65|        2 => Some(RequestPriority::InteractiveUser),
66|        3 => Some(RequestPriority::GameYield),
67|        _ => None,
68|    }
69|}
70|
71|/// Convert a C `bool` (0 / non-zero) into a `bool`.
72|fn bool_from_c(value: c_int) -> bool {
73|    value != 0
74|}
75|
76|/// Convert `&[TrustLevel]` context taints from two C booleans.
77|fn context_taints_from_c(tainted: bool, secret_read: bool) -> Vec<TrustLevel> {
78|    let mut taints: Vec<TrustLevel> = Vec::with_capacity(2);
79|    if secret_read {
80|        taints.push(TrustLevel::TaintedSecretRead);
81|    }
82|    if tainted {
83|        taints.push(TrustLevel::TaintedExternal);
84|    }
85|    taints
86|}
87|
88|/// Read a null-terminated C string safely, returning `None` if the pointer is
89|/// null or the bytes are not valid UTF-8.
90|unsafe fn c_str_to_str(ptr: *const c_char) -> Option<&'static str> {
91|    if ptr.is_null() {
92|        return None;
93|    }
94|    // Safety: the caller guarantees `ptr` points to a valid null-terminated
95|    // C string for the duration of the call.
96|    let bytes = unsafe { CStr::from_ptr(ptr).to_bytes() };
97|    std::str::from_utf8(bytes).ok()
98|}
99|
100|/// Write a null-terminated response into `out_buf`, returning the number of
101|/// bytes written (including NUL) or `AiosError::BufferTooSmall` as a negative.
102|fn write_out_buf(out_buf: *mut c_char, out_buf_size: c_uint, text: &str) -> c_int {
103|    if out_buf.is_null() || out_buf_size == 0 {
104|        return AiosError::NullPointer as c_int;
105|    }
106|    // Need room for the NUL terminator.
107|    let needed = text.len() + 1;
108|    if needed > out_buf_size as usize {
109|        return AiosError::BufferTooSmall as c_int;
110|    }
111|    // Safety: `out_buf` points to `out_buf_size` valid bytes for writing.
112|    unsafe {
113|        std::ptr::copy_nonoverlapping(text.as_ptr(), out_buf.cast::<u8>(), text.len());
114|        *out_buf.add(text.len()) = 0; // NUL terminator
115|    }
116|    needed as c_int
117|}
118|
119|/// Execute a single FFI operation, catching any panic and returning an error
120|/// code instead of unwinding into C.
121|fn run_safe<F: FnOnce() -> c_int + std::panic::UnwindSafe>(f: F) -> c_int {
122|    match panic::catch_unwind(f) {
123|        Ok(code) => code,
124|        Err(_) => AiosError::ResponseError as c_int,
125|    }
126|}
127|
128|// ---------------------------------------------------------------------------
129|// Public FFI API
130|// ---------------------------------------------------------------------------
131|
132|/// Send one newline-delimited JSON-RPC frame to `ai-osd` over a Unix domain
133|/// socket and copy the first response line into `out_buf`.
134|///
135|/// # Parameters
136|/// - `socket_path`: null-terminated path to the `ai-osd` socket.
137|/// - `method`: null-terminated RPC method name (e.g. `"org.aios.Engine.GetStatus"`).
138|/// - `priority`: `aios_priority_t` (1=background, 2=interactive, 3=game yield).
139|/// - `params_json`: null-terminated JSON object string for the `params` field.
140|/// - `out_buf`: caller-allocated buffer receiving the NUL-terminated response.
141|/// - `out_buf_size`: size of `out_buf` in bytes.
142|///
143|/// # Returns
144|/// Number of bytes written to `out_buf` (including NUL) on success (`>= 0`),
145|/// or a negative `AiosError` code on failure.
146|///
147|/// # Safety
148|/// Caller must ensure all non-null pointers are valid for the duration of the
149|/// call and `out_buf` has at least `out_buf_size` bytes of writable memory.
150|#[allow(clippy::not_unsafe_ptr_arg_deref)]
151|#[no_mangle]
152|pub unsafe extern "C" fn aios_rpc_call(
153|    socket_path: *const c_char,
154|    method: *const c_char,
155|    priority: c_int,
156|    params_json: *const c_char,
157|    out_buf: *mut c_char,
158|    out_buf_size: c_uint,
159|) -> c_int {
160|    run_safe(|| {
161|        let socket_path = match unsafe { c_str_to_str(socket_path) } {
162|            Some(s) => s,
163|            None => return AiosError::NullPointer as c_int,
164|        };
165|        let method_str = match unsafe { c_str_to_str(method) } {
166|            Some(s) => s,
167|            None => return AiosError::NullPointer as c_int,
168|        };
169|        let params = match unsafe { c_str_to_str(params_json) } {
170|            Some(s) => s,
171|            None => return AiosError::NullPointer as c_int,
172|        };
173|
174|        let rpc_method = match RpcMethod::parse(method_str) {
175|            Some(m) => m,
176|            None => return AiosError::InvalidMethod as c_int,
177|        };
178|        let req_priority = match priority_from_c(priority) {
179|            Some(p) => p,
180|            None => return AiosError::InvalidPriority as c_int,
181|        };
182|
183|        // Sanitize params so embedded newlines cannot split the JSON-RPC frame.
184|        let params_clean = params.replace(['\n', '\r'], "");
185|
186|        // Validate output buffer before any socket I/O.
187|        if out_buf.is_null() || out_buf_size == 0 {
188|            return AiosError::NullPointer as c_int;
189|        }
190|
191|        let req = ai_osd_core::protocol::RpcRequest {
192|            method: rpc_method,
193|            priority: req_priority,
194|            payload_json: params_clean,
195|        };
196|        let frame = format_request_json(&req);
197|
198|        #[cfg(unix)]
199|        {
200|            use std::io::{BufRead, Write};
201|            use std::os::unix::net::UnixStream;
202|
203|            let mut stream = match UnixStream::connect(socket_path) {
204|                Ok(s) => s,
205|                Err(_) => return AiosError::SocketError as c_int,
206|            };
207|            // Bound the socket I/O wait so a hung daemon cannot block forever.
208|            stream
209|                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
210|                .ok();
211|            stream
212|                .set_write_timeout(Some(std::time::Duration::from_secs(5)))
213|                .ok();
214|            if stream.write_all(frame.as_bytes()).is_err() {
215|                return AiosError::SocketError as c_int;
216|            }
217|            if stream.write_all(b"\n").is_err() {
218|                return AiosError::SocketError as c_int;
219|            }
220|            let mut reader = std::io::BufReader::new(stream);
221|            let mut line = String::default();
222|            if reader.read_line(&mut line).is_err() {
223|                return AiosError::ResponseError as c_int;
224|            }
225|            let line = line.trim_end_matches('\n').trim_end_matches('\r');
226|            write_out_buf(out_buf, out_buf_size, line)
227|        }
228|
229|        #[cfg(not(unix))]
230|        {
231|            let _ = socket_path;
232|            let _ = frame;
233|            let _ = out_buf;
234|            let _ = out_buf_size;
235|            AiosError::PlatformNotSupported as c_int
236|        }
237|    })
238|}
239|
240|/// Evaluate one allowlisted `IntentGate` request and copy the decision into
241|/// `out_buf` as a JSON-RPC response envelope.
242|///
243|/// # Parameters
244|/// - `socket_path`: reserved for future use; must be non-null (validated but unused).
245|/// - `verb`: null-terminated intent verb (e.g. `"yield_vram_for_game"`).
246|/// - `target`: null-terminated intent target path/identifier.
247|/// - `tainted`: C bool — context is tainted by external data.
248|/// - `secret_read`: C bool — context has read sensitive credential material.
249|/// - `out_buf`: caller-allocated buffer receiving the NUL-terminated response.
250|/// - `out_buf_size`: size of `out_buf` in bytes.
251|///
252|/// # Returns
253|/// Number of bytes written to `out_buf` (including NUL) on success (`>= 0`),
254|/// or a negative `AiosError` code on failure.
255|///
256|/// # Safety
257|/// Caller must ensure all non-null pointers are valid for the duration of the
258|/// call and `out_buf` has at least `out_buf_size` bytes of writable memory.
259|#[allow(clippy::not_unsafe_ptr_arg_deref)]
260|#[no_mangle]
261|pub unsafe extern "C" fn aios_evaluate_intent(
262|    socket_path: *const c_char,
263|    verb: *const c_char,
264|    target: *const c_char,
265|    tainted: c_int,
266|    secret_read: c_int,
267|    out_buf: *mut c_char,
268|    out_buf_size: c_uint,
269|) -> c_int {
270|    run_safe(|| {
271|        // Validate socket_path is present even though reserved for future use.
272|        if socket_path.is_null() {
273|            return AiosError::NullPointer as c_int;
274|        }
275|        let _ = unsafe { c_str_to_str(socket_path) }; // reserved for future socket-based intent evaluation
276|        let verb_str = match unsafe { c_str_to_str(verb) } {
277|            Some(s) => s,
278|            None => return AiosError::NullPointer as c_int,
279|        };
280|        let target_str = match unsafe { c_str_to_str(target) } {
281|            Some(s) => s,
282|            None => return AiosError::NullPointer as c_int,
283|        };
284|
285|        let intent_verb = match IntentVerb::parse(verb_str) {
286|            Some(v) => v,
287|            None => return AiosError::InvalidMethod as c_int,
288|        };
289|
290|        let req = IntentRequest {
291|            verb: intent_verb,
292|            target: target_str.to_string(),
293|        };
294|        let taints = context_taints_from_c(bool_from_c(tainted), bool_from_c(secret_read));
295|
296|        let gate = IntentGate::new(3);
297|        let decision = gate.evaluate(&req, &taints);
298|
299|        let ok = matches!(
300|            decision,
301|            ai_osd_core::intent::IntentDecision::AllowCached
302|                | ai_osd_core::intent::IntentDecision::AllowExecute
303|        );
304|        let payload = format!("{{\"decision\":\"{}\"}}", decision.as_str());
305|        let response = format_response_json(
306|            ai_osd_core::protocol::RpcMethod::EvaluateIntent,
307|            ok,
308|            &payload,
309|        );
310|
311|        let rc = write_out_buf(out_buf, out_buf_size, &response);
312|        if rc < 0 { rc } else { 0 }
313|    })
314|}
315|
316|// ---------------------------------------------------------------------------
317|// Unit tests (deterministic, run on all platforms)
318|// ---------------------------------------------------------------------------
319|
320|// [stripped #[cfg(test)] L320..L417; pass --include-tests to inspect]
418|
419|// ---------------------------------------------------------------------------
420|// Integration test for Unix round-trip (Unix only)
421|// ---------------------------------------------------------------------------
422|
423|#[cfg(all(test, unix))]
424|mod unix_tests {
425|    use super::*;
426|    use std::ffi::CString;
427|    use std::io::{BufRead, Write};
428|    use std::os::unix::fs::DirBuilderExt;
429|    use std::os::unix::net::UnixListener;
430|    use std::thread;
431|    use std::time::{Duration, SystemTime, UNIX_EPOCH};
432|
433|    fn get_status(case: &str, buf: &mut [u8]) -> c_int {
434|        // Bind before starting the client. A socket file left by a previous test
435|        // process is not evidence that a listener is ready.
436|        let nonce = SystemTime::now()
437|            .duration_since(UNIX_EPOCH)
438|            .unwrap()
439|            .as_nanos();
440|        let dir =
441|            std::env::temp_dir().join(format!("aios-{}-{nonce:x}-{case}", std::process::id()));
442|        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
443|        let path = dir.join("rpc");
444|        let socket_path = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
445|        let listener = UnixListener::bind(&path).expect("bind mock daemon");
446|        let server = thread::spawn(move || {
447|            let (mut conn, _) = listener.accept().expect("accept test request");
448|            conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
449|            let mut line = String::default();
450|            std::io::BufReader::new(&conn).read_line(&mut line).unwrap();
451|            assert!(line.contains(RpcMethod::GetStatus.as_str()));
452|            let response = format_response_json(
453|                RpcMethod::GetStatus,
454|                true,
455|                r#"{"ready":true,"version":"0.1.0"}"#,
456|            );
457|            writeln!(conn, "{response}").unwrap();
458|        });
459|        let n = unsafe {
460|            aios_rpc_call(
461|                socket_path.as_ptr(),
462|                c"org.aios.Engine.GetStatus".as_ptr(),
463|                2,
464|                c"{}".as_ptr(),
465|                buf.as_mut_ptr().cast::<c_char>(),
466|                buf.len() as c_uint,
467|            )
468|        };
469|        std::fs::remove_file(path).unwrap();
470|        std::fs::remove_dir(dir).unwrap();
471|        // Only a completed read can guarantee that the server left accept().
472|        assert!(
473|            n > 0 || n == AiosError::BufferTooSmall as c_int,
474|            "RPC failed: {n}"
475|        );
476|        server.join().unwrap();
477|        n
478|    }
479|
480|    #[test]
481|    fn aios_rpc_call_round_trip_get_status() {
482|        let mut buf = [0u8; 256];
483|        let n = get_status("status", &mut buf);
484|        assert!(n > 0, "expected positive byte count, got {n}");
485|        let response = std::str::from_utf8(&buf[..(n as usize - 1)]).unwrap();
486|        assert!(response.contains("\"ok\":true"));
487|        assert!(response.contains("\"ready\":true"));
488|    }
489|
490|    #[test]
491|    fn aios_rpc_call_rejects_invalid_method() {
492|        // Validation must reject the method before attempting a connection.
493|        let mut buf = [0u8; 256];
494|        let n = unsafe {
495|            aios_rpc_call(
496|                c"".as_ptr(),
497|                c"org.aios.Engine.NonExistent".as_ptr(),
498|                2,
499|                c"{}".as_ptr(),
500|                buf.as_mut_ptr().cast::<c_char>(),
501|                buf.len() as c_uint,
502|            )
503|        };
504|        assert_eq!(n, AiosError::InvalidMethod as c_int);
505|    }
506|
507|    #[test]
508|    fn aios_rpc_call_rejects_null_pointer() {
509|        let mut buf = [0u8; 256];
510|        let n = unsafe {
511|            aios_rpc_call(
512|                std::ptr::null(),
513|                c"org.aios.Engine.GetStatus".as_ptr(),
514|                2,
515|                c"{}".as_ptr(),
516|                buf.as_mut_ptr().cast::<c_char>(),
517|                buf.len() as c_uint,
518|            )
519|        };
520|        assert_eq!(n, AiosError::NullPointer as c_int);
521|    }
522|
523|    #[test]
524|    fn aios_rpc_call_buffer_too_small() {
525|        let mut buf = [0u8; 2];
526|        let n = get_status("small", &mut buf);
527|        assert_eq!(n, AiosError::BufferTooSmall as c_int);
528|    }
529|}
```

### FILE: `hud/ai-os-ghostpill-action.sh`
```sh
1|#!/usr/bin/env bash
2|set -euo pipefail
3|
4|DRY_RUN=false
5|ACTION=""
6|ID=""
7|
8|while [[ $# -gt 0 ]]; do
9|    case "$1" in
10|        --dry-run)
11|            DRY_RUN=true
12|            shift
13|            ;;
14|        approve|reject|undo)
15|            ACTION="$1"
16|            shift
17|            ;;
18|        *)
19|            ID="$1"
20|            shift
21|            ;;
22|    esac
23|done
24|
25|if [[ -z "$ACTION" || -z "$ID" ]]; then
26|    echo '{"ok":false,"error":"missing action or id"}' >&2
27|    exit 1
28|fi
29|
30|if $DRY_RUN; then
31|    python3 -c 'import json, sys; print(json.dumps({"ok": True, "action": sys.argv[1], "id": sys.argv[2], "dry_run": True}, separators=(",", ":")))' "$ACTION" "$ID"
32|    exit 0
33|fi
34|
35|case "$ACTION" in
36|    approve|reject)
37|        python3 -c '
38|import json, socket, sys
39|sock_path = "/run/ai-os/ai-osd.sock"
40|payload = json.dumps({"action": sys.argv[1], "id": sys.argv[2]}, separators=(",", ":")) + "\n"
41|with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
42|    s.settimeout(2.0)
43|    s.connect(sock_path)
44|    s.sendall(payload.encode("utf-8"))
45|print(json.dumps({"ok": True, "action": sys.argv[1], "id": sys.argv[2], "sent": True}, separators=(",", ":")))
46|' "$ACTION" "$ID"
47|        ;;
48|    undo)
49|        /usr/bin/ai-os-checkpoint rollback "$ID"
50|        ;;
51|esac
52|
53|exit 0
```

### FILE: `hud/ai-os-ghostpill.py`
```py
1|#!/usr/bin/env python3
2|"""AI-OS GhostPill HUD Listener - v2.5 Production Edition"""
3|
4|import argparse
5|import json
6|import os
7|import socket
8|import sys
9|
10|
11|def get_socket_path():
12|    """Get the AI-OS daemon socket path."""
13|    return "/run/ai-os/ai-osd.sock"
14|
15|
16|def connect_to_daemon():
17|    """Connect to the AI-OS daemon via Unix socket."""
18|    if not hasattr(socket, "AF_UNIX"):
19|        return None
20|    try:
21|        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
22|        sock.settimeout(2.0)
23|        sock.connect(get_socket_path())
24|        return sock
25|    except (socket.error, OSError):
26|        return None
27|
28|
29|def send_request(sock, event_type):
30|    """Send a request to the daemon and receive response."""
31|    if not sock:
32|        return None
33|    
34|    try:
35|        payload = json.dumps({"event": event_type}).encode('utf-8')
36|        sock.sendall(payload)
37|        
38|        response = b''
39|        while True:
40|            chunk = sock.recv(4096)
41|            if not chunk:
42|                break
43|            response += chunk
44|        
45|        return json.loads(response.decode('utf-8'))
46|    except (json.JSONDecodeError, socket.error):
47|        return None
48|
49|
50|def generate_ghost_pill(event_type):
51|    """Generate a GhostPill JSON object for the HUD."""
52|    
53|    if event_type == "RequireHumanApproval":
54|        pill = {
55|            "text": "⚠️ Human Approval Required",
56|            "tooltip": f"Action requires human intervention. Event: {event_type}",
57|            "class": "warning",
58|            "event": event_type
59|        }
60|    elif event_type == "GhostPillVerified":
61|        pill = {
62|            "text": "✅ Verified",
63|            "tooltip": f"AI-OS verification complete. Event: {event_type}",
64|            "class": "success",
65|            "event": event_type
66|        }
67|    elif event_type == "GamingVramYielded":
68|        pill = {
69|            "text": "🎮 VRAM Yielded",
70|            "tooltip": f"GPU memory freed for gaming. Event: {event_type}",
71|            "class": "info",
72|            "event": event_type
73|        }
74|    else:
75|        pill = {
76|            "text": f"{event_type} Event",
77|            "tooltip": f"AI-OS event processed. Type: {event_type}",
78|            "class": "neutral",
79|            "event": event_type
80|        }
81|    
82|    return pill
83|
84|
85|def demo_mode():
86|    """Run in demo mode, output one JSON object."""
87|    # Generate a sample GhostPill event
88|    event = generate_ghost_pill("RequireHumanApproval")
89|    print(json.dumps(event))
90|    sys.exit(0)
91|
92|
93|def main():
94|    parser = argparse.ArgumentParser(description="AI-OS GhostPill HUD Listener v2.5")
95|    parser.add_argument("--demo", action="store_true", help="Run in demo mode with sample output")
96|    
97|    args = parser.parse_args()
98|    
99|    if args.demo:
100|        demo_mode()
101|    else:
102|        # Connect to daemon and stream newline-delimited JSON events
103|        sock = connect_to_daemon()
104|        
105|        if sock is None:
106|            print("Error: Could not connect to AI-OS daemon", file=sys.stderr)
107|            sys.exit(1)
108|        
109|        try:
110|            sock.settimeout(None)
111|            with sock.makefile("r", encoding="utf-8") as stream:
112|                for line in stream:
113|                    raw = line.strip()
114|                    if not raw:
115|                        continue
116|                    try:
117|                        payload = json.loads(raw)
118|                    except json.JSONDecodeError:
119|                        continue
120|                    event_type = str(payload.get("event") or payload.get("type") or "Unknown")
121|                    print(json.dumps(generate_ghost_pill(event_type)), flush=True)
122|        except KeyboardInterrupt:
123|            pass
124|        finally:
125|            sock.close()
126|
127|
128|if __name__ == "__main__":
129|    main()
```

### FILE: `hud/ai-os-status.sh`
```sh
1|#!/usr/bin/env bash
2|set -euo pipefail
3|
4|json_from_cmd() {
5|    local result
6|    if result=$("$@" 2>/dev/null); then
7|        printf '%s' "${result}" | jq -c '.' 2>/dev/null || echo '{}'
8|    else
9|        echo '{}'
10|    fi
11|}
12|
13|psi_data=$(json_from_cmd ai-ctl psi)
14|thermal_data=$(json_from_cmd ai-ctl thermal)
15|printf '{"psi":%s,"thermal":%s}\n' "${psi_data}" "${thermal_data}"
```

### FILE: `hud/ai-os-taint-badge.sh`
```sh
1|#!/usr/bin/env bash
2|set -euo pipefail
3|
4|status="inactive"
5|if command -v systemctl >/dev/null 2>&1; then
6|    status="$(systemctl is-active ai-osd.service 2>/dev/null || echo inactive)"
7|elif command -v ai-ctl >/dev/null 2>&1 && ai-ctl status >/dev/null 2>&1; then
8|    status="active"
9|fi
10|
11|if [[ "${status}" == "active" ]]; then
12|    text="AI-OS OK"
13|    cls="ai-os-taint-badge ok"
14|else
15|    text="AI-OS OFF"
16|    cls="ai-os-taint-badge warn"
17|fi
18|
19|tooltip="ai-osd.service: ${status}"
20|printf '{"text":"%s","tooltip":"%s","class":"%s"}\n' "${text}" "${tooltip}" "${cls}"
```

### FILE: `hud/hyprland-ai-os.conf`
```conf
1|# AI-OS v2.4 Hyprland Fragment — Intel iGPU Isolation & HUD Hotkeys
2|# Source this from ~/.config/hypr/hyprland.conf:
3|#   source = ~/.config/hypr/ai-os.conf
4|
5|# Strict VRAM Purity Rule: keep Wayland compositor on Intel UHD iGPU first
6|env = AQ_DRM_DEVICES,/dev/dri/ai-os-igpu:/dev/dri/ai-os-dgpu
7|
8|# Ensure private tmpfs folder exists for zero-copy Super+V screen vision
9|exec-once = mkdir -p -m 0700 /dev/shm/ai-os
10|
11|# Core AI-OS hotkeys
12|bind = SUPER, SPACE, exec, ai-ctl status  # Stage 3: toggle Quickshell Command Bar via Varlink UDS
13|bind = SUPER, V, exec, sh -c 'grim /dev/shm/ai-os/frame.png && chmod 0600 /dev/shm/ai-os/frame.png'
14|bind = SUPER SHIFT, V, exec, ai-ctl status  # Stage 3: Push-to-Talk sherpa-onnx voice trigger
```

### FILE: `sdk/c/libaios.h`
```h
1|#ifndef LIBAIOS_H
2|#define LIBAIOS_H
3|
4|#include <stdbool.h>
5|#include <stddef.h>
6|
7|#ifdef __cplusplus
8|extern "C" {
9|#endif
10|
11|#define AIOS_DEFAULT_SOCKET "/run/ai-os/ai-osd.sock"
12|
13|#define AIOS_METHOD_GET_STATUS      "org.aios.Engine.GetStatus"
14|#define AIOS_METHOD_PROBE_HARDWARE  "org.aios.Engine.ProbeHardware"
15|#define AIOS_METHOD_EVALUATE_INTENT "org.aios.Engine.EvaluateIntent"
16|#define AIOS_METHOD_YIELD_VRAM      "org.aios.Engine.YieldVramForGame"
17|#define AIOS_METHOD_SELECT_INFERENCE_PLAN "org.aios.Engine.SelectInferencePlan"
18|#define AIOS_METHOD_SYSTEM_STATUS   "org.aios.Engine.SystemStatus"
19|#define AIOS_METHOD_CONTROL_SERVICE "org.aios.Engine.ControlService"
20|#define AIOS_METHOD_LIST_CONTAINERS "org.aios.Engine.ListContainers"
21|#define AIOS_METHOD_SCOPED_READ_FILE "org.aios.Engine.ScopedReadFile"
22|#define AIOS_METHOD_SCOPED_WRITE_FILE "org.aios.Engine.ScopedWriteFile"
23|#define AIOS_METHOD_UPGRADE_BOOTC    "org.aios.Engine.UpgradeBootc"
24|#define AIOS_METHOD_INSPECT_CONTAINER "org.aios.Engine.InspectContainer"
25|
26|typedef enum {
27|    AIOS_PRIORITY_BACKGROUND = 1,
28|    AIOS_PRIORITY_INTERACTIVE = 2,
29|    AIOS_PRIORITY_GAME_YIELD = 3
30|} aios_priority_t;
31|
32|/* Send one newline-delimited JSON-RPC frame over socket_path into out_buf. */
33|int aios_rpc_call(
34|    const char *socket_path,
35|    const char *method,
36|    aios_priority_t priority,
37|    const char *params_json,
38|    char *out_buf,
39|    size_t out_buf_size
40|);
41|
42|/* Evaluate one allowlisted IntentGate request (returns 0 on success). */
43|int aios_evaluate_intent(
44|    const char *socket_path,
45|    const char *verb,
46|    const char *target,
47|    bool tainted,
48|    bool secret_read,
49|    char *out_buf,
50|    size_t out_buf_size
51|);
52|
53|#ifdef __cplusplus
54|}
55|#endif
56|
57|#endif /* LIBAIOS_H */
```

### FILE: `sdk/python/libaios.py`
```py
1|"""libaios — Zero-dependency Python SDK client for the AI-OS v2.4 control plane daemon."""
2|
3|from __future__ import annotations
4|
5|import json
6|import pathlib
7|import socket
8|import subprocess
9|from typing import Any
10|
11|DEFAULT_SOCKET_PATH = "/run/ai-os/ai-osd.sock"
12|
13|METHOD_GET_STATUS = "org.aios.Engine.GetStatus"
14|METHOD_PROBE_HARDWARE = "org.aios.Engine.ProbeHardware"
15|METHOD_EVALUATE_INTENT = "org.aios.Engine.EvaluateIntent"
16|METHOD_YIELD_VRAM = "org.aios.Engine.YieldVramForGame"
17|METHOD_SELECT_INFERENCE_PLAN = "org.aios.Engine.SelectInferencePlan"
18|METHOD_SYSTEM_STATUS = "org.aios.Engine.SystemStatus"
19|METHOD_CONTROL_SERVICE = "org.aios.Engine.ControlService"
20|METHOD_LIST_CONTAINERS = "org.aios.Engine.ListContainers"
21|METHOD_SCOPED_READ_FILE = "org.aios.Engine.ScopedReadFile"
22|METHOD_SCOPED_WRITE_FILE = "org.aios.Engine.ScopedWriteFile"
23|METHOD_UPGRADE_BOOTC = "org.aios.Engine.UpgradeBootc"
24|METHOD_INSPECT_CONTAINER = "org.aios.Engine.InspectContainer"
25|
26|
27|class AiosClient:
28|    """Thin typed client speaking newline-delimited JSON-RPC to `ai-osd`."""
29|
30|    def __init__(
31|        self,
32|        socket_path: str = DEFAULT_SOCKET_PATH,
33|        timeout_s: float = 5.0,
34|    ) -> None:
35|        self.socket_path = socket_path
36|        self.timeout_s = timeout_s
37|
38|    def call_unix(
39|        self,
40|        method: str,
41|        params: dict[str, Any] | None = None,
42|        priority: int = 2,
43|    ) -> dict[str, Any]:
44|        """Sends one JSON-RPC request over the Linux UNIX domain socket."""
45|        if not hasattr(socket, "AF_UNIX"):
46|            raise RuntimeError("UNIX domain sockets are only supported on Linux/POSIX; use call_stdio() on Windows")
47|        payload = json.dumps(
48|            {"method": method, "priority": int(priority), "params": params or {}},
49|            separators=(",", ":"),
50|        ) + "\n"
51|        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
52|            sock.settimeout(self.timeout_s)
53|            sock.connect(self.socket_path)
54|            sock.sendall(payload.encode("utf-8"))
55|            chunks: list[bytes] = []
56|            while True:
57|                data = sock.recv(4096)
58|                if not data:
59|                    break
60|                chunks.append(data)
61|                if b"\n" in data:
62|                    break
63|        line = b"".join(chunks).decode("utf-8").splitlines()[0]
64|        return json.loads(line)
65|
66|    @staticmethod
67|    def call_stdio(
68|        binary_path: str | pathlib.Path,
69|        method: str,
70|        params: dict[str, Any] | None = None,
71|        priority: int = 2,
72|        timeout_s: float = 10.0,
73|        *,
74|        runtime_dir: str | pathlib.Path | None = None,
75|    ) -> dict[str, Any]:
76|        """Cross-platform helper invoking `ai-osd --serve-stdio` for one RPC frame."""
77|        req = json.dumps(
78|            {"method": method, "priority": int(priority), "params": params or {}},
79|            separators=(",", ":"),
80|        ) + "\n"
81|        cmd = [str(binary_path)]
82|        if runtime_dir is not None:
83|            cmd.extend(["--runtime-dir", str(runtime_dir)])
84|        cmd.append("--serve-stdio")
85|        proc = subprocess.run(
86|            cmd,
87|            input=req,
88|            capture_output=True,
89|            text=True,
90|            timeout=timeout_s,
91|            check=True,
92|        )
93|        first_line = next((ln.strip() for ln in proc.stdout.splitlines() if ln.strip()), "")
94|        if not first_line:
95|            raise RuntimeError(f"ai-osd returned empty response (stderr={proc.stderr!r})")
96|        return json.loads(first_line)
97|
98|    def get_status(self) -> dict[str, Any]:
99|        return self.call_unix(METHOD_GET_STATUS, {}, priority=2)
100|
101|    def probe_hardware(self) -> dict[str, Any]:
102|        return self.call_unix(METHOD_PROBE_HARDWARE, {}, priority=2)
103|
104|    def evaluate_intent(
105|        self,
106|        verb: str,
107|        target: str,
108|        *,
109|        tainted: bool = False,
110|        secret_read: bool = False,
111|    ) -> dict[str, Any]:
112|        return self.call_unix(
113|            METHOD_EVALUATE_INTENT,
114|            {
115|                "verb": verb,
116|                "target": target,
117|                "tainted": bool(tainted),
118|                "secret_read": bool(secret_read),
119|            },
120|            priority=2,
121|        )
122|
123|    def yield_vram_for_game(self) -> dict[str, Any]:
124|        return self.call_unix(METHOD_YIELD_VRAM, {}, priority=3)
125|
126|    def select_inference_plan(
127|        self,
128|        difficulty: str = "standard",
129|        context: str = "",
130|        *,
131|        external_display: bool = False,
132|        on_ac_power: bool = True,
133|    ) -> dict[str, Any]:
134|        return self.call_unix(
135|            METHOD_SELECT_INFERENCE_PLAN,
136|            {
137|                "difficulty": difficulty,
138|                "context": context,
139|                "external_display": bool(external_display),
140|                "on_ac_power": bool(on_ac_power),
141|            },
142|            priority=2,
143|        )
144|
145|    def system_status(self) -> dict[str, Any]:
146|        """Query live OS status: bootc status + /proc telemetry."""
147|        return self.call_unix(METHOD_SYSTEM_STATUS, {}, priority=2)
148|
149|    def upgrade_bootc(
150|        self,
151|        *,
152|        tainted: bool = False,
153|        secret_read: bool = False,
154|    ) -> dict[str, Any]:
155|        """Request a bootc upgrade (always gated behind human approval)."""
156|        return self.call_unix(
157|            METHOD_UPGRADE_BOOTC,
158|            {"tainted": bool(tainted), "secret_read": bool(secret_read)},
159|            priority=2,
160|        )
161|
162|    def control_service(
163|        self,
164|        verb: str,
165|        unit: str,
166|        *,
167|        tainted: bool = False,
168|    ) -> dict[str, Any]:
169|        """Control a systemd service (fixed-argv, IntentGate gated)."""
170|        return self.call_unix(
171|            METHOD_CONTROL_SERVICE,
172|            {"verb": verb, "unit": unit, "tainted": bool(tainted)},
173|            priority=2,
174|        )
175|
176|    def list_containers(self) -> dict[str, Any]:
177|        """List running Podman containers (fixed-argv podman ps --format json)."""
178|        return self.call_unix(METHOD_LIST_CONTAINERS, {}, priority=2)
179|
180|    def inspect_container(self, container: str) -> dict[str, Any]:
181|        """Inspect one Podman container by allowlisted name or ID."""
182|        return self.call_unix(
183|            METHOD_INSPECT_CONTAINER,
184|            {"container": container},
185|            priority=2,
186|        )
187|
188|    def scoped_read_file(self, path: str) -> dict[str, Any]:
189|        """Read a file inside the scoped jail (/var/home, /var/lib/ai-os)."""
190|        return self.call_unix(METHOD_SCOPED_READ_FILE, {"path": path}, priority=2)
191|
192|    def scoped_write_file(
193|        self,
194|        path: str,
195|        content: str,
196|        *,
197|        tainted: bool = False,
198|    ) -> dict[str, Any]:
199|        """Write a file inside the scoped jail (IntentGate gated)."""
200|        return self.call_unix(
201|            METHOD_SCOPED_WRITE_FILE,
202|            {"path": path, "content": content, "tainted": bool(tainted)},
203|            priority=2,
204|        )
```
