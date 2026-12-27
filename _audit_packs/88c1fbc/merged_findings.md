# Merged & Citation-Verified Audit Findings

- **Inputs scanned:** 5 file(s)
- **Raw findings:** 13 -> **Deduplicated:** 13 (13 verified, 0 unverified)
- **Verified P0 blockers:** 3

## Verified Findings
### 1. [P0] Stable image publication precedes signing, smoke tests and explicit approval (`.github/workflows/ci-bootc.yml:184`)
- **Shards:** 04
- **Proof:** The v-tag path assigns :stable at 183-184, pushes it at 209-210, then signs at 215. Smoke runs downstream at 219 and 238-244. A signing or smoke failure leaves stable updated. The workflow has no named approval step for this promotion as required by docs/ROADMAP.md:16.
- **Minimal Fix:** `Push a candidate only, sign and verify its digest and run smoke against it. Move stable tagging to a protected promotion job requiring named approval and reuse the tested digest.`
```text
 183|           if [[ "$GITHUB_REF" == refs/tags/v* ]]; then
 184|             echo "list=$image:stable,$image:$GITHUB_REF_NAME" >> "$GITHUB_OUTPUT"
 185|           else
```

### 2. [P0] The daemon never advances its three-failure breaker (`crates/ai-osd/src/main.rs:1790`)
- **Shards:** 02
- **Proof:** Both transports create immutable gates at 1652 and 1790 and dispatch by shared reference. intent.rs:360-367 requires mutable access to record outcomes. No daemon call records failure or success; for example, the write error at 1477-1478 returns directly. The counter stays at zero across consecutive failed executions.
- **Minimal Fix:** `Share a synchronized gate across connections, record each executed action outcome once and require human reset after lock. Test three failed actions and denial of the fourth across clients.`
```text
1789|     std::fs::set_permissions(path, perms)?;
1790|     let gate = IntentGate::default();
1791|     let taint_state = ServerTaintState::default();
```

### 3. [P0] One HUD subscription stalls all subsequent Unix RPC clients (`crates/ai-osd/src/main.rs:1795`)
- **Shards:** 02
- **Proof:** The listener handles each connection inline at 1792-1795. At 1757-1759 HudWatch enters the heartbeat loop at 1690-1716 until disconnect. While a normal ai-ctl hud-watch session is open the listener cannot accept a second status or gaming-yield request.
- **Minimal Fix:** `Dispatch connections with bounded concurrency, reserve capacity for ordinary RPCs and share daemon state. Test a status call completing while a watch remains open.`
```text
1794|             Ok(stream) => {
1795|                 handle_unix_connection(stream, &gate, &taint_state, policy, runtime_dir);
1796|             }
```

### 4. [P1] External deep-architect benchmark selects the wrong model (`benchmarks/bench_matrix.py:632`)
- **Shards:** 03
- **Proof:** The scenario always uses models.manifest.json:33's 9B file. For an external display on 6144 MB, hardware.rs:294-298 instead renders the 4B Q8_0 preset. Line 636 skips a missing 9B file; even when installed, 719-720 rejects the 4B preset path.
- **Minimal Fix:** `Define a pinned external variant and select its file, digest and model geometry before checking existence and preset identity.`
```text
 631| ) -> tuple[pathlib.Path, str, int, str, Provenance] | None:
 632|     model_path = models_dir / scenario["model_file"]
 633|     if host_ram_mb < scenario["min_host_ram_mb"]:
```

### 5. [P1] A benchmark can pass with a model that differs from its manifest pin (`benchmarks/bench_matrix.py:644`)
- **Shards:** 03
- **Proof:** Line 644 records the measured SHA-256 without comparing it to scenario.sha256. Line 719 checks only the model pathname, and evaluate_gate at 137-188 uses resource and throughput measurements. A different file at the same path can receive PASS, including for the CPU scenario pinned at models.manifest.json:89.
- **Minimal Fix:** `Require a valid manifest digest matching the measured file before sampling. Emit a failing gate on mismatch, with expected and actual digests.`
```text
 643|     provenance = Provenance(
 644|         model_sha256=sample_model_sha256(model_path),
 645|         model_filename=scenario["model_file"],
```

### 6. [P1] Live GPU benchmarks reject the generated preset before sampling (`benchmarks/bench_matrix.py:718`)
- **Shards:** 03
- **Proof:** hardware.rs:281 emits version = 1 before [daily-flow] at 283. Replaying the generated header with the ConfigParser configuration at 717 raised MissingSectionHeaderError. Lines 722-726 convert this to a failed gate before sample_router can run.
- **Minimal Fix:** `Parse the router preamble separately or prepend a synthetic section in the benchmark reader. Exercise the exact generated GPU and CPU presets in a round-trip test.`
```text
 717|             config = configparser.ConfigParser(interpolation=None)
 718|             config.read(f"/run/ai-os/{device}_preset.ini")
 719|             if config.get(preset, "model", fallback=None) != str(model_path):
```

### 7. [P1] Internal eDP panels count as external dGPU displays (`crates/ai-hw-probe/src/main.rs:339`)
- **Shards:** 03
- **Proof:** The string card0-eDP-1 contains DP-. Lines 339-342 accept any such connected connector without checking the owning GPU. The daemon repeats the match at main.rs:783. On the 6144 MB laptop an internal-only panel can select 4800 instead of 5300 MB and prevent D3cold on battery.
- **Minimal Fix:** `Share a DRM classifier that checks connector type and GPU ownership, excludes eDP and tests internal-only, iGPU HDMI and dGPU DP fixtures.`
```text
 338|         let name = entry.file_name().to_string_lossy().to_string();
 339|         if name.contains("HDMI") || name.contains("DP-") {
 340|             if let Ok(status) = fs::read_to_string(entry.path().join("status")) {
```

### 8. [P1] A zero VRAM cap still produces full GPU offload presets (`crates/ai-osd-core/src/hardware.rs:285`)
- **Shards:** 02
- **Proof:** For an AC-powered four-core host with 8192 MB RAM and 1024 MB discrete VRAM on an external display, lines 179-190 compute a zero cap. The renderer at 263 only checks Tier 0 and battery; 283-291 still emit daily-flow with 99 GPU layers. The cap appears in a comment without applying validate_preset_vram at 388.
- **Minimal Fix:** `Disable GPU routing at zero cap and validate each preset against its effective budget before emitting it. Omit unsupported presets or select a CPU fallback.`
```text
 284|     out.push_str("model = /var/lib/ai-os/models/Qwen3.5-4B-Q4_K_M.gguf\n");
 285|     out.push_str("n-gpu-layers = 99\n");
 286|     out.push_str(&format!("ctx-size = {daily_ctx}\n"));
```

### 9. [P1] The installed yield test measures a different operation from the gaming hook (`os/scripts/ai-os-gpu-yield-test.sh:51`)
- **Shards:** 01
- **Proof:** Line 51 sends an empty POST and lines 52-59 exit on error. The production hook gaming_yield.py:32-42 selects loaded models by ID and line 86 implements a service-stop fallback. The test also counts all compute processes at line 14, whereas the hook filters llama-server at lines 50-58. Unrelated VRAM can therefore fail the test.
- **Minimal Fix:** `Time the installed gaming hook and independently sample AI processes only. Exercise a loaded model, fallback and an unrelated compute process.`
```text
  50| start_ms="$(date +%s%3N)"
  51| http_code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$unload_url" --max-time 0.5 2>/dev/null)" || {
  52|     printf '{"ok":false,"dry_run":false,"error":"unload request failed","target_ms":%d}\n' "$target_ms"
```

### 10. [P1] Router startup ignores the disabled hardware profile (`os/systemd/ai-gpu-router.service:14`)
- **Shards:** 01
- **Proof:** The enabled GPU and CPU units require a successful probe but launch llama-server unconditionally at lines 14 and 13. hardware.rs:263-264,423-424 emits comment-only presets for Tier 0, and for GPU on battery. The probe still writes these files and exits successfully. A disabled profile therefore attempts startup and a failed launch is retried.
- **Minimal Fix:** `Have the probe publish explicit per-router eligibility and check it with ExecCondition in both units. Reconcile already running units on profile changes.`
```text
  13| Environment=CUDA_MODULE_LOADING=LAZY
  14| ExecStart=/usr/bin/llama-server --host 127.0.0.1 --port 8080 --models-max 1 --slot-save-path /var/lib/ai-os/kv-cache --models-preset /run/ai-os/gpu_preset.ini --cache-reuse 512 -b 512 -ub 512
  15| Restart=on-failure
```

### 11. [P1] Repeated display and AC changes can leave stale hardware policy (`os/udev/99-ai-os-hardware.rules:13`)
- **Shards:** 01
- **Proof:** Lines 10 and 13 rely solely on SYSTEMD_WANTS on change. systemd acts on these wants when a device becomes active, not on each change of an already active DRM or mains device. A second transition can leave the prior VRAM cap and power state in effect.
- **Minimal Fix:** `Use a persistent udev event listener to coalesce changes and request a serialized probe on every transition. Test connect, disconnect and reconnect on the same device.`
```text
  12| # Re-evaluate VRAM cap (5,300 MB internal <-> 4,800 MB external) on display hotplug
  13| SUBSYSTEM=="drm", ACTION=="change", TAG+="systemd", ENV{SYSTEMD_WANTS}+="ai-hw-probe-refresh.service"
```

### 12. [P1] Rejected GPU reservations can persist a false preemption receipt (`studio/bridge-contract.js:665`)
- **Shards:** 05
- **Proof:** A higher-priority request writes a preempted-to-zero receipt at 665-671 before testing capacity at 691. appendReceipt saves at 444. A 5400 MB GameYield request against an InteractiveUser slot returns 409 at 699-706 without replacing the active model at 709. The receipt and slot disagree; line 653 also changes monitor state on rejection.
- **Minimal Fix:** `Validate capacity and priority before mutating monitor or slot state. Commit the successful transition and receipt together; on refusal persist only the rejection.`
```text
 664|       if (priorityLevel > active.priority_level) {
 665|         appendReceipt({
 666|           action: 'YieldVramForGame',
```

### 13. [P2] Studio catalog reports fits above physical VRAM (`studio/server.js:477`)
- **Shards:** 05
- **Proof:** classifyFit assigns 5300 MB to every internal GPU at or below 6144 MB. On a 4096 MB GPU with sufficient RAM a 5300 MB scenario returns FITS_INTERNAL at 481. The catalog calls it directly at 735, unlike recommendations which check physical VRAM at 778.
- **Minimal Fix:** `Use a single hardware-aware cap for both endpoints, clamped to physical VRAM after display reserve. Test zero, 4096 and 6144 MB hosts.`
```text
 476|   if (String(scenario.device || 'gpu') === 'cpu') return 'FITS_CPU_ONLY';
 477|   const vramCap = externalMonitor && vramMb <= 6144 ? 4800 : vramMb <= 6144 ? 5300 : Math.max(0, vramMb - 800);
 478|   const reqVram = Number(
```

