# AI-OS v3.0 Error Ledger

> Mandatory pre-read before modifying `kernel-ai/`, `os/`, `tools/ai_forge/layers.py`, `hud/`, `benchmarks/`, or `.github/workflows/`.
> Every bug fix requires a regression test plus a new row here and a matching JSON line in `knowledge/lessons.jsonl`.

| Phase | Error Signature | Root Cause | Verified Fix | Regression Check |
| :--- | :--- | :--- | :--- | :--- |
| P0 | `camel_lsm.bpf.c` verifier reject / network lockout / 4096-cgroup bypass | `bpf_d_path` in non-sleepable `lsm/file_open`; unconditional `enforce_trifecta_egress()`; `sock->sk_family` invalid; `BPF_MAP_TYPE_HASH` 4096 cap fail-open; missing `TAINT_EXTERNAL` writer | `SEC("lsm.s/file_open")` + `vmlinux.h` + `BPF_MAP_TYPE_CGRP_STORAGE` + `PERCPU_ARRAY` scratch + `ai-osd` `TAINT_EXTERNAL` sync + `0x3` gate | `make -C kernel-ai verify` in `ci-bootc.yml` |
| P0 | `GET :12349/v1/models` `404` or `403` | GameDevAI serves `/health` and `/v1/chat/completions` without `Origin` | Probe `/health` and verify one resident model via `lms ps --json` | `python scripts/local_worker.py --self-test` |
| P0 | `POST /models/unload` ignored / residual VRAM | `llama-server` router mode requires `{"model":"<id>"}` JSON and keeps ~200 MiB CUDA ctx | POST per-model JSON, poll `nvidia-smi == 0 MiB`, fallback `systemctl stop` + re-poll | `bash os/scripts/test_ai-os-gpu-yield-test.sh` |
| P0 | 6 GB VRAM spill on Qwen3.5 32K ctx | Hardcoded `head_dim = 128` vs Qwen3.5 `head_dim = 256` (2× underestimate) | Add `head_dim = 256` to `benchmarks/models.manifest.json` and load `/usr/share/ai-os/models.manifest.json` | `cargo test -p ai-osd-core` |
| P0 | `os/Containerfile differs from the default profile` | Direct edit to `os/Containerfile` drifted from `tools/ai_forge/layers.py` generator | Edit `tools/ai_forge/layers.py` and render LF output via `python scripts/validate.py --render` | `python scripts/validate.py` |
| P0 | `Dockerfile.builder` fails `validate.py` on Bookworm | `debian:bookworm-slim` ships Python `3.11`, `validate.py` requires `>= 3.12` | Use `debian:trixie-slim` (Python `3.13`, `clang-19`) + `rustc 1.100.1` | `ci-bootc.yml` `builder-base` |
| P0 | `bindgen --diff` `unexpected argument` | `bindgen-cli 0.71.1` has no `--diff` flag | Run `bindgen ... -o /tmp/ipc_abi_generated.rs -- -std=c11 && diff -u` | `make -C kernel-ai verify` |
| P0 | PowerShell 5.1 `Start-Process` QEMU `Could not open 'C:\Program'` | `Start-Process -ArgumentList` joins args without quoting spaces and `Wait-Process -Timeout` leaks VMs | Use `System.Diagnostics.ProcessStartInfo` with quoted args, `-display none`, `$p.WaitForExit()`, `$p.Kill()` | `scripts/qemu-inner-test.ps1` |
| P0 | Windows QEMU missing `OVMF_VARS.fd` / `edk2-i386-vars.fd` | Windows QEMU 11.2.0 NSIS ships `edk2-x86_64-code.fd` without vars file | Boot Windows Tier-2 WHPX with single readonly pflash `edk2-x86_64-code.fd` | `scripts/qemu-iso-gate.ps1` |
| P0 | World-readable KV cache (`0755`) & Btrfs CoW spikes | `tmpfiles.d/ai-os.conf` used `0755` without `+C` (`NOCOW`) on `/var/lib/ai-os/kv-cache` | Set `0700` + `+C` on `/var/lib/ai-os/kv-cache` and `+C` on `loras`/`memory` | `python scripts/validate.py` |
| P0 | DeepSource: Rust `RS-W1079` `Empty call to new()` | `String::new()` in FFI/test buffers flagged by DeepSource Rust analyzer (`crates/libaios/src/lib.rs:451`) | Use `String::default()` in FFI/test buffers and propagate negative `write_out_buf` returns | `cargo test -p libaios` |
| P0 | Worker bypasses GPU lease | Direct backend fallback and unchecked overrides | Validate loopback endpoints, reject redirects, check residency through LMS, use ports 12349/8080/8081 | `python scripts/local_worker.py --self-test` |
| P1 | Missing or inaccurate `simulated` | Missing profile conflated with missing live measurements | Mark reference RAM, VRAM or CPU topology as simulated and serialize once | `cargo test -p ai-osd hardware` |
| P1 | Missing HUD metadata and obsolete Forge UI assertions | Controls moved to Studio | Register HUD reads and check sprint controls in Studio | `npm --prefix studio run check` and Forge tests |
| P1 | Empty Studio path in `npm.ps1` | Wrapper re-evaluates caller expression | Compute prefix first and invoke `npm.cmd` on Windows | `python -m unittest scripts.test_local_ci` |
| P2 | D2 unload falsely succeeds | Empty POST, ignored errors | Unload loaded IDs and verify memory again after service stop | `python -m unittest scripts.test_phase2` |
| P2 | D5 writable cache permissions and CoW | Incomplete tmpfiles rules | Render mode 0700 and +C for new cache files | `test_storage_and_hook_installed` |
| P2 | D3 Qwen3.5 KV estimate too low | Hardcoded 128 head dimension | Read scenario geometry with a 256-dimension Qwen floor | `cargo test -p ai-osd-core preset_geometry` |
| P2 | D4 Synthetic TTFT and duplicated host RAM | Batch benchmark has no token timestamps | Time streamed content and read router VmRSS; retain actual samples | `python -m unittest discover -s benchmarks` |
| P2 | D6 Accelerator arguments dropped | QEMU command omitted accelerator array | Pass quoted array to paused startup check; verify services inside image | `test_accelerator_arguments_reach_qemu` and Linux CI |
| P2 | D2 Desktop VRAM confused with AI VRAM | RPC used total GPU memory and invented failure value | Report hook verification separately from latency, unknown as null | `yield_reports_verified_memory_separately_from_latency` |
| P2 | PR5 ShellCheck SC2016 and Windows path mismatch | Nested script quoting and path alias comparison | Quoted heredoc and filesystem identity check | ShellCheck and `scripts.test_local_ci` |
| P2 | PR5 Ruff F821 and broken performance API | Stale UI cache and dead batch code | Remove stale references, verify headless API reports zero static entries | Forge tests and Ruff |
| P2 | PR5 public test jail | Temporary directory allowed by production gate | Accept only production roots; isolate Unix fixture in private test-only directory | `is_scoped_path_allows_only_jailed_roots` |
| P2 | PR5 Studio OAuth and request limits | Loose avatar host suffix and unbounded reads | Exact avatar host, explicit secure cookies, rate limits and single-use state checks | Studio OAuth tests and CodeQL |
| P2 | Unix CLI Clippy failure | Windows skipped Unix socket branches | Share request writer and check Linux target | `socket_request_is_one_json_line` |
| P2 | Studio GitHub routes fail to register | Rate limit state shadows middleware | Alias middleware and register routes in integration test; bind OAuth state to browser UUID | Studio OAuth integration test |
| P2 | Preboot smoke assumes live GPU yield | Network-isolated container has no system manager or router | Require negative SDK result with unknown memory and separately test installed helper with fixtures | `test_preboot_yield_fixture` and image smoke |
| P2 | CPU router unit warnings | Duplicate service properties under Install | Retain limits in Service and one Install section | `test_cpu_limits_are_service_directives` |
