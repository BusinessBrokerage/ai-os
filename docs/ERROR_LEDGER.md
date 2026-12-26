# AI-OS v3.0 Error Ledger

> Mandatory pre-read before modifying `kernel-ai/`, `os/`, `tools/ai_forge/layers.py`, `hud/`, `benchmarks/`, or `.github/workflows/`.
> Every bug fix requires a regression test plus a new row here and a matching JSON line in `knowledge/lessons.jsonl`.

| Phase | Error Signature | Root Cause | Verified Fix | Regression Check |
| :--- | :--- | :--- | :--- | :--- |
| P0 | `camel_lsm.bpf.c` verifier reject / network lockout / 4096-cgroup bypass | `bpf_d_path` in non-sleepable `lsm/file_open`; unconditional `enforce_trifecta_egress()`; `sock->sk_family` invalid; `BPF_MAP_TYPE_HASH` 4096 cap fail-open; missing `TAINT_EXTERNAL` writer | `SEC("lsm.s/file_open")` + `vmlinux.h` + `BPF_MAP_TYPE_CGRP_STORAGE` + `PERCPU_ARRAY` scratch + `ai-osd` `TAINT_EXTERNAL` sync + `0x3` gate | `make -C kernel-ai verify` in `ci-bootc.yml` |
| P0 | `GET :12349/v1/models` `404` or `403` | `G:\GameDevAI\tools\local_filter.py` only serves `GET /health` and `POST /v1/chat/completions` (no `Origin` header) proxying `:1234` | Probe `GET :12349/health` + `GET :1234/api/v1/models`; warm 1 model via `G:\GameDevAI\tools\lmstudio_up.ps1 -SingleResident` | `python scripts/local_worker.py --self-test` |
| P0 | `POST /models/unload` ignored / residual VRAM | `llama-server` router mode requires `{"model":"<id>"}` JSON and keeps ~200 MiB CUDA ctx | POST per-model JSON, poll `nvidia-smi == 0 MiB`, fallback `systemctl stop` + re-poll | `bash os/scripts/test_ai-os-gpu-yield-test.sh` |
| P0 | 6 GB VRAM spill on Qwen3.5 32K ctx | Hardcoded `head_dim = 128` vs Qwen3.5 `head_dim = 256` (2× underestimate) | Add `head_dim = 256` to `benchmarks/models.manifest.json` and load `/usr/share/ai-os/models.manifest.json` | `cargo test -p ai-osd-core` |
| P0 | `os/Containerfile differs from the default profile` | Direct edit to `os/Containerfile` drifted from `tools/ai_forge/layers.py` generator | Edit `tools/ai_forge/layers.py` and render LF output via `python scripts/validate.py --render` | `python scripts/validate.py` |
| P0 | `Dockerfile.builder` fails `validate.py` on Bookworm | `debian:bookworm-slim` ships Python `3.11`, `validate.py` requires `>= 3.12` | Use `debian:trixie-slim` (Python `3.13`, `clang-19`) + `rustc 1.100.1` | `ci-bootc.yml` `builder-base` |
| P0 | `bindgen --diff` `unexpected argument` | `bindgen-cli 0.71.1` has no `--diff` flag | Run `bindgen ... -o /tmp/ipc_abi_generated.rs -- -std=c11 && diff -u` | `make -C kernel-ai verify` |
| P0 | PowerShell 5.1 `Start-Process` QEMU `Could not open 'C:\Program'` | `Start-Process -ArgumentList` joins args without quoting spaces and `Wait-Process -Timeout` leaks VMs | Use `System.Diagnostics.ProcessStartInfo` with quoted args, `-display none`, `$p.WaitForExit()`, `$p.Kill()` | `scripts/qemu-inner-test.ps1` |
| P0 | Windows QEMU missing `OVMF_VARS.fd` / `edk2-i386-vars.fd` | Windows QEMU 11.2.0 NSIS ships `edk2-x86_64-code.fd` without vars file | Boot Windows Tier-2 WHPX with single readonly pflash `edk2-x86_64-code.fd` | `scripts/qemu-iso-gate.ps1` |
| P0 | World-readable KV cache (`0755`) & Btrfs CoW spikes | `tmpfiles.d/ai-os.conf` used `0755` without `+C` (`NOCOW`) on `/var/lib/ai-os/kv-cache` | Set `0700` + `+C` on `/var/lib/ai-os/kv-cache` and `+C` on `loras`/`memory` | `python scripts/validate.py` |
| P0 | DeepSource: Rust `RS-W1079` `Empty call to new()` | `String::new()` in FFI/test buffers flagged by DeepSource Rust analyzer (`crates/libaios/src/lib.rs:451`) | Use `String::default()` in FFI/test buffers and propagate negative `write_out_buf` returns | `cargo test -p libaios` |
