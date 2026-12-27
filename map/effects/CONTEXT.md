# Change-Impact Index

Open the listed cards and run the verification command before editing a subsystem.

| Changed Path Prefix | Open Card(s) | Hits (First-Order) | Does NOT Hit | Verify |
| :--- | :--- | :--- | :--- | :--- |
| `tools/ai_forge/layers.py` | [bootc-image.md](../objects/boot/bootc-image.md) | `os/Containerfile` (regenerate via `validate.py --render`), `test_layers.py`, `test_preboot_gates.py`, `test_bench_matrix.py` | `studio/`, `crates/` | `python scripts/validate.py` |
| `os/Containerfile.llama` | [llama-artifact.md](../objects/boot/llama-artifact.md) | `.github/workflows/build-llama-artifact.yml`, `tools/ai_forge/layers.py`, `projects/default/layers.manifest.json`, `os/Containerfile` | `crates/`, `studio/` | `test_layers.py`, `test_preboot_gates.py` |
| `os/scripts/ai-os-first-boot.sh`, `os/systemd/*` | [first-boot-and-greenboot.md](../objects/boot/first-boot-and-greenboot.md) | `os/Containerfile` COPY/verify list, `scripts/smoke-linux.sh`, `os/udev/99-ai-os-hardware.rules` | `studio/`, `benchmarks/` | `bash -n`, `test_preboot_gates.py` |
| `os/ssh/*`, `os/systemd/sshd-ai-os-keyonly.conf`, `.github/workflows/build-iso.yml` | [disk-builder-bib.md](../objects/boot/disk-builder-bib.md) | `tools/ai_forge/layers.py`, `os/Containerfile`, `scripts/smoke-linux.sh` | `crates/`, `studio/` | `test_layers.py`, `test_preboot_gates.py` |
| `crates/ai-osd-core/src/hardware.rs`, `crates/ai-hw-probe/src/main.rs` | [hardware-probe.md](../objects/engine/hardware-probe.md) | `crates/ai-osd/src/main.rs` (`read_hardware_profile`), `crates/ai-ctl/src/main.rs`, `os/scripts/ai-os-first-boot.sh` fallback schema | `os/Containerfile.llama`, `studio/` | `cargo test --workspace --locked` |
| `crates/ai-osd/src/*`, `crates/ai-osd-core/src/{intent,protocol,sandbox}.rs` | [ai-osd-rpc.md](../objects/engine/ai-osd-rpc.md), [confined-worker.md](../objects/engine/confined-worker.md) | `sdk/python/libaios.py`, `scripts/smoke-linux.sh`, `studio/bridge-contract.js` | `os/Containerfile.llama` | `cargo test --workspace --locked` |
| `.github/workflows/{ci-bootc,code-quality}.yml` | [ci-workflows.md](../objects/ci-security/ci-workflows.md) | Cosign regex match with `build-llama-artifact.yml`, GHCR `:buildcache` | `crates/` runtime | `actionlint` (CI) |
| `os/bootc/20-ai-os-kargs.toml`, `os/nftables/ai-os-airgap.nft` | [airgap-and-kargs.md](../objects/ci-security/airgap-and-kargs.md) | `os/scripts/ai-os-boot-verify.sh`, `os/systemd/ai-os-airgap.service`, `scripts/smoke-linux.sh` | `studio/` | `test_preboot_gates.py`, `test_bench_matrix.py` |
| `studio/*.js`, `tools/studio_mcp.py` | [studio-bridge.md](../objects/studio/studio-bridge.md) | `studio/tests/studio.test.mjs`, `tools/ai_forge/tests/test_studio_mcp.py` | `os/Containerfile` (excluded by `.dockerignore`) | `npm --prefix studio run check` |
| `knowledge/lessons.jsonl`, `docs/ERROR_LEDGER.md` | (this index) | `scripts/audit_pack.py` (`00_MASTER_SKELETON.md`), `scripts/local_worker.py` | `os/` runtime | JSONL parse check |
