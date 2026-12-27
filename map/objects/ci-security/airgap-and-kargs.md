# Airgap Firewall, Kernel Args & Signing Policy

- **Identity:** Boot-time LSM enablement (`landlock`, `selinux`, `bpf`), loopback-only `nftables` firewall for `ai-core.slice`, and client-side sigstore policy templates.
- **Why this shape:** Explicit `lsm=` overrides kernel `CONFIG_LSM`, so omitting `landlock` silently disables worker confinement. `ai-os-airgap.service` must realize `ai-core.slice` before loading cgroupv2 rules and finish before AI services start.
- **Shape:**
  - `os/bootc/20-ai-os-kargs.toml`: `intel_pstate=passive`, `psi=1`, `lsm=lockdown,yama,landlock,integrity,selinux,bpf`.
  - `os/nftables/ai-os-airgap.nft`: idempotent `table inet ai_os_airgap {}` + `flush table`, loopback-only allow for `ai.slice/ai-core.slice`.
  - `os/systemd/ai-os-airgap.service`: `Wants=ai-core.slice`, `After=ai-core.slice`, `Before=ai-osd.service ai-cpu-router.service ai-gpu-router.service ai-os-thermal-guard.service ai-os-ghostpill.service`.
  - `os/containers/ai-os-sigstore.yaml` & `cosign-policy.template.json`.
- **Connected to:** `confined-worker.md`, `ci-workflows.md`, `os/scripts/ai-os-boot-verify.sh`.
- **If you change this:**
  - **Hits:** `tools/ai_forge/tests/test_preboot_gates.py`, `benchmarks/test_bench_matrix.py`, `scripts/smoke-linux.sh`.
  - **Does not hit:** `studio/`, `os/Containerfile.llama`.
- **Surfaces:** `bootc` kargs + systemd PID 1.
- **See:** `os/bootc/20-ai-os-kargs.toml`, `os/nftables/ai-os-airgap.nft`, `os/systemd/ai-os-airgap.service`.
