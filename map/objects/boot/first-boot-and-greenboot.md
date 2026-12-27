# First Boot & Greenboot (`ai-os-first-boot` + `20-ai-os-health.sh`)

- **Identity:** One-time mutable state initializer and required Greenboot offline rollback health gate for model-free and model-loaded boots.
- **Why this shape:** Under immutable `bootc`, `/var` and `/run` are runtime state. `StateDirectory=ai-os` + `RuntimeDirectoryPreserve=yes` prevent `226/NAMESPACE` crashes when `ai-hw-probe` fails or exits early.
- **Shape:**
  - `os/scripts/ai-os-first-boot.sh` creates missing dirs with `0700`/`0750`/`0755` (never clobbers Btrfs `+C`), writes canonical `hardware.json` fallback (`bar1_total_mb: null`, `bar1_warning: false`, core 0 excluded), and writes `registry.json` with evaluated UTC timestamp.
  - `os/systemd/ai-os-first-boot.service` orders `After=ai-hw-probe.service systemd-sysusers.service systemd-tmpfiles-setup.service` with `Wants=systemd-tmpfiles-setup.service`.
  - `os/greenboot/20-ai-os-health.sh` lives ONLY at `/usr/lib/greenboot/check/required.d/20-ai-os-health.sh` (no `/etc` duplicate symlink) and passes model-free boot with `router_status: skipped_no_models`.
- **Connected to:** `bootc-image.md`, `hardware-probe.md`, `os/scripts/ai-os-first-boot-check.sh`.
- **If you change this:**
  - **Hits:** `scripts/smoke-linux.sh`, `tools/ai_forge/tests/test_layers.py`, `tools/ai_forge/tests/test_preboot_gates.py`.
  - **Does not hit:** `os/Containerfile.llama`, `studio/`.
- **Surfaces:** Executed by systemd PID 1 and `greenboot-healthcheck.service`.
- **See:** `os/scripts/ai-os-first-boot.sh`, `os/greenboot/20-ai-os-health.sh`.
