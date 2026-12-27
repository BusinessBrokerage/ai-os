# Disk Image Builder (`build-iso.yml` + Key-Only SSH)

- **Identity:** GitHub Actions `bootc-image-builder` workflow producing UEFI `qcow2` (QEMU WHPX VM) and `raw` (USB SSD) images with key-only wheel SSH.
- **Why this shape:** Legacy `--type iso` fails exact `bazzite-45` repo lookup upstream; Bazzite ships `sshd.service` disabled by default. Key-only SSH is enabled strictly via `/etc/ai-os/ssh-enabled` marker + `99-ai-os-keyonly.conf`.
- **Shape:**
  - `.github/workflows/build-iso.yml` offers `qcow2` (default) and `raw`, requires `ssh_pubkey`, sets per-type concurrency/artifact/release names, writes `/etc/ai-os/ssh-enabled` and `/etc/sudoers.d/ai-os-wheel`.
  - `os/systemd/sshd-ai-os-keyonly.conf` gates `sshd.service` with `ConditionPathExists=/etc/ai-os/ssh-enabled`.
  - `os/ssh/99-ai-os-keyonly.conf` enforces `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitRootLogin no`.
- **Connected to:** `bootc-image.md`, GHCR `:canary` image.
- **If you change this:**
  - **Hits:** `tools/ai_forge/tests/test_layers.py`, `tools/ai_forge/tests/test_preboot_gates.py`, `scripts/smoke-linux.sh`.
  - **Does not hit:** `crates/` runtime, `studio/`.
- **Surfaces:** Manual `workflow_dispatch` only.
- **See:** `.github/workflows/build-iso.yml`, `os/ssh/99-ai-os-keyonly.conf`.
