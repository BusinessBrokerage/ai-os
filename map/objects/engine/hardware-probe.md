# Hardware Probe, VRAM/BAR1 Caps & Slice Topology

- **Identity:** Dynamic topology probe (`ai-hw-probe` + `ai-osd-core::hardware`) writing `/run/ai-os/hardware.json`, `llama-server` presets, and live systemd CPU affinity properties.
- **Why this shape:** Prevents hardcoded core masks (`L041`), `<6 GB` VRAM caps exceeding physical VRAM, early-boot NVIDIA module races, and Ampere 256 MiB BAR1 lockups (`NVIDIA/open-gpu-kernel-modules#1396`).
- **Shape:**
  - `crates/ai-osd-core/src/hardware.rs:149` (`compute_profile`): enforces 5,300/4,800 MB caps (clamped safely for `<6 GB` dGPUs), `<=45%` APU UMA cap, 13,500 MB RAM ceiling, skips core 0 (`[1,2,3,4]` router / `[5,6]` voice on 8-core), and flags `bar1_warning` (`hardware.rs:256`).
  - `crates/ai-osd-core/src/hardware.rs:470` (`compute_slice_allowed_cpus`) & `render_slice_topology_dropin` (`hardware.rs:514`).
  - `crates/ai-hw-probe/src/main.rs:139` (`apply_systemd_runtime_property`) applies `AllowedCPUs`/`CPUAffinity` live via `systemctl set-property --runtime`; `is_cpu_sysfs_dir` (`main.rs:161`) skips offline CPUs; `parse_nvidia_smi_bar1_mb` (`main.rs:247`) ignores FB memory.
  - `os/systemd/ai-hw-probe.service` orders after `systemd-udev-settle.service` with `RuntimeDirectoryPreserve=yes`; `os/systemd/ai-hw-probe-refresh.service` handles non-remaining udev triggers (`os/udev/99-ai-os-hardware.rules`).
- **Connected to:** `ai-osd-rpc.md`, `first-boot-and-greenboot.md`, `os/systemd/ai-core.slice`.
- **If you change this:**
  - **Hits:** `crates/ai-osd/src/main.rs` (`read_hardware_profile`), `crates/ai-ctl/src/main.rs`, `os/scripts/ai-os-first-boot.sh` fallback JSON.
  - **Does not hit:** `os/Containerfile.llama`, `studio/`.
- **Surfaces:** `ai-hw-probe.service` (boot) and `ai-hw-probe-refresh.service` (udev hotplug).
- **See:** `crates/ai-osd-core/src/hardware.rs`, `crates/ai-hw-probe/src/main.rs`.
