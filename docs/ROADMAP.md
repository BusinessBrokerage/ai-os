# AI-OS v2.4 — Production-to-Live Roadmap

Every stage has a strict **Go/No-Go Gate** verified on bare-metal target hardware (`i7-11800H` / `RTX 3060 6 GB` / `16 GB DDR4-3200`). Do not promote to the next stage until the current gate passes.

---

## Stage 0 — Hardware Truth & Model Benchmark Harness (Week 1)
- Provision stock Fedora Atomic / Bazzite (`nvidia-open`, Btrfs) on test partition or secondary NVMe.
- Compile pinned `llama.cpp` (`-DGGML_CUDA=ON -DCMAKE_CUDA_ARCHITECTURES=86 -DGGML_AVX512=ON -DGGML_AVX512_VNNI=ON -DGGML_FLASH_ATTN=ON`).
- Run `benchmarks/bench_matrix.py --live` across internal vs external display:
  - Scenario 1: bare `Qwen3.5-4B` Q4_K_M vs `+ 0.8B` draft vs `ngram-simple` (verify Gated DeltaNet overhead).
  - Scenario 2: `Qwen3.5-9B` IQ3_XS vs IQ4_XS (confirm zero PCIe spill).
  - Scenario 3: `Qwen3.5-4B` + `mmproj` vs `Gemma 4 E2B` vs `Gemma 4 E4B` (with PLE offloaded to CPU).
  - Scenario 4: `Qwen3-Coder-30B-A3B` IQ3_XXS RAM pressure (gated to ≥24 GB RAM).
  - Scenario 5: `LFM3-1.7B` Q4_K_M on dynamic physical P-cores.
- Confirm real `sysfs` `core_cpus_list` numbering and `D3cold` behavior on AC unplug (internal vs external monitor).
- **Go/No-Go Gate:** Peak VRAM ≤ 5,300 MB (internal) / ≤ 4,800 MB (external), peak host RAM ≤ 13.5 GB, `D3cold` verified on internal-display battery mode.

## Stage 1 — Headless Rust Engine MVP (`ai-osd`) (Weeks 2–4)
- Enable Linux crates (`tokio`, `zbus`, `rusqlite` + `sqlite-vec` + `FTS5`).
- Wire `ai-hw-probe` to real `sysfs`, NVML, and DRM connector state.
- Supervise `llama-server` Router Mode (`:8080` GPU, `--models-max 1`; `:8081` CPU, `--models-max 2`) under `ai-core.slice`.
- Wire `zbus` (`UPower` AC/battery events) and `gamemoded` → `os/scripts/gaming-vram-yield.sh`.
- Complete `fetch_models.sh` with pinned Hugging Face revisions and SHA256 verification.
- **Go/No-Go Gate:** 50 AC unplug/replug cycles, 20 HDMI hotplug cycles, 10 Proton game launches with 0 stuck VRAM and <500 ms handoff.

## Stage 2 — Fast OS Dev Loop (`bootc` + `systemd-sysext`) (Weeks 4–5)
- Bring up persistent `bootc` dev VM backed by `virtiofs` + `systemd-sysext` (`just sysext-stage` / `just vm-sync`) for ~20–30 s hot-reload iteration.
- Validate `udev` rules, systemd sandboxing (`ProtectSystem=strict`, `ReadWritePaths=/var/lib/ai-os /run/ai-os`), and Btrfs pre-action snapshots.
- **Go/No-Go Gate:** Clean ~30 s hot-swap cycle with zero reboots; Intent Gate passes ≥25 indirect prompt-injection payloads with 0% unauthorized privileged intent execution.

## Stage 3 — "Next Windows" Wayland HUD, Vision & Voice (Weeks 6–8)
- Deploy Hyprland with dynamic `AQ_DRM_DEVICES` Intel iGPU isolation (`hud/hyprland-ai-os.conf`).
- Connect trimmed `GhostInTheQuickshell` HUD over Varlink UDS:
  - `Super + Space` streaming AI Command Bar + `<1 ms` cached intent autocomplete.
  - Live System Orb (Scenario 1–5, VRAM/RAM, AC/`D3cold`, taint badge).
  - Native HITL confirmation modal for tainted/privileged intents.
- Wire `Super + V` zero-copy `/dev/shm/ai-os/frame.png` vision capture (auto-tagged `TAINTED_EXTERNAL`, auto-wiped post-inference).
- Wire `ai-voice.service` (`sherpa-onnx` streaming STT + `Kokoro-82M`/`Piper` TTS) pinned to 2 probed physical P-cores.
- **Go/No-Go Gate:** Login ready <8 s post-UEFI; `Super + Space` <50 ms; `Super + V` <3 s offline; Steam/Proton FPS within ±1% of stock Bazzite.

## Stage 4 — Ring 0 Hardening, Signed CI/CD & Auto-Rollback (Weeks 9–11)
- Add minimal `aya` non-sleepable BPF LSM (`crates/ai-ebpf`) protecting `/etc/ai-os/identity.json` and audit DB, blocking unauthorized `kexec`/`init_module` from agent subtrees.
- Enable mainline `sched_ext` (`scx_lavd`).
- GitHub Actions builds `os/Containerfile` → SBOM (`syft`) → scan (`trivy`) → **Cosign** sign → publish `:canary` & `:stable` → ISO via `bootc-image-builder` → `systemd-bless-boot` 3-fail auto-rollback.
- **Go/No-Go Gate:** Fresh ISO install boots cleanly; intentionally broken `:canary` image auto-rolls back cleanly.

## Stage 5 — Burn-In, Chaos Drills & Live Cutover (Weeks 12–13)
- 72-hour continuous burn-in (builds, vision, voice, journal fault injection, suspend/resume, gaming).
- Mandatory chaos drills: (A) 1-byte corrupted GGUF, (B) OOM storm, (C) looping self-heal failure / 3-strike lock, (D) HDMI + AC unplug while asleep.
- Dual-boot Ring 0 (1 week) → primary daily driver cutover (Ring 1) → multi-hardware APU/dGPU expansion (Ring 2).

---

## Isolated v3.0 R&D Track (Post-Live, Non-Blocking)
- Dedicated `:lab` branch for `eunomia-bpf/gpu_ext` (custom patched `nvidia-open` + kernel headers) benchmarking UVM offloading for 30B+ MoE models.
- Benchmark `eunomia-bpf/schedcp` vs mainline `scx_lavd`.
- Track upstream mainline Linux merge progress for `cache_ext`.
