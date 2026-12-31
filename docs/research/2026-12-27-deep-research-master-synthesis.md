# Master Synthesis: AI-OS Deep Research (All 6 Pillars + Build & Monetization)

- **Date:** 2026-12-27
- **Status:** `TAINTED_EXTERNAL` (synthesized from 4 web primary-source research packets; pending human review & bare-metal RTX 3060 verification)
- **Repo Baseline:** `BusinessBrokerage/ai-os` (`feat/unify-ai-os-v3` @ `dca147c`, draft PR #5; `gate-0-passed`, `gate-1-passed`; `gate-2-passed` **absent**).
- **Source Packets:**
  1. `2026-12-27-deep-research-build-oci-optimization.md`
  2. `2026-12-27-deep-research-inference-efficiency-compatibility.md`
  3. `2026-12-27-deep-research-security-kernel-isolation.md`
  4. `2026-12-27-deep-research-product-architecture-monetization.md`

---

## Top 5 High-Impact Discoveries (Course-Corrections Caught by Research)

1. **CRITICAL BUG — Missing `-DGGML_CUDA_FA_ALL_QUANTS=ON` in `tools/ai_forge/layers.py`:**
   - Using quantized KV caches (`-ctk q4_0` / `q8_0` / `-ctv q4_0`) without compiling `GGML_CUDA_FA_ALL_QUANTS=ON` causes `llama.cpp` to **silently fall back to CPU** during long-context prefill (~30x slowdown!). Must be enabled in the decoupled `ai-os-llama` artifact build.
2. **PR Build Time Root Cause (`39m 16s`, `CACHED=0`) Fully Solved:**
   - Decoupling `llama.cpp` into a Cosign-signed GHCR artifact saves **~23m 04s**; switching `cache-to: type=gha,mode=max` (10 GB eviction thrash) to read-only-on-PR GHCR `:buildcache` saves **~8m 59s**; PR `--target verify` (`RUN --network=none`, `outputs: type=cacheonly`) eliminates `load: true` (**3m 24s**). Target PR `verify-bootc`: **~4–8 min** *(projected; verify in Phase A CI)*.
3. **Supply-Chain Loop Incomplete Without Client Policy:**
   - Keyless OIDC Cosign signing in CI must be paired with `/etc/containers/registries.d/sigstore.yaml` (`use-sigstore-attachments: true`) + `/etc/containers/policy.json` (`sigstoreSigned` + Fulcio OIDC issuer + workflow identity + Rekor pubkey + `matchRepository`) + `bootc switch --enforce-container-sigpolicy`.
4. **Landlock ABI v6 (Linux 6.12+) & `bootc/kargs.d` `lsm=` Requirement:**
   - Upgrade ephemeral worker probe from ABI v5 to **ABI v6** (`LANDLOCK_SCOPE_SIGNAL`, `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`).
   - Phase 3 BPF-LSM requires explicit `lsm=lockdown,yama,landlock,integrity,selinux,bpf` in `/usr/lib/bootc/kargs.d/20-bpf-lsm.toml` plus SELinux AVC testing.
5. **Quickshell Long-Uptime QML Memory Leak Risk:**
   - Hyprland + Quickshell beats KDE Plasma on idle RAM (~700 MB–1.4 GB vs ~1.2–2.0 GB), *but* multi-day uptimes can leak glyph/pixmap caches in `qs`. Mitigate with QML `Loader` teardown + systemd RSS cap / watchdog restart.

---

## Six-Pillar Decision Matrix

| Pillar | Verdict | Concrete Next Action |
| :--- | :--- | :--- |
| **Build Speed** | **ADOPT** | Create `.github/workflows/build-llama-artifact.yml` (`-DGGML_CUDA_FA_ALL_QUANTS=ON`, static CUDA, Cosign-signed); switch `ci-bootc.yml` to GHCR `:buildcache` + PR `--target verify`; reorder `layers.py` Stage 3 (`rust-builder` near bottom); align `rust:1.100.1-slim-trixie`. |
| **Simplification** | **ADOPT** | Fix stale `Containerfile.overlay` (`ai-os-next:canary` -> `ai-os:canary`), retire/align redundant `ci-candidate.yml`, resolve P1 `tools/studio_mcp.py` (`:8795` vs `:3000`), fix mojibake & `mojibakeRe` in `studio/`, add live `/api/bootc-lint` + Glass-Box receipt drawer in `studio/`. |
| **Performance** | **BENCHMARK FIRST** | Keep `llama-server` router `/models/unload` loop, `scx_lavd` + `intel_pstate=passive` (via GameMode), ZRAM `zstd` + `vm.swappiness=100` + Btrfs `+C`. In Stage 0 RTX 3060 `--live`, benchmark **`q8_0/q8_0` vs `q8_0/q4_0` vs `q4_0/q4_0`**. |
| **Efficiency** | **ADOPT** | Single-resident GPU model + LoRA hot-swap (note prefix cache invalidation on swap), **SQLite `FTS5` + `sqlite-vec`** (reject Qdrant daemon on 16 GB baseline), Quickshell `Loader` teardown + RSS watchdog. |
| **Security** | **ADOPT** | Harden `build-iso.yml` (remove plaintext `password = "ai-os"`; use SSH key / Anaconda / `systemd-credentials`); ship `registries.d/sigstore.yaml` + `policy.json` + SLSA CI attestation verification; Phase 3 Landlock ABI v6 + `kargs.d` `lsm=...,selinux,bpf` + sealed `memfd` (`F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_SEAL`). |
| **Compatibility** | **ADOPT (Staged)** | Lock **NVIDIA `nvidia-open`** (`sm_86`) production baseline first (`gate-2-passed`). Keep **AMD Strix Halo ROCm** (`gfx1151`, v6.18+, Distrobox + TTM) and **Intel Arc** as **LAB ONLY** declarative profiles; **REJECT** Intel NPU host DKMS on v2.x. |

---

## Final Product & Monetization Blueprint

- **Product Shape:** **Option A → Option B** (Focused Open-Core Sovereign AI Workstation OS + Live Express Studio → B2B Fleet & Compliance Control Plane *after* `gate-2-passed` so we avoid the Zorin Grid preview trap).
- **3-Tier Open-Core Model:**
  1. **Community (`$0`, MIT/Apache-2.0):** Full Cosign-signed `bootc` OS, `ai-osd` + P0/BPF security, 0 MB gaming yield, single-node Studio.
  2. **AI-OS Pro (`$49` one-time/major release):** Pre-calibrated signed hardware profiles, verified SHA-256 model/LoRA bundles, prebuilt signed USB/ISO packs, Studio eval/snapshot automation.
  3. **AI-OS Fleet & Compliance (`$19–$35`/seat/mo — primary engine):** Multi-node `bootc` rollouts + Greenboot telemetry, centralized `IntentGate`/taint/airgap policy, GDPR/HIPAA/EU AI Act hash-chained audit export, SSO/SCIM, private signed GHCR mirror.
  4. **Certified Sovereign Appliance / OEM (5-figure+ annual or hardware margin):** Pre-flashed workstations, custom FIPS/STIG-aligned images, airgap mirrors, CVE SLAs.
- **Rejected:** Consumer OS subscription paywalls, Oracle Burst cloud token resale, KDE/Bazzite-DX pivot, Qdrant daemon on 16 GB hosts, license rug-pulls.

---

## Recommended Next Phase Sequence (Requires User Approval)

1. **Phase A (Windows + Linux CI, ~1–2 days):**
   - Implement build optimization (`build-llama-artifact.yml` with `GGML_CUDA_FA_ALL_QUANTS=ON`, `layers.py` reorder + `rust:1.100.1-slim-trixie` + cache mounts, GHCR `:buildcache`, PR `--target verify`, `Containerfile.overlay` fix, `ci-candidate.yml` cleanup, `build-iso.yml` credential hardening).
   - Ship client-side `registries.d/sigstore.yaml` + `policy.json` template (verified in CI).
   - Fix `studio/` mojibake + `mojibakeRe`, add `/api/bootc-lint` + Glass-Box drawer, resolve P1 `tools/studio_mcp.py` (`:3000` vs `:8795`).
   - Verify: `local-ci.ps1`, `validate.py --check`, PR #5 `Quality & CodeQL` + `DeepSource Grade A` + `CI & bootc` (<8 min PR `verify-bootc`).
2. **Phase B (VM / Bare-Metal Gate — Closes `gate-2-passed`):**
   - Bazzite VM + `systemd-sysext` fast loop + RTX 3060 Stage 0 `--live` (`q8_0/q8_0` vs `q8_0/q4_0` vs `q4_0/q4_0`), 0 MB gaming yield, Greenboot bad-boot rollback, `/sys/kernel/security/lsm` + SELinux AVC check, human P0 & ADR-005 sign-off.
3. **Phase C (Phases 3–5 + Commercial MVP):**
   - Landlock ABI v6 + BPF-LSM + sealed-`memfd` SPSC + Two-Tier QEMU harness -> SQLite `FTS5`+`sqlite-vec` -> **AI-OS Pro** pack & **Fleet/Compliance Console MVP**.

*(Note: `gemini-api` CLI `v0.8.0` is installed and SHA-256 verified at `C:\Users\G_mou\.local\bin\gemini-api.exe`. If you wish to also run `gemini-api agent run --agent deep-research-preview-04-2026` or `gemini-api decide`, re-run `gemini-api configure --api-key "<ACTUAL_KEY>"` once with your real Google AI Studio key.)*
