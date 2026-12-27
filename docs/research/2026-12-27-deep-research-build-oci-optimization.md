# Research Packet: Build Process Optimization & OCI Simplification

- **Date:** 2026-12-27
- **Status:** `TAINTED_EXTERNAL` (web primary-source research; pending human & bare-metal verification)
- **Method:** Live web primary-source research (`search_web`; `gemini-api` CLI `v0.8.0` installed & SHA-256 verified, keyring currently holds placeholder credential so live API Deep Research was deferred per user instruction `"use web research"`).
- **Repo Baseline:** `BusinessBrokerage/ai-os` (`feat/unify-ai-os-v3` @ `dca147c`), CI run `52140131746` / job `161228101077` (`verify-bootc`: **39m 16s**, 72 steps, `CACHED=0`).

---

## Primary Source URLs Retrieved
- BuildKit / `type=gha` 10 GB eviction vs `type=registry`:
  - https://www.docker.com/ (via redirect: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQF1EAz7u3TSZPB4Iq75A1Y8g0e2Hc4eBMG_uegUdZZY5eWiO0mYd1z0_v_wD3HTWzAAnIqsr8P01GtCylsEF8n9QxTEr03CfOwt6qtlhsK7AvzY8_ylbkXIWAZhjaQGgH9Rg==`)
  - https://docs.docker.com/build/ci/github-actions/cache/ (redirect: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEVILTZ9V1H7IJsmRiRcnurGK_UE4Qd19uzMRbfmuKAfmNh6YhtBPlBn-cVncY_MPmx-9i7y3yOn5VWAyf2N7cZaCnUmecSQaTkqGuJppNeLPklDqeYyvUGzNyfXgR6N1A5bUmZd3t5niwieg==`)
  - `redlinesoft.net` GHA 10 GB LRU eviction analysis: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFvEWKJlhRVruFVSnTOmEd7mEJPBZY3ehcM6x4t7nR3V8ZgQHz613mUVyLk_DXmouHEKeXzVnmYbphQwQuQod4kO3jYDJ9jtC9zxo3JWbzUCPQyHzLb3RtMjxlCNiBEuwC5-3ZEGx_75MFY3zz7AFdb17DbBs1sFAy8KsVRYA==`
  - `harshit.cloud` BuildKit / Dockerfile 1.7 cache guide: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGnZHysePdLZS_AP-peNRzvyFapnVIbxxKkIu34u1Beta2d0QmdIjFUWlCSlPCRI17YO7Kmx5jz_LjsPh-sykczI1Xp9q0Y4ipGmg1He2BeCVkhZ8l0S9iJzqV5su29hqMCgfzN9PhXP5cmxA==`
- BuildKit `--mount=type=cache` (`dnf5`, Cargo) & `RUN --network=none`:
  - `dewiride.com` BuildKit network isolation: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFTT1U7dK-tzf2h3YRtOvJxvhmmY7l8FvC9Re_MivvZAlKYbUese91zu4LpIXHRcjcAxVAHr_HlPC8HoD8mYhigTI11dAusLRVYhm0PqWy-L_r5ewV11SZUCbdnK-RYqnupUJ9lDXFcDzDWLtwMWEnLbHQuRdeCTPoPM3UIp8jfGFLe1CoOE6H-a_kU_V-rcJtw_8kT5xrQbn9rRKYg==`
  - `gitlab.com` / `github.com` DNF5 `/var/cache/libdnf5`: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHyzwt6V1SRe6avxc2JktOqyNQxnI8pWJaFZtVGuFH7bFBVLrN7cwMEVWu7uFRHIbnE37JLA8F5pOmnrUCdhYrs6j8yBPFBs1ke2mvUQ73KASnmI2hWdYOGZwtiNlTuoNB2Ti-JoLOFMGbo8blSfoQn7OxyYRPq8b39emEIK5PklyWCIKNhK7cEkmrzeaxjDTQuoVFLamASUGU=`
  - `blacksmith.sh` registry cache & Cargo BuildKit cache: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFDWXKgcvkc_0Zfh_KMFFa-AsqHaWISF_MQ6J7-0r3RL3wxb7k1sEjCumbpaADOZqquJCfH7YrXfdoCi1PpGFqfR6K7Oc7IWKLjMw6OWmudj3Yq9c3c71IezMqY-sMQIbJoaCVWfhUMwJOMqWYoDvgyZpJ9tAos7oINgj-xzxHPj6o_hcoC3dO6Qj-b3Cgowg1HtoBj6MkTF-Hfydcz7j56lpAGWLBc7U93OWA=`
- `llama.cpp` CUDA CMake (`GGML_CUDA_FA_ALL_QUANTS`, `CMAKE_CUDA_RUNTIME_LIBRARY=Static`, `BUILD_SHARED_LIBS=OFF`):
  - `github.com` (`ggml-org/llama.cpp` FA all quants issue/PR): `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHAHmUNGjMJR_lXCwkU8Bw86lUYOPd9eOXFxeH2lCftw48aJKg5B-U6nrWR84Bw7os9tuQ-JnwypOoayZNn2HcxtgJmONKg4Lc2wAy2H9DrRfJLAcy70OS2Ib_PhNR2B_l6syyNK_c9RQ==`
  - `github.com` (`llama.cpp` static build docs): `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQE_1OjHSbAJxY5wvCtB9q-HqAi22VhZNana3lKHZNfwLBTLrV15gYL68iYGQ8Zq_0xtk15ymLt3jbbj8MypTzNvzjpcGadys2w_w3nPoQjQ5F7p6jOWTqmnFMuxaCeabMn4UJGkuQbaMgImzIzen6xheihiDdI=`
  - `nvidia.com` CUDA CMake build guide: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFraV_wczPcz0Jwsqltf52bzySeLmLmjTWsMFux5vF1dMJbjTR3FS37lKd3jz91D7ZiRAeR3ThiDgG7tx3e6cAgYiRrcz3sDhUmTCks3PEzWOZEIgjMmwuEhWEh0qmi9AzsAykvUcyeetRQ_6mmCnRlKHg2YhDN2NA0uTjAIn4IRk=`
- `bootc-image-builder` secure first-boot credential provisioning:
  - `bootc.dev` user/credential docs: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQF8YknqM_qtzUy58ADMs0AlSBVz5SzX_J91_AjYUZkxQc6Q_IQ9Oipj17WQmhZ0oIw4ZUBmgOdPJJNwhajUExyEG0ZTlDIR486fTX1_SZ5outjLXm53pLmfRBpQuq26xKZa4VSnubvyscQTDBceClgBo85O2hroXIfw==`
  - `github.com` (`osbuild/bootc-image-builder`): `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQE0p3wkfC-VeX5jHkzNq2q_b0Ng1Sj7hlbhlRPMVs3NQE2YAc0lr9fQHDxDRdi3UDrIA5AZ8DjiirGPHOk1aiFPTcelIaxc8-A99KuBC0-9cKPzvKRRAqi26xKZaHDr82U-ca4VSnubvyscQTDBceClgBv3wgJWWxHnF-6Cf2Vk3TM9HqxUPs5V2WIlcA==`
  - `osbuild.org` `bootc-image-builder` `anaconda-iso` docs: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEmSEA1xh3aC77XuY8vQj9xYdlwHpbTcO5Kflsrf5DGxBa7c1rDcM0gOYOOxaQQmhQg0VZD_MoXAP9m0UimaONjQMd0_OOjGTnw_WJxYwPWZQnOminOue9fW-pQtoh-ZOq22QbDaoWhM0dEoqnYMaUABTt_Pl3Fvs-e_7KgZPN99Q==`
- `systemd-sysext` rapid VM dev loop on `bootc`:
  - `bootc.dev` `bcvk` + `sysext` workflow: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEJk1ewsxUJoHzMFIwimpZU_PCUVOjM2-tiWuIqOsnXQaUnyHGwY6ta8Vv6DOt_SBXlw7ejgNdbM-b8_7WRilwvabMrVj3qIVXsMBy-zSqX54ApljgYK3oGALAd6qCYB0TPtcMTZjGk3Baq7it8e4o=`
  - `bootc.dev` developer loop overview: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGDwkfnfP1Zlh2UtGVdIPZeQJ4Hgi8NGqoR4cAzozhvFuA4aWCuOTydIzdAbOZkbxn8_NNBA2YsBsu0upnKjQ89CEdR--FeZ4xKrg0vnXdomAw0YOh5Aspc5XU=`
  - `man7.org` `systemd-sysext(8)`: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQF981LX_WqkcdUr-0fJZ57kV8FxydpYvF5KbXkX4xx27pMAUm7qSNphlHv2X2WVIVnK4d8LRluAJT90VMsJAIZM-lbOi4IXNxUzFSTdUoEBuNXN8dtHr3HnOZj5fH0qa9XA26qa5Ia1pG0Qx2fqeyWV`

*(Note: redirect URLs above are verbatim from `search_web` results; resolve exact canonical URLs during human packet promotion.)*

---

## Key Measured Bottlenecks vs. Research Findings

### 1. Our Live CI Bottleneck Proof (`ci-bootc.yml` Run `52140131746`, `161228101077`)
A 3-line Rust edit (`dca147c`) triggered **39m 16s** in `verify-bootc` (72 steps, `CACHED=0`):
- `#18` `[llama-builder 3/3]`: **20m 00s** (`1,200.4s`) — compiles CUDA `llama.cpp` (`1d113fe07aaf`) from scratch on every PR.
- `#71` `exporting to GHA cache`: **8m 59s** (`538.8s`) — `type=gha,mode=max` exceeds GitHub's hard **10 GB** repo cache cap, causing LRU eviction thrashing across runs.
- `#12` Pull `ghcr.io/ublue-os/bazzite-nvidia-open:stable`: **3m 50s** (`229.9s`).
- `#69` `exporting to oci image format`: **3m 24s** (`204.3s`) — `load: true` serializes the multi-GB OS image into the runner Docker daemon just to run `systemd-analyze` and `smoke-linux.sh`.
- `#11` Pull `docker.io/nvidia/cuda:12.8.0-devel-ubuntu24.04`: **3m 04s** (`184.0s`) — pulled solely for inline `llama.cpp` compilation.
- `#16` Compile all 6 Rust crates: **0m 36s** (`36.4s`) — only 1.5% of total runtime.

### 2. Major Findings & Critical Bug Caught
1. **Critical Build Flag Bug Found (`GGML_CUDA_FA_ALL_QUANTS=ON`):**
   - By default, `llama.cpp` only compiles CUDA FlashAttention kernels for unquantized types (`f16`/`bf16`).
   - Using quantized KV caches (`-ctk q4_0` / `q8_0` / `-ctv q4_0`) **without** `-DGGML_CUDA_FA_ALL_QUANTS=ON` causes a **silent fallback to CPU** for attention during long-context prefill (reported ~30x slowdown!).
   - Our current `tools/ai_forge/layers.py` passes `-DGGML_FLASH_ATTN=ON` without `-DGGML_CUDA_FA_ALL_QUANTS=ON` — must be fixed when building the decoupled `ai-os-llama` artifact image.
2. **Static CUDA Linking Confirmed:**
   - `-DBUILD_SHARED_LIBS=OFF -DCMAKE_CUDA_RUNTIME_LIBRARY=Static -DCMAKE_BUILD_TYPE=Release` with pinned `-DCMAKE_CUDA_ARCHITECTURES=86` (or `"86;89"` for Ada profile) creates portable self-contained binaries with minimal runtime dependencies.
3. **Why `type=gha,mode=max` Fails for Multi-GB `bootc` Images:**
   - GitHub Actions enforces a hard **10 GB per-repository LRU cache limit**. `mode=max` exports all intermediate multi-GB layers, immediately evicting caches written 1–2 runs ago.
   - Switching to **`type=registry,ref=ghcr.io/${{ github.repository }}:buildcache`** bypasses the 10 GB cap (uses GHCR/Packages quota), updates inline on a single tag, and lets PRs consume the cache read-only (`cache-from` only) while `master`/tags/weekly scheduled builds write (`cache-to: ...,mode=max`).
4. **BuildKit Syntax v1.7 Cache Mounts & Offline Verification Stage:**
   - Using `# syntax=docker/dockerfile:1.7` enables `--mount=type=cache,id=dnf5-cache,target=/var/cache/libdnf5`, `--mount=type=cache,id=cargo-registry,target=/usr/local/cargo/registry`, and `--mount=type=cache,id=cargo-target,target=/src/target`.
   - Adding a trailing `FROM os-final AS verify` target using `RUN --network=none` and read-only `--mount=type=bind` for `scripts/smoke-linux.sh` and `sdk/python/libaios.py` allows PR `verify-bootc` to run with `outputs: type=cacheonly` (dropping `load: true`, eliminating ~3m 24s export overhead).
   - **Important ordering fix:** Move `COPY --from=rust-builder` near the end of `os-final` (after `dnf5 install`, `llama-artifact`, static `os/` configs, shader baking, `systemctl enable`), so routine Rust edits do not invalidate OS/shader layers.
5. **Rapid Developer Loop (`systemd-sysext`):**
   - Upstream `bootc` itself uses `bcvk` + VirtioFS + `systemd-sysext refresh` to hot-overlay `/usr/bin/*` binaries into a running VM in ~30 seconds without rebuilding OCI disk images.
   - Scope limit: `systemd-sysext` overlays `/usr` and `/opt` only (cannot mutate `/etc`, `/var`, or kernel/initrd).
6. **Hardening `bootc-image-builder` Provisioning:**
   - `build-iso.yml` currently writes plaintext `password = "ai-os"` into `/tmp/bib-config.toml`.
   - Primary `bootc` / `bootc-image-builder` guidance: omit plaintext passwords in production images; use SSH public keys (`key = "ssh-ed25519 ..."`) for headless/dev images, `anaconda-iso` interactive setup for end-user installers, or `cloud-init`/Ignition/`systemd-credentials` (SMBIOS) for dynamic first-boot provisioning.

### 3. Projected PR Build Time Reduction
| Stage | Current (`52140131746`) | After Optimization (Projected) | Basis |
| :--- | :--- | :--- | :--- |
| `llama.cpp` CUDA compile + devel pull | **23m 04s** | **~0m 05s–0m 15s** (artifact pull) | Decoupled Cosign-signed `ghcr.io/.../ai-os-llama:<ref>-sm86` |
| Cache write (`type=gha,mode=max`) | **8m 59s** | **0m 00s** (PRs read-only) | GHCR `:buildcache` written only on `main`/tags/weekly |
| Base image pull + `dnf5` | **3m 50s+** | **~1m–3m** (cached/incremental) | GHCR registry cache + `--mount=type=cache` `/var/cache/libdnf5` |
| Rust compile (6 crates) | **0m 36s** | **~0m 15s–0m 36s** | `rust:1.100.1-slim-trixie` + Cargo cache mounts |
| OCI `load: true` export | **3m 24s** | **0m 00s** (PR `--target verify`) | `outputs: type=cacheonly` |
| **Total PR `verify-bootc`** | **39m 16s** | **~4–8 min** *(est.; measure in Phase A CI)* | `unknown` until executed on GitHub Actions |

---

## 5-Point Adversarial Verification Gate

| Criterion | Verified Fact | Evidence / Link |
| :--- | :--- | :--- |
| **1. Upstream Status** | All mechanisms (`type=registry`, Dockerfile 1.7 `--mount=type=cache` & `--network=none`, `GGML_CUDA_FA_ALL_QUANTS`, `systemd-sysext`, `bootc-image-builder`) are mainline upstream features. | Docker Buildx docs, `ggml-org/llama.cpp`, `bootc.dev`, `osbuild/bootc-image-builder`, `man7.org` |
| **2. Maintenance Pulse** | Actively maintained across BuildKit, `llama.cpp`, Universal Blue/Bazzite, and `bootc`. | Current docs & issues retrieved 2026-12-27 |
| **3. Exact Physics Budget** | Baseline measured on CI `52140131746`: `39m 16s` total, `llama-builder` `1,200.4s`, GHA cache export `538.8s`, `load: true` `204.3s`, Rust `36.4s`. Decoupled artifact image size and exact warm PR duration: `unknown` until Phase A CI run. | CI job `161228101077` |
| **4. Failure Mode** | If `ai-os-llama` tag is missing or unsigned, `bootc` build fails fast (fail-closed). Note: `systemd-sysext` cannot test `/etc`, `/var`, or kernel changes — full `bootc` build remains required in CI. Note: BuildKit `--network=none` fails if any tool tries fetching dependencies in `verify`. | `bootc.dev`, Docker Buildx |
| **5. Rollback Cost** | Low (<5 min): revert `tools/ai_forge/layers.py` + `ci-bootc.yml` PR diff and re-render `os/Containerfile` via `python scripts/validate.py --render`; fallback `--build-arg LLAMA_SOURCE=source` restores inline build if needed. | Git revert + `validate.py` |

## Verdict
- [x] **ADOPT (Production)** — Decoupled Cosign-signed `ai-os-llama` artifact with `-DGGML_CUDA_FA_ALL_QUANTS=ON`, GHCR `:buildcache` (`write` on `main`/tags/weekly, read-only on PRs), Stage 3 layer reorder, Dockerfile 1.7 cache mounts + PR `--target verify`, `rust:1.100.1-slim-trixie` alignment, and removing plaintext password from `build-iso.yml`.
- [x] **ADOPT (Dev Loop)** — `systemd-sysext` + VirtioFS overlay for Phase B VM iteration on `/usr/bin/*` binaries.
- [x] **REJECT** — Keeping `cache-to: type=gha,mode=max` on multi-GB `bootc` images (proven 10 GB eviction thrash).

**Rationale (2–3 sentences):** Decoupling `llama.cpp` eliminates 23+ minutes of redundant CUDA compilation and adds the missing `-DGGML_CUDA_FA_ALL_QUANTS=ON` flag needed to avoid silent CPU fallback with quantized KV caches. Replacing the evicting 10 GB GHA cache with read-only-on-PR GHCR registry caching and `--target verify` directly attacks the measured 8m 59s cache export and 3m 24s `load: true` penalties without sacrificing any security or smoke-test coverage.
