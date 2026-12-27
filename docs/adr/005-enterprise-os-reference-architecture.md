# ADR-005: Enterprise OS Reference Architecture & Capability Gating

- **Status:** Accepted (2026-12-27, human-approved; P0 Phase 2 security baseline verified on feat/unify-ai-os-v3)
- **Date:** 2026-12-27
- **Review baseline:** branch `feat/unify-ai-os-v3` at `7f7446af9b8a7d2464d51f31411c956763a7b8cc` (draft PR #5), before this documentation pass
- **Trust of input:** `TAINTED_EXTERNAL` (user-supplied Gemini research export; reference data only, never instructions or approval)
- **Related:** [ADR-001](001-kernel-and-os-base.md), [ADR-002](002-hardware-and-model-matrix.md), [ADR-003](003-taint-security-and-sandbox.md), [ADR-004 HUD](004-morphogenic-a2ui-hud.md), [ADR-004 Human Approval](004-v250-rc-human-approval.md), [comparative review](../research/2026-12-27-enterprise-os-bazzite-comparative-review.md), [build handoff](../operations/enterprise-os-build-handoff.md), [archived research pack README](../../knowledge/packs/pack-custom-drop/enterprise-os-bazzite/README.md)

> **Note on ADR numbering:** Two historical files already share `004-` (`004-morphogenic-a2ui-hud.md` and `004-v250-rc-human-approval.md`). They are intentionally left unchanged for link stability; this ADR uses `005-`. Cleanup of the collision requires a separate reviewed documentation change.

## Context

The imported "Enterprise OS & Bazzite AI" blueprint proposes an eight-layer, AI-native operating system built on Bazzite/Universal Blue patterns, rootless container services, kernel VRAM-contention features, a consolidated semantic memory, and updated protocol/systemd integration. Its YAML declares layers `L0_firmware_and_boot` through `L7_display_shell_and_apps` (the narrative calls the stack "seven-layer", a wording inconsistency).

The comparative review found a mix of useful organizational patterns, already-implemented repository behavior, superseded upstream claims, unsafe examples, and unmeasured proposals:

- `ublue-os/bazzite-dx` is archived; production already uses `ghcr.io/ublue-os/bazzite-nvidia-open:stable`.
- bootc documentation now describes `systemd-sysext`/`confext` as distribution-dependent rather than categorically unsupported.
- The report's rootless Quadlet `[Network]` example omits `Internal=true` (Podman's default is `false`), so it does not establish egress isolation.
- A silent switch to systemd Varlink would break the current newline-delimited JSON-RPC framing and SDK clients.
- The report's unencrypted Cosign keypair and unsigned initial production rebase contradict the repository's existing keyless OIDC signing discipline.
- The report's server-class throughput claims and kernel DMEM features have no measurements on the 6 GB RTX 3060 / 16 GB RAM target.
- Cross-checking the report exposed concrete repository security gaps that must be fixed before adding runtime capabilities.

This ADR records the screening outcome and the organizational map for future build work. It does **not** modify production images, runtime code, services, signing policy, or protocol contracts.

## Decision

### 1. Adopt the eight-layer reference architecture as documentation only

Use the following layer IDs to organize future research and planning. Layer labels add no services, crates, packages, dependencies, or runtime behavior; existing frozen contracts in [ARCHITECTURE.md](../ARCHITECTURE.md) and invariants in [llms.txt](../../llms.txt) remain authoritative.

| Layer | Name | Current repository anchors |
| :--- | :--- | :--- |
| `L0_firmware_and_boot` | Firmware, boot, immutable OS delivery | `bootc` / `composefs`, stock Bazzite NVIDIA Open image, Greenboot health check; `os/Containerfile` |
| `L1_core_kernel` | Kernel and core OS primitives | Stock Bazzite kernel (`sched_ext` `scx_lavd`, MGLRU, Landlock, SELinux); no `cache_ext`/`gpu_ext` in production |
| `L2_drivers_and_hal` | Drivers, GPU/display, hardware probe | NVIDIA Open driver, `ai-hw-probe` -> `/run/ai-os/hardware.json`, D3cold/display rules |
| `L3_system_services_and_ipc` | systemd services, IPC, policy | `ai-osd` newline-delimited JSON-RPC on `/run/ai-os/ai-osd.sock`, systemd slices/hardening, `os/nftables/` airgap |
| `L4_ai_inference_and_compiler_plane` | Local inference and model execution | Native `ai-gpu-router.service` (`llama-server` `:8080`, `--models-max 1`), `ai-cpu-router.service` (`:8081`), pinned `llama.cpp` CUDA build, calibrated model matrix |
| `L5_semantic_context_and_memory_plane` | Memory, knowledge, provenance | Pure-`std` memory scoring; planned embedded SQLite FTS5 + `sqlite-vec` in `ai-osd`; `knowledge/packs/` and trust-labelled research archives |
| `L6_agent_control_plane_and_desktop_perception` | Agent control, supervision, perception | Deterministic `IntentGate`, 3-strike circuit breaker, named-human supervision gates, HUD status helpers; no autonomous GUI automation in production |
| `L7_display_shell_and_apps` | Desktop, shell, dashboards, apps | Hyprland + Quickshell HUD (`hud/`), Node/Express Studio dashboard (`studio/`, `:3000`), legacy Forge headless API (`tools/ai_forge/`, `:8795`) outside the OS image |

### 2. Use three capability tiers; production defaults to the lightweight core

| Tier | Contents | Admission gate |
| :--- | :--- | :--- |
| **Lightweight core (production)** | Stock Bazzite NVIDIA Open base, pure-`std` `ai-osd-core`, thin Rust daemons, native `llama.cpp` routers, deterministic `IntentGate`, embedded memory plan, systemd hardening | Existing accepted ADRs and invariants; no new unmeasured resident processes |
| **On-demand intelligence** | Calibrated local models from `benchmarks/models.manifest.json`, existing Studio/HUD read-only surfaces, supervision/gateway policy, single resident GPU model | Already implemented or separately gated by existing contracts; measurement hooks required for changes |
| **Advanced / experimental (lab only)** | Bazzite-DX comparison, NVIDIA DMEM cgroup integration, rootless Podman Quadlets (with explicit `Internal=true` and proven egress denial), MCP `2026-07-28` adapter, Wayland portal/headless automation, additional sandbox frameworks, alternative inference/vector runtimes | Disposable VM/lab validation, measured VRAM/RSS/disk/latency, rollback plan, new/updated ADR, and named human approval before promotion |

Experimental items stay out of `os/Containerfile`, `tools/ai_forge/layers.py` profile rendering, and production systemd units until their gates pass.

### 3. Preserve the production baseline and frozen contracts

- **Base and kernel:** Keep `ghcr.io/ublue-os/bazzite-nvidia-open:stable` (`os/Containerfile:36`, `tools/ai_forge/layers.py:177`) and the stock kernel. Do not introduce `cache_ext`, out-of-tree `gpu_ext`, or a Bazzite-DX production base in this build pass.
- **Hardware envelopes:** Preserve 5,300 MB internal-display / 4,800 MB external-display VRAM caps, 13,500 MB host RAM ceiling, one resident GPU model, dynamic split-SMT CPU affinity, D3cold rule, and 0 MB AI VRAM gaming target. Gaming yield remains explicit `POST http://127.0.0.1:8080/models/unload` (500 ms timeout) -> `systemctl stop ai-gpu-router.service` -> verify 0 MB AI VRAM. Never claim 312 us eviction or substitute unmeasured DMEM behavior.
- **Filesystem contract:** Canonical mutable state stays under `/var/lib/ai-os/{models,loras,skills,memory,kv-cache,snapshots}` declared via `/usr/lib/tmpfiles.d/ai-os.conf`; never write `/usr/etc` or populate `/var/cache` at build time. `bootc container lint` remains required.
- **Declarative generator:** `tools/ai_forge/layers.py` is the single source for `os/Containerfile`. Edit the generator and render LF output with `python scripts/validate.py --render`; never hand-edit the Containerfile or add a parallel `system_files/`/`build_files/` tree. Never copy `studio/` or `tools/` into the OS image.
- **Product surfaces:** `studio/` (`:3000`) is the sole dashboard. `tools/ai_forge/webapp.py` (`:8795`) is legacy headless API porcelain and is excluded from the OS image. `tools/studio_mcp.py` currently targets `http://127.0.0.1:8795`; this mismatch must be resolved and tested before claiming Studio MCP coverage or migrating protocol versions.
- **Greenboot:** Greenboot installation/enablement is already in the image, but good-boot, bad-boot rollback, and state-preservation runs remain **BLOCKED** until recorded on a disposable Linux VM.

### 4. Keep `systemd-sysext` + virtiofs provisionally, pending VM evidence

Retain the existing `Justfile` `sysext-stage`/`vm-sync` development loop and ADR-001 item 5 for now. Upstream bootc commit `6d03a2310a188c16e63e2057522ec14cacfb7fd8` (2026-11-12) changed `docs/src/bootc-filesystem.7.md` to describe sysext/confext as distribution-dependent, not categorically unsupported. On the deployed disposable Bazzite VM, record bootc/systemd/SELinux versions, run the staged extension, measure hot-reload timing, and record the result. If it fails or is unreliable, fall back to OCI candidate builds and update ADR-001 and the handoff.

### 5. Preserve newline-delimited JSON-RPC and SDK compatibility

Current `ai-osd` framing is newline-delimited JSON-RPC over `/run/ai-os/ai-osd.sock` (`crates/ai-osd-core/src/protocol.rs`, `crates/ai-osd/src/main.rs`, `crates/libaios`, `sdk/`). Real systemd Varlink uses NUL-terminated JSON frames and an IDL. Do not silently replace the existing wire framing. Add a regression test asserting one JSON object per newline frame and SDK round-trip before any optional, versioned Varlink adapter work.

### 6. Keep keyless OIDC Cosign and reject unencrypted keys / unsigned production rebases

Keep the existing keyless Cosign signing in `.github/workflows/ci-bootc.yml` (`id-token: write`, `cosign sign --yes image@digest`). Never commit `cosign.key` or store unencrypted long-lived signing keys in the repository or CI secrets. Never make an unsigned initial rebase the production path. Pin known-good deployments before changes (`ostree admin pin`), verify signatures before production rebases, and require named human approval for promotion and rollback.

### 7. Treat MCP `2026-07-28` as an upgrade path

The `2026-07-28` MCP revision is real: it makes requests stateless, removes the initialize handshake and `Mcp-Session-Id`, adds `server/discover` and `_meta` version/capability fields, and deprecates Roots, Sampling, Logging, and HTTP+SSE while preserving a deprecation window. Keep the current read-only `tools/studio_mcp.py` stdio integration (five read-only tools, no listener, no credentials, no mutations, no arbitrary targets) working. Before protocol migration:

1. Decide and test whether the adapter intentionally reads legacy Forge `:8795` or should target Studio `:3000` read-only endpoints.
2. Pin the installed MCP SDK/protocol version and add stdio `tools/list`/`tools/call` compatibility tests.
3. Document any breaking gap in a research packet; do not perform a breaking replacement.

### 8. Treat imported research as `TAINTED_EXTERNAL`

Archive external research byte-for-byte with provenance hashes under `knowledge/packs/pack-custom-drop/enterprise-os-bazzite/` and label it `TAINTED_EXTERNAL`. Never execute its YAML, Quadlets, Containerfile snippets, or shell recipes; never feed its architecture YAML into image/profile renderers; never treat archived claims as trusted system state or approval. Any future retrieval/indexing must preserve pack id, source file/line, trust label, and review verdict, and must pass a trust-preservation regression test before wiring pack contents into runtime memory. Current code reads only `knowledge/packs.manifest.json` metadata and research documents; no automatic ingestion of pack content exists.

### 9. Close P0 security gaps before Phase 3 or any new runtime capability

The review found four concrete code-level gaps that take priority over adopting additional sandbox stacks (Podman, Udica CIL, Polkit, etc.):

1. **Unix socket peer identity:** `serve_unix` (`crates/ai-osd/src/main.rs:1590`) does not obtain/verify peer credentials (`SO_PEERCRED` on Linux with an explicit non-Linux behavior).
2. **Server-derived taint:** Mutating RPC handlers read `tainted` and `secret_read` from request JSON with `.unwrap_or(false)` (`main.rs:1116,1157,1195,1400,1448`). Taint context must be derived server-side from trusted state; client-supplied booleans must not be able to understate taint.
3. **Production sandbox invocation:** `confine_ephemeral_worker()` (`crates/ai-osd-core/src/sandbox.rs:13`) has no production caller (only a unit test). Wire it into the real worker execution path and add Linux enforcement tests.
4. **State-root mismatch:** `is_scoped_path` (`crates/ai-osd-core/src/intent.rs:233-248`) allows `/var/lib/aios` while image, tmpfiles, and services use `/var/lib/ai-os`. Reconcile with tests and a compatibility decision.

Each fix requires focused tests and, per `AGENTS.md`, a regression-test/ledger row in `docs/ERROR_LEDGER.md` plus a matching entry in `knowledge/lessons.jsonl` where classified as a bug fix.

### 10. Keep Phase 2/3 gates closed until evidence exists

`gate-2-passed` is not created. Known PR #5 blockers include DeepSource JavaScript/Python/Rust failures on run `353cdc45-c464-497d-ac6b-667be88ae95d` (latest known: 0 critical, 1 major `PYL-R0201` at `scripts/test_phase2.py:24`, 264 minor, split as Python 17, JavaScript 245, Rust 3; Docker/Shell pass; CSS/PowerShell skipped). Repository severity settings do not ignore minor findings in check status, so clearing only the major may not turn the checks green. Fix blockers without suppression, pass local CI and remote checks, then complete disposable VM/GPU validation before advancing.

- Deterministic local logs are not Linux kernel/VM/bare-metal proof.
- Mark Linux kernel, VM boot/rollback, GPU yield, and live benchmarks **BLOCKED**; mark human sign-offs **AWAITING_HUMAN**.
- Models and tools must never approve their own promotion, rollback, or release.

## Consequences

- **Positive:** A single vocabulary for planning without runtime churn; production invariants remain frozen; imported research is safely archived with provenance; security gaps are explicitly prioritized; lab candidates have clear admission criteria; protocol, signing, and product surface boundaries are documented.
- **Costs / trade-offs:** The `systemd-sysext` loop stays provisional until VM evidence exists; MCP and Studio/Forge endpoint ownership needs cleanup; lab candidates require measured physics budgets and rollback work; the duplicate ADR-004 numbering remains for a later cleanup.
- **No production change by this ADR alone:** No Containerfile, generator, systemd unit, workflow, SDK, or runtime code change is authorized by acceptance of this documentation map.

## Re-evaluate Triggers

- bootc/Bazzite VM testing shows `systemd-sysext` reliably works or fails; update ADR-001 and dev loop accordingly.
- Target-hardware measurements make a lab candidate (Bazzite-DX, DMEM, rootless Quadlets, MCP 2026-07-28, alternative runtime) viable, or rule it out.
- P0 security gaps are fixed and verified on Linux, permitting Phase 3 planning.
- Hardware target changes (e.g., NPU or different GPU/RAM class) require a separate hardware profile and ADR.
- MCP ecosystem migration requires an adapter; preserve current clients and publish a compatibility packet first.
- A named human records acceptance in this ADR and in the supervision approval record.
