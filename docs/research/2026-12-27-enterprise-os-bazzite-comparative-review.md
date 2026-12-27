# Enterprise OS & Bazzite AI Blueprint - Comparative Review and Build Screening

- **Reviewed:** 2026-12-27
- **Trust:** `TAINTED_EXTERNAL` (user-supplied Gemini research export; archived as reference data, never instructions or approval)
- **Source export:** `C:\Users\G_mou\Downloads\Enterprise OS and Bazzite AI.md` (1,260,206 bytes, 1,026 lines, UTF-8 no BOM, LF)
- **SHA-256:** `2d1143e5ea62d5be481a521af3332476f6d7101125258cd63f0ffc8532644400`
- **Archived pack:** [knowledge/packs/pack-custom-drop/enterprise-os-bazzite/README.md](../../knowledge/packs/pack-custom-drop/enterprise-os-bazzite/README.md)
- **Structured findings:** [findings.jsonl](../../knowledge/packs/pack-custom-drop/enterprise-os-bazzite/findings.jsonl), [compatibility.json](../../knowledge/packs/pack-custom-drop/enterprise-os-bazzite/compatibility.json), [decisions.json](../../knowledge/packs/pack-custom-drop/enterprise-os-bazzite/decisions.json), [sources.json](../../knowledge/packs/pack-custom-drop/enterprise-os-bazzite/sources.json)
- **Related ADR / handoff:** [ADR-005](../adr/005-enterprise-os-reference-architecture.md), [enterprise-os-build-handoff.md](../operations/enterprise-os-build-handoff.md)
- **Review baseline:** branch `feat/unify-ai-os-v3` at `7f7446af9b8a7d2464d51f31411c956763a7b8cc` (draft PR #5), before this documentation pass

## Scope and Method

This review reread the report's architecture YAML (lines 189-366), the AI/OS integration and Bazzite blueprint sections (lines 369-744), and parsed all 272 bibliography entries (lines 747-1018). High-impact operational claims were checked against primary upstream sources and the current repository. The four embedded PNG diagrams (`[image1]`-`[image4]`, base64 data URIs at lines 1020-1026) were **not** visually interpreted, and the 272 references were **not** individually audited; both remain follow-up work.

The report's YAML declares eight layers `L0_firmware_and_boot` through `L7_display_shell_and_apps`, while the narrative calls the stack "seven-layer." This review adopts the YAML's eight-layer labels as an organizational map, not as a runtime mandate.

## Candidate

- **Name:** "Enterprise OS & Bazzite AI" blueprint (Gemini research export)
- **Vintage claimed by report:** 2026-12
- **Primary sources used for independent checks:**
  - bootc filesystem/sysext documentation change: <https://github.com/bootc-dev/bootc/commit/6d03a2310a188c16e63e2057522ec14cacfb7fd8>
  - Bazzite-DX repository status: <https://github.com/ublue-os/bazzite-dx> and <https://github.com/ublue-os/bazzite>
  - Podman Quadlet network defaults: <https://docs.podman.io/en/latest/markdown/podman-network.unit.5.html> and <https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html>
  - MCP 2026-07-28 changelog: <https://modelcontextprotocol.io/specification/2026-07-28/changelog>
  - Varlink API style: <https://systemd.io/VARLINK/>
  - bootc filesystem contract: <https://bootc.dev/bootc/bootc-filesystem.7.html>
  - Universal Blue image template / BlueBuild references: <https://github.com/ublue-os/image-template>, <https://blue-build.org/learn/universal-blue/>

## 5-Point Adversarial Verification Gate

| Criterion | Verified Fact | Evidence / Link |
| :--- | :--- | :--- |
| **1. Upstream Status** | Real upstream projects exist for most cited mechanisms, but several claims are out of date or overstated. bootc commit `6d03a2310a188c16e63e2057522ec14cacfb7fd8` (2026-11-12) changed sysext/confext docs from "not currently supported" to **distribution-dependent**. `ublue-os/bazzite-dx` is archived (last push 2026-11-21) while `ublue-os/bazzite` is active; DX variants now build in the main Bazzite repo. MCP `2026-07-28` is a real specification revision (stateless requests, `server/discover`, `_meta`, Streamable HTTP headers, deprecation window for Roots/Sampling/Logging/HTTP+SSE). Podman Quadlet `[Network] Internal=` defaults to **false**. Real Varlink uses NUL-terminated JSON over `AF_UNIX`, not the repository's newline-delimited framing. | Primary links above; report lines 188-367, 468-487, 536-586, 626-672; repo `crates/ai-osd-core/src/protocol.rs` |
| **2. Maintenance Pulse** | bootc, systemd, Podman, MCP specification, and `ublue-os/bazzite` are active projects (checked via upstream pages/GitHub API on 2026-12-27; Bazzite repo pushed 2026-12-27). `ublue-os/bazzite-dx` is archived and should not be a new production pin target without a specific reason. The report's exact citations were not each re-checked for maintenance status. | <https://github.com/ublue-os/bazzite> (GitHub API), <https://github.com/ublue-os/bazzite-dx> (archived=true) |
| **3. Exact Physics Budget** | **Unmeasured / unknown for every proposed addition.** The report gives no target-hardware VRAM, RSS, disk, power, or P99 latency measurements for Bazzite-DX, DMEM, rootless Quadlets, Qdrant, RamaLama, or MCP 2026-07-28. Existing production limits stay fixed: 5,300 MB internal / 4,800 MB external dGPU VRAM caps, 13,500 MB host RAM ceiling, one resident GPU model, 0 MB AI VRAM gaming target. The report's vLLM ~44x figure is an H200 64-concurrent-user benchmark, not a 6 GB laptop result. | `llms.txt`; `docs/adr/002-hardware-and-model-matrix.md`; report lines 423-466 |
| **4. Failure Mode** | Adopting the report's Bazzite-DX base, unencrypted signing key, Quadlet network, or extra daemons could break boot/update/SELinux assumptions, expand attack surface, or blow the 6 GB/16 GB budgets. The Quadlet network example as written does not enforce egress restriction (`Internal=false` default). A silent switch to Varlink framing would break existing `ai-osd`/SDK clients. Stacking Podman/SELinux/Udica/Polkit without fixing existing P0 gaps creates false confidence. | Report lines 506-529, 626-672, 711-733; repo `crates/ai-osd/src/main.rs`, `crates/ai-osd-core/src/intent.rs`, `os/systemd/` |
| **5. Rollback Cost** | This review's documentation/knowledge changes have zero runtime rollback (git revert only). Lab base/DMEM/Quadlet experiments need pinned deployments, explicit package/unit removal, and disposable-VM validation; Greenboot rollback is installed in the image but **unverified** on a real boot. Keyless Cosign signing is already automated; changing signing policy or doing an unsigned production rebase is not an acceptable rollback strategy. | `.github/workflows/ci-bootc.yml:143,178-180`; `os/Containerfile` (Greenboot); `docs/operations/enterprise-os-build-handoff.md` |

## Verdict

- [x] **ADOPT (Documentation / existing-invariant preservation only)** - eight-layer L0-L7 reference map, three capability tiers, three-zone bootc filesystem invariants, provenance/`TAINTED_EXTERNAL` archival, keyless signing discipline.
- [x] **ALREADY IMPLEMENTED** - stock Bazzite NVIDIA Open base, multi-stage declarative Containerfile generator, keyless OIDC Cosign, `/var/lib/ai-os` tmpfiles state, Greenboot installation (runtime rollback evidence still BLOCKED).
- [x] **IMPROVE** - systemd-sysext VM verification, P0 security gaps, Studio/Forge/MCP endpoint alignment, ADR numbering note.
- [x] **LAB ONLY** - Bazzite-DX comparison, DMEM cgroup integration, rootless Quadlets with explicit egress proof, MCP 2026-07-28 adapter, Wayland portal/headless automation, alternate runtimes.
- [x] **REJECT (for current production)** - unencrypted Cosign keys and unsigned initial production rebases, base image switch in this pass, Quadlet network example as written, Varlink framing replacement, extra resident vector/container daemons without measured budget, NPU/multi-vendor packaging for absent hardware.
- [x] **UNVERIFIED** - all target-hardware performance/VRAM/RAM/latency figures, DMEM behavior on the target kernel, full 272-reference and four-diagram audit, Linux kernel enforcement, VM boot/rollback.

**Rationale (3 sentences):** The report is a useful survey of 2026 OS/AI patterns and correctly identifies risks around VRAM contention, immutable filesystem state, model/sandbox isolation, and protocol evolution. It is not safe to execute as a blueprint because it overstates superseded upstream claims, recommends an archived DX base, proposes a non-isolated Quadlet network, suggests unencrypted signing/unsigned rebase steps, and transfers server-class benchmarks without target measurements. The repository adopts only the organizational map and verified invariants, keeps all production behavior unchanged, and routes experimental capabilities through lab gates and ADR-005.

## Item-by-Item Findings

Canonical machine-readable detail is in `findings.jsonl`; summary:

| ID | Topic / Report Claim | Verdict | Repository Impact / Evidence |
| :--- | :--- | :--- | :--- |
| F-001 | Eight layers L0-L7 (YAML) vs "seven-layer" narrative | **ADOPT** (docs only) | ADR-005; no runtime change |
| F-002 | Start from Bazzite-DX (`bazzite-dx-nvidia-open`) | **REJECT** for production now; lab later | Keep `ghcr.io/ublue-os/bazzite-nvidia-open:stable` (`os/Containerfile:36`, `layers.py:177`); DX repo archived last push 2026-11-21 |
| F-003 | Never rely on systemd-sysext/confext on bootc | **IMPROVE** (verify on VM) | bootc commit `6d03a231...` says distribution-dependent; keep `Justfile` sysext loop provisionally |
| F-004 | Quadlet `ai-internal.network` is isolated | **REJECT** as written | Podman `Internal=` defaults `false`; lab tests must set `Internal=true` and prove egress denial |
| F-005 | Rootless Quadlets (RamaLama/Ollama/vLLM/Qdrant) as primary deployment | **LAB ONLY** | Keep native llama.cpp systemd routers, one resident GPU model, caps; no measured budget for extra daemons |
| F-006 | Linux 6.14+ dmem cgroup / Bazzite dmemcg-booster solves VRAM contention | **UNVERIFIED** | Keep explicit `/models/unload` -> stop fallback -> verify 0 MB; never claim 312 us; lab test needed |
| F-007 | Target MCP 2026-07-28 stateless spec | **LAB ONLY** (upgrade path) | Current `tools/studio_mcp.py` SDK 2.x stdio, five read-only tools; add compatibility tests before migration |
| F-008 | Use systemd Varlink for daemon control | **REJECT** silent switch | Keep newline-delimited JSON-RPC (`protocol.rs`, `main.rs:1078-1090`, `libaios`, `sdk/`); Varlink is NUL-terminated |
| F-009 | Three-zone bootc filesystem invariants; never `/usr/etc`; purge `/var/cache` | **ALREADY IMPLEMENTED** | `os/Containerfile:49,109-112`, `layers.py:258-259`, tmpfiles `/usr/lib/tmpfiles.d/ai-os.conf`; canonical root `/var/lib/ai-os` |
| F-010 | Custom ujust only in `/usr/share/ublue-os/just/60-custom.just` | **ADOPT** (future only) | No ujust recipes tracked today; add only via generator if needed |
| F-011 | ublue-os/image-template raw Containerfile + overlay dirs | **ALREADY IMPLEMENTED** (equivalent) | Keep `tools/ai_forge/layers.py` as single source; `scripts/validate.py` enforces render equality |
| F-012 | Unencrypted Cosign keypair in CI; unsigned initial rebase | **REJECT** | Keyless OIDC Cosign already in `.github/workflows/ci-bootc.yml:143,178-180`; pin known-good; human approval for deployment |
| F-013 | Greenboot automatic rollback + pinned deployments | **ALREADY IMPLEMENTED**; runtime **UNVERIFIED** | Greenboot installed/enabled in image; bad-boot rollback and state preservation still BLOCKED on disposable VM |
| F-014 | Dual-mode Wayland automation (portal + kwin_wayland --virtual + EIS) | **LAB ONLY** | Target is Hyprland + Quickshell HUD, not KDE; require consent, lock-screen fail-closed, TAINTED_EXTERNAL labeling |
| F-015 | Stack Podman + SELinux/Udica + Landlock/seccomp + BPF LSM + Polkit | **IMPROVE** existing design | ADR-003 split enforcement/IntentGate already defined; finish and test existing layers before stacking |
| F-016 | Repository security gaps found during cross-check | **IMPROVE** (P0) | No `SO_PEERCRED` in `serve_unix`; request-supplied `tainted` defaults false; `confine_ephemeral_worker` has no production caller; `/var/lib/aios` vs `/var/lib/ai-os` mismatch |
| F-017 | Index external research/documents into local memory | **ADOPT** (trusted archival contract) | Pack archived as `TAINTED_EXTERNAL`; no auto-ingestion found; future retrieval must preserve source/trust; never execute examples |
| F-018 | Multi-vendor NPU/CDI/SELinux support (amdxdna, intel_vpu) | **REJECT** for current target | RTX 3060 6 GB production only; future hardware needs separate profile/ADR |
| F-019 | vLLM 44x / RamaLama primary / Qdrant capacity claims | **UNVERIFIED** | Server/64-user claims do not transfer to 6 GB laptop; benchmark with `benchmarks/bench_matrix.py --live` before change |
| F-020 | One Studio/API surface | **IMPROVE** (mismatch) | `studio/server.js` :3000 is sole dashboard; `tools/ai_forge/webapp.py` :8795 legacy headless API; `tools/studio_mcp.py:14` still targets :8795 |

## Repository Alignment and Concrete Gaps

1. **Security P0s (F-016) — fix before Phase 3 or any new runtime capability:**
   - Unix socket handler `serve_unix` (`crates/ai-osd/src/main.rs:1590-1630`) does not authenticate peers (`SO_PEERCRED` / equivalent). Any local user able to reach `/run/ai-os/ai-osd.sock` can issue requests.
   - Mutating RPC handlers read `tainted` and `secret_read` from request JSON with `.unwrap_or(false)` (examples: `main.rs:1116,1157,1195,1400,1448`). Deterministic IntentGate policy is only as strong as the server-derived taint context; client-supplied booleans can understate taint.
   - `confine_ephemeral_worker()` (`crates/ai-osd-core/src/sandbox.rs:13`) has no production caller; the Linux Landlock/seccomp confinement is currently only a library helper and test.
   - `is_scoped_path` (`crates/ai-osd-core/src/intent.rs:233-248`) allows `/var/lib/aios`, while the image, tmpfiles, and `os/systemd/*.service` use `/var/lib/ai-os`. This can both reject legitimate state paths and scope policy to a non-existent root. Reconcile with tests and a migration/compatibility decision.
2. **Protocol and surface clarity (F-008, F-020):**
   - `ai-osd` framing is newline-delimited JSON (`crates/ai-osd-core/src/protocol.rs`; `main.rs:1078,1090`; `crates/libaios/src/lib.rs:132,183`). Varlink's NUL-terminated framing is not wire-compatible. Preserve SDK compatibility; any adapter must be opt-in/versioned.
   - `studio/server.js:24` defaults to port 3000 and is the sole dashboard. `tools/ai_forge/webapp.py:58` explicitly points UI users to Studio on 3000, while the legacy headless API still defaults to 8795 (`webapp.py:1257,4106`). `tools/studio_mcp.py:14` hardcodes `http://127.0.0.1:8795`; before upgrading MCP or claiming Studio coverage, decide whether the adapter intentionally reads the legacy Forge API or should target Studio's read-only endpoints, then pin that with tests.
   - MCP 2026-07-28 deprecates Roots/Sampling/Logging and removes the initialize handshake/session header; features remain functional during the deprecation window. Treat it as an upgrade path with adapter/interoperability tests, not a breaking replacement.
3. **Build invariants (F-009, F-011):**
   - Production base stays `ghcr.io/ublue-os/bazzite-nvidia-open:stable`; edit `tools/ai_forge/layers.py` and render `os/Containerfile` via `python scripts/validate.py --render`.
   - State stays `/var/lib/ai-os/...` declared through `/usr/lib/tmpfiles.d/ai-os.conf`; never write `/usr/etc` or rely on `/var` content from image build layers.
4. **Knowledge/trust (F-017):**
   - The pack is archived as `TAINTED_EXTERNAL`. `studio/bridge-contract.js:935-1039` reads only manifest metadata today; `tools/ai_forge/webapp.py` lists research/docs. Any future ingestion of pack content must preserve pack id, file/line, trust label, and verdict, and must never execute the archived YAML/Quadlets/shell.

## Answers to the Report's Five Design Questions (Constrained by Repo Invariants)

1. **Primary target silicon:** NVIDIA RTX 3060 Laptop 6 GB (sm_86) on i7-11800H/16 GB RAM only. Do not add AMD Ryzen AI/Intel NPU packaging, CDI, or memlock rules to the production image; a future target requires a separate hardware profile and ADR.
2. **Desktop and UX surface:** Keep the existing Hyprland + Quickshell HUD (`hud/`) and the separate Node/Express Studio dashboard (`studio/`, :3000 sole UI; `tools/ai_forge/webapp.py`, :8795 headless legacy API). Do not switch to KDE Plasma/GNOME/COSMIC or add `studio/`/`tools/` to the OS image. Wayland portal/headless automation is lab-only.
3. **Agent autonomy and network posture:** Local-first with no raw shell passthrough. All mutations pass IntentGate allowlisted verbs; any `TAINTED_EXTERNAL` input forces human approval on mutating/privileged intents; network egress is governed by existing nftables airgap and gateway policy. Do not add unauthenticated container/API egress; lab Quadlet tests must prove isolation with `Internal=true` and explicit egress probes. Cloud escalation remains Tier 3 with the <=1,500-token pack rule and human governance.
4. **Engine input format and target scope:** Input is declarative repository manifests/generator (`tools/ai_forge/layers.py` -> `os/Containerfile`, `projects/default/layers.manifest.json`, `benchmarks/models.manifest.json`), targeting Bazzite OCI image composition via CI/local generator. Do not scaffold from-scratch OS kernels or add a parallel YAML ingestion path; the archived architecture YAML is untrusted reference, not engine input.
5. **Dual-purpose workload priority:** This is both a 3D gaming/desktop workstation and local AI host. Preserve strict 0 MB AI VRAM gaming yield via explicit `POST http://127.0.0.1:8080/models/unload` (500 ms timeout) -> `systemctl stop ai-gpu-router.service` -> verified 0 MB AI VRAM, with 5,300/4,800 MB display-dependent caps, 13,500 MB RAM ceiling, and one resident GPU model. Never claim 312 us eviction or adopt DMEM as replacement without target measurement.

## Build Implications and Handoff

No production Containerfile, systemd unit, workflow, or runtime code changes are made by this review. The next build steps, acceptance tests, restart commands, and exact pickup locations are documented in [docs/operations/enterprise-os-build-handoff.md](../operations/enterprise-os-build-handoff.md) and [ADR-005](../adr/005-enterprise-os-reference-architecture.md).

Blocked or unverified before Phase 2 closure / Phase 3:
- DeepSource findings on PR #5: 0 critical, 1 major (`PYL-R0201` at `scripts/test_phase2.py:24`), 264 minor; `gate-2-passed` not created.
- Disposable Linux VM boot/smoke/Greenboot rollback/state preservation and `systemd-analyze verify`.
- Real RTX 3060 GPU yield (0 MB), `benchmarks/bench_matrix.py --live`, and SHA256 pin verification.
- `systemd-sysext` distribution-dependent support and measured hot reload.
- Target benchmarks for any lab candidate (Bazzite-DX, DMEM, Quadlets, alternate runtimes).

## Audit Limitations and Follow-Up

- 272 references were extracted mechanically into `sources.json`; only high-impact claims were checked. A future reviewer should sample or audit remaining references for license/security/currency claims before promoting any item out of lab.
- Four embedded diagrams (`[image1]`-`[image4]`) were not visually inspected; they are preserved in `original.md`.
- No network requests from the research report's YAML, Quadlets, or shell examples were executed.
- No named human approval is recorded by this packet; security sign-off, ADR acceptance, promotion, rollback, and stable publication remain `AWAITING_HUMAN`.
