# AI-OS layer contract and recovery boundaries (provisional, advisory)

Date: 2026-12-31. Status: **PROVISIONAL / advisory contract**. This page and
`crates/ai-osd-core/src/layers.rs` are the shared vocabulary for starting
concrete AI-OS layer work. They add no services, crates, dependencies, runtime
enforcement, authority or evidence. The accepted bounds remain
[`llms.txt`](../../llms.txt), [`AGENTS.md`](../../AGENTS.md),
[`ARCHITECTURE.md`](../ARCHITECTURE.md),
[ADR-005](../adr/005-enterprise-os-reference-architecture.md) and the
[product separation](../ARCHITECTURE_SEPARATION.md). Where this page conflicts
with those contracts, they win.

Why this exists: ADR-005 names eight layers (`L0`–`L7`) but the map existed
only in documentation, so CLI, future adapters and review could drift on layer
names, owners and recovery expectations. The pure-`std` module now encodes the
map once:

- `LayerId` — canonical ADR-005 ids `L0_firmware_and_boot` …
  `L7_display_shell_and_apps`, strict case-sensitive parsing, fixed order.
- `RecoveryMode` / `RecoveryGate` — the intended recovery boundary and who may
  authorize it.
- `LAYER_CONTRACTS` — anchors into real repository paths, recovery boundary,
  gate and the frozen invariant for each layer.
- `render_layers_json()` — deterministic JSON for `ai-ctl layers`, explicitly
  marked `"advisory_only": true`, `"runtime_enforced": false` and
  `"target_linux_evidence": "BLOCKED"`.

The module and CLI renderer are read-only: they do not call the daemon socket,
probe hardware, start or stop units, touch `/var/lib/ai-os`, load models,
contact providers or change any routing/approval decision. They are an
implementation of the layer *concept*, not a new enforcement plane.

## Layer map with anchors and recovery boundaries

| Layer ID | Repository anchors | Recovery boundary | Gate |
| :--- | :--- | :--- | :--- |
| `L0_firmware_and_boot` | `os/Containerfile`, `tools/ai_forge/layers.py`, `os/bootc/20-ai-os-kargs.toml`, `os/greenboot/20-ai-os-health.sh` | `pinned_image_rollback`: keep the previous signed deployment pinned; Greenboot is installed in the image but good-boot/bad-boot rollback is **BLOCKED** until recorded on a disposable VM | `named_human_approval` for promotion/rollback |
| `L1_core_kernel` | `docs/adr/001-kernel-and-os-base.md`, `os/bootc/20-ai-os-kargs.toml`, `os/sysctl/99-ai-os-vm.conf` | `stock_kernel_baseline`: stay on the stock Bazzite NVIDIA Open kernel; no `cache_ext` or out-of-tree `gpu_ext` in production | `named_human_approval` for kernel/ADR changes |
| `L2_drivers_and_hal` | `crates/ai-hw-probe/src/main.rs`, `crates/ai-osd-core/src/hardware.rs`, `os/udev/99-ai-os-hardware.rules` | `hardware_reprobe`: re-run the read-only probe; missing/stale telemetry or inventory holds | `local_operator_or_safety_action` for read-only reprobe |
| `L3_system_services_and_ipc` | `crates/ai-osd/src/main.rs`, `crates/ai-osd-core/src/protocol.rs`, `os/systemd/ai-osd.service`, `os/nftables/ai-os-airgap.nft` | `service_restart`: restart the hardened unit; IPC stays newline-delimited JSON-RPC over `/run/ai-os/ai-osd.sock` | `taint_gated_intent` (mutating/privileged control inherits IntentGate) |
| `L4_ai_inference_and_compiler_plane` | `os/systemd/ai-gpu-router.service`, `os/systemd/ai-cpu-router.service`, `benchmarks/models.manifest.json`, `crates/ai-osd-core/src/hardware.rs` | `unload_resident_model`: `POST http://127.0.0.1:8080/models/unload` (500 ms timeout) → `systemctl stop ai-gpu-router.service` → verify 0 MB AI VRAM | `local_operator_or_safety_action` for yield/unload; admission still required to load |
| `L5_semantic_context_and_memory_plane` | `crates/ai-osd-core/src/memory.rs`, `knowledge/packs.manifest.json`, `docs/research/source-packet-template.md` | `state_preserving_rebuild`: preserve `/var/lib/ai-os` state and provenance, rebuild derived indexes from source records | `taint_gated_intent` |
| `L6_agent_control_plane_and_desktop_perception` | `crates/ai-osd-core/src/intent.rs`, `crates/ai-osd-core/src/security.rs`, `crates/ai-osd-core/src/subagent.rs`, `hud/IntentApprovalModal.qml` | `human_circuit_reset`: three consecutive failures lock autonomous execution; reset only through named-human `ResetCircuitBreaker` | `named_human_approval` |
| `L7_display_shell_and_apps` | `hud/MorphogenicShell.qml`, `studio/server.js`, `tools/ai_forge/webapp.py` | `replaceable_porcelain`: restart or omit Studio/HUD without blocking OS semantics; Studio and `tools/` never enter the OS image | `local_operator_or_safety_action` |

Layer invariants in the contract mirror existing frozen rules and add no new
ones: 5,300 MiB internal / 4,800 MiB external VRAM caps, 13,500 MiB host RAM
ceiling, one resident GPU model, dynamic `core_cpus_list` affinity, D3cold only
on battery without an external dGPU display, server-derived taint, no raw shell
passthrough, models never self-approving, and `TAINTED_EXTERNAL` pack content
never treated as instructions or executable config.

## What this is not, and how to use it

- **Not runtime enforcement.** `runtime_enforced: false` is literal. Existing
  code (`hardware.rs::plan_inference`, `intent.rs::IntentGate`, daemon RPC,
  systemd units) remains the only enforcement. No RPC method, wire frame, SDK
  call or daemon handler was added, so `protocol.rs` and Studio bridge parity
  are unchanged.
- **Not evidence.** Target Linux/VM boot, Greenboot rollback, state
  preservation, `systemd-analyze verify`, kernel enforcement and live GPU
  yield remain **BLOCKED**; release remains **HOLD**, approval
  **AWAITING_HUMAN**, readiness **38/100**.
- **Not an ADR.** ADR-005 is unchanged. Starting implementation on any layer
  still needs a reviewed ADR/scoped ticket plus separate orientation and
  authorization for live model, VM, build or deployment work.
- **Use it as the shared vocabulary.** When proposing a change, name the layer
  id, its anchors and its recovery boundary; if a proposal needs a new
  recovery mode or gate, update the contract, tests and this page together
  rather than inventing a second map. Note that `tools/ai_forge/layers.py` is
  the container image layer generator (L0 delivery), not this runtime layer
  map.

## Portable capability contract (A04 follow-on, advisory)

`crates/ai-osd-core/src/capability.rs` encodes the bounded device capability
record and workload-fit vectors from
[device portability and scale](../research/2026-12-30-device-portability-and-scale.md):

- `CapabilityRecord` — versioned device identity/trust domain, OS/ISA, exact
  backend id, memory kind, RAM/UMA/discrete VRAM observations, physical cores,
  display ownership, power state, supported model formats/quantizations,
  context cap and `Telemetry` freshness/provenance (monotonic age in its own
  clock domain, max age, UTC correlation, source id, completeness).
- `WorkloadRequirement` — exact task/revision/model artifact identity,
  quantization/format, ISA/backend id, context/output caps, peak RAM/VRAM and
  deterministic verifier id.
- `validate_schema_keys()` — exact key validation for future JSON adapters
  (rejects empty, duplicate, unknown and missing keys).
- `evaluate_workload()` — fail-closed advisory fit returning
  `FitDecision::Hold(HoldReason)` or `FitDecision::AdvisoryEligible(FitAdvisory)`
  after delegating hardware-envelope math to the existing
  `hardware::compute_profile` so VRAM/RAM policy is not duplicated.
- `AdvisoryIdentityLedger` — in-memory contract vector rejecting duplicate
  worker identity across trust domains and replay/rollback generations.
- `render_fit_json()` — deterministic output with `advisory_only: true`,
  `runtime_enforced: false`, `authorization: "NOT_AUTHORIZATION"` and
  `dispatch_allowed: false`.

Fail-closed vectors cover unknown schema versions/fields, incompatible ISA or
backend, unsupported model format/quantization, context overflow, mixed
unified/discrete memory accounting (the shared pool is never double-counted),
display cap change (5,300 → 4,800 MiB), GPU hold on battery, stale/partial or
uncorrelated telemetry, the Tier 0 floor, invalid peaks and duplicate/replayed
worker identity. The module adds no dependencies, daemon RPC, SDK/wire change
or runtime enforcement; `compute_profile` and existing control planes stay
authoritative. No hardware was probed, no device was certified and no work was
authorized by a fit result; L0/L2 Linux-VM boot/rollback evidence remains
**BLOCKED**, readiness **38/100**, release **HOLD**, approval
**AWAITING_HUMAN**.

## First integration slice: L0 boot and L2 hardware recovery

Start with a model-free Bazzite reference guest. Use the existing bootc and
Greenboot path, `ai-hw-probe.service` and the `ai-osd` socket. This slice
requires no Studio deployment. It is an acceptance runbook for a separately
authorized disposable Linux VM.

| Stage | What to verify | Evidence to retain |
| :--- | :--- | :--- |
| **L0: known-good boot** | Pin and verify the signed known-good digest; record the candidate digest separately. Boot with an empty model directory. Confirm first-boot state is initialized, `ai-osd` responds through its Unix socket, and the Greenboot required check returns `ok: true`, `dry_run: false`, `router_status: "skipped_no_models"`. | Source revision, VM and bootloader/Greenboot versions, image signatures and digests, boot ID, `bootc status --json`, required-check exit and output, socket status. |
| **L2: probe and profile** | Confirm `ai-hw-probe.service` succeeded in the same boot. Capture `/run/ai-os/hardware.json` and router enable markers. Compare probe output against the guest's observed CPU topology, RAM, display and power state. Under the Tier 0 floor, verify autonomous routers remain disabled. If the probe fails or evidence is stale, hold model work; any reprobe uses the existing operator path under separate authorization. | Boot-correlated service result, hardware profile and marker state. First-boot defaults or `simulated: true` cannot establish device fit. A VM without dGPU passthrough cannot prove the desktop VRAM caps or D3cold. |
| **L0: bad boot and recovery** | After recording a fixture under `/var/lib/ai-os`, boot a distinct disposable candidate with a controlled required-check failure. Retain the actual Greenboot result and boot attempts. Verify that the next selected known-good deployment is the pinned digest and that the fixture content and permissions survived. Record any manual recovery as manual. | Failing check and journal, attempted and recovered boot IDs and deployment digests, before/after fixture digest and metadata. Shell exit alone does not demonstrate automatic rollback. |

[`ai-os-first-boot-check.sh`](../../os/scripts/ai-os-first-boot-check.sh)
checks for installed helpers and socket presence. It does not execute the
boot verification, eBPF or zram helpers. Capture Linux enforcement evidence
separately. The [pre-boot fixture matrix](../../tools/ai_forge/tests/test_preboot_gates.py)
now composes that check with the actual Greenboot check using temporary paths
and fake socket/router state. It verifies the model-free branch and rejection
of a missing helper, missing socket or unhealthy required router.

PIR `verify.command`: offline pre-boot fixture coverage; no timing claim.
PIR `build.artifact`, `host.ram` and `host.vram`: no current candidate build or
guest measurement for this slice. Target Linux boot and rollback are
**BLOCKED** pending an authorized isolated run against pinned artifacts.

## Verification (offline, zero-token)

- `cargo test -p ai-osd-core --locked layers` — id/order round-trips, anchor
  existence on disk, per-layer recovery/gate mapping, deterministic advisory
  JSON and escaping.
- `cargo test -p ai-osd-core --locked capability` — nine contract vectors for
  schema keys/versions, ISA/backend/model/context holds, unified/discrete
  accounting, display/power changes, telemetry freshness/provenance, Tier 0
  floor, duplicate worker identity/replay and advisory JSON non-authorization.
- `cargo test -p ai-ctl --locked layers_report` — CLI renderer lists all eight
  layers and stays advisory.
- `cargo run --locked -q -p ai-ctl -- layers` — prints the contract JSON; it
  does not contact `ai-osd`, the network or any model endpoint.
- `bash -n scripts/smoke-linux.sh` — syntax check only; the added `ai-ctl
  layers` assertion runs only when the Linux smoke is executed in a built
  image, which remains **BLOCKED** here.
