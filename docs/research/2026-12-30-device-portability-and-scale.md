# Device portability and scale-out: AI-OS and AI-OS Studio

Date: 2026-12-30. Baseline: `86bc1b7e5857d030886312e928bb7de0231e2b45`.
Source: owner-directed product design requirement (2026-12-30): design both
products to adapt to future devices and compute tiers. This is a proposed
research/design packet, not an accepted ADR, supported-device certification,
runtime implementation, or authorization. All additional platform and
performance claims are UNMEASURED. No new external dependency is proposed.

## Shared DNA, separate products

The product distinction in [architecture separation](../ARCHITECTURE_SEPARATION.md)
is fundamental. **AI-OS (Product A)** scales the on-device intelligence and
verified execution loop; **Studio (Product B)** scales the engineering and
verification pipeline across qualified workers. No Studio/Forge/coordinator
dependency in the bootable image. Both should consume compatible *versioned
data descriptions* of capabilities and workload requirements, not share a
privileged scheduler, control plane, credential or admission decision.

| Claim ID | Design requirement | Existing integration reference |
|---|---|---|
| RT-10-C01 | Portable deterministic intelligence core; platform-specific adapters below stable interfaces | [Frozen architecture](../ARCHITECTURE.md), `crates/ai-osd-core/src/{hardware,intent,protocol}.rs`, `crates/ai-hw-probe/` |
| RT-10-C02 | Measured device profile selects bounded CPU/GPU/accelerator and context; fallback to deterministic features when unsupported | [ADR-002](../adr/002-hardware-and-model-matrix.md), [RT-02](AI-OS-RUNTIME-RESEARCH-INDEX.md), `benchmarks/models.manifest.json` |
| RT-10-C03 | Independent OS port qualification: boot, drivers, containment, memory, power, rollback and compatible persistent state | [ADR-001](../adr/001-kernel-and-os-base.md), [ADR-003](../adr/003-taint-security-and-sandbox.md), [RT-07](AI-OS-RUNTIME-RESEARCH-INDEX.md) |
| RT-10-C04 | Crypto-agile device identity and policy integrity; consensus optional | Post-quantum migration research below |
| ST-P01 | Studio advertises capability and resource envelopes per worker; schedule independently verifiable tasks, not merely maximum agents | [Governor](../operations/governor-shadow.md), [engineering acceleration](../operations/engineering-acceleration.md) |
| ST-P02 | Heterogeneous worker results preserve exact task/source/model/verifier identity; remote workers have separate trust and failure domains | [Knowledge transfer](../operations/knowledge-transfer.md), [PIR](../operations/performance-registry.md) |
| ST-P03 | Scale-up/out only when matched verified throughput improves without violating safety, correctness or cost limits | [PIR](../operations/performance-registry.md) |
| ST-P04 | Measure identity and audit integrity overhead independently of routing and useful compute | Post-quantum migration research below |

## Target device classes (roadmap, not support promises)

| Class | Product A: runtime candidate | Product B: engineering candidate |
|---|---|---|
| Below the existing Tier 0 floor | Deterministic/manual features only; autonomous AI suspended | Read-only planning and bounded deterministic tooling if separately qualified; no model dispatch on unqualified host |
| CPU-only x86-64 | Small qualified model and tools, optional acceleration unavailable | Lightweight scout, retrieval, test and build jobs when independently admitted |
| Laptop / i7-11800H + Intel UHD iGPU + RTX 3060 / 16 GB reference | Heterogeneous CPU/UMA/discrete topology; current one-resident-GPU-model policy and existing RAM/VRAM/display/power caps | Current Studio target; qualify all three engines individually, then test admitted concurrent placement |
| Unified-memory APU | Shared physical RAM ledger, no double-counted GPU "free" memory; baseline UMA policy | Same measured resource topology, separate Studio admission and worker budgets |
| High-memory workstation / multiple accelerators | Separate reviewed device profiles; model replicas, larger models or parallelism only after explicit qualification | Parallel independent verification/build/model jobs with per-device and aggregate reservations, output reconciliation |
| ARM64, embedded, future NPU/GPU, other Linux bases | Port-specific image, boot chain, platform driver/backend and semantic/sandbox tests; no presumption of existing support | Worker adapter and deterministic verifier qualification per OS/ISA/runtime; unsupported => HOLD |
| Distributed workstation/server fleet | Standalone offline-first remains usable; optional remote inference is a separate consent/trust proposal | Opt-in remote workers with isolation, data locality, admission and exact artifact/receipt validation; no automatic pooling |

Reference invariants stay unchanged: stock Bazzite NVIDIA-open production baseline,
one resident GPU model on current hardware, aggregate RAM ceiling 13,500 MiB,
VRAM 5,300 MiB internal/4,800 MiB external, and Tier 0 autonomous suspension
below 8,192 MB RAM or four physical cores. The existing UMA rule applies only
as defined by the baseline. No extrapolation or upward learning of these limits.
New classes require independently reviewed envelopes and a gated implementation.
A stronger device cannot bypass policy, taint, human approval or verification.

## Reference laptop heterogeneous compute

Owner correction, 2026-12-31: Windows read-only video-controller census detected
Intel UHD Graphics (driver 30.0.101.2079) and NVIDIA GeForce RTX 3060 Laptop GPU
(driver 32.0.16.2140), both reporting OK. Intel [i7-11800H specifications](https://www.intel.com/content/www/us/en/products/sku/213803/intel-core-i711800h-processor-24m-cache-up-to-4-60-ghz/specifications.html)
identify eight CPU cores, 16 threads and 32 graphics execution units. WMI
AdapterRAM is not an authoritative live budget (32-bit field; UMA allocation
varies); use proper per-adapter native telemetry. This is a hardware census,
not proof of an inference runtime or usable concurrency.

| Engine | Candidate assignment | Resource accounting |
|---|---|---|
| CPU | Deterministic tools, builds, tiny FIM models, orchestration | Shared host RAM, package power, threads |
| Intel UHD iGPU | Embeddings, reranking, classification, small inference or draft tokens | Shared host RAM and bandwidth with CPU; display reserve |
| RTX 3060 Laptop | CUDA generation, more expensive reasoning/coding | Dedicated 6 GB nominal VRAM; host staging, power and thermal caps |

Prefer independent tasks and pipelined prefill/retrieval/verification over
cross-vendor model sharding as the first experiment. Official candidates:
[OpenVINO GPU plugin](https://docs.openvino.ai/2026/openvino-workflow/running-inference/inference-devices-and-modes/gpu-device.html),
[OpenVINO AUTO cumulative throughput](https://docs.openvino.ai/2025/openvino-workflow/running-inference/inference-devices-and-modes/auto-device-selection.html)
(distributes independent inference requests; not proof of faster single-token
decode), [ONNX Runtime DirectML](https://onnxruntime.ai/docs/execution-providers/DirectML-ExecutionProvider.html)
(explicit adapter selection), and [llama.cpp multi-GPU](https://github.com/ggml-org/llama.cpp/blob/master/docs/multi-gpu.md)
with explicit device selection and layer split as a distinct experiment. Pin
runtime, driver, supported operations and model before any test; do not assume
CUDA and Intel backends share tensors or that the installed driver is compatible.

Qualification sequence (existing Studio PIR, separate Product A evidence):

1. Read-only enumerate each engine and its backend/device identity, memory
   budget, utilization, supported precision and versions; reject unknown
   selection or implicit fallback. No driver installation in this step.
2. After admission, benchmark the same held-out embedding/classifier or tiny
   model corpus separately on CPU, iGPU and RTX where supported. Freeze model,
   quantization, inputs, independent quality grader and cold/warm conditions.
3. Only after aggregate and shared-memory admission is established, compare
   CPU+RTX, iGPU+RTX and CPU+iGPU+RTX on identical pipeline tasks. Log time to
   first token, throughput, verified tasks/hour, memory, queue/transfer,
   correctness, temperature, energy where measurable, and rework. Do not count
   UMA memory twice or infer a GPU gain from CPU fallback.
4. Compare explicit cross-device layer placement separately, if supported;
   promote only measured end-to-end gains with unchanged correctness and policy.
   Revert to separately qualified baseline on any resource or quality failure.

All heterogeneous execution results remain unmeasured. Existing one-resident-
GPU-model rule, aggregate RAM and RTX ceilings stay unchanged; no inference,
installation, concurrent dispatch, or admission change is authorized by this
research. This packet informs both future AI-OS device profiles and Studio
worker placement without coupling their authority. Immediate Studio qualification
work stays on the critical path.

### OEM firmware and storage preflight (2026-12-31)

Read-only Windows census: HP OMEN 16-b0xxx, SKU 4N8M9EA#AB7, system board
88F4, AMI BIOS F.51 (SMBIOS 2025-08-12), Windows 11 Home build 26300,
2 x 8 GiB DDR4 at 3200 MT/s. `HypervisorPresent=True`; WMI processor
virtualization/SLAT flags reported False under the running hypervisor and
are not accepted as proof that virtualization is disabled in firmware.
Intel UHD driver 30.0.101.2079 (2022-05-26); RTX driver 32.0.16.2140.
Both Samsung and Crucial NVMe disks reported Healthy/OK with RAID bus type;
Intel RST VMD controllers report 18.6.1.1016. Preserve working VMD/RAID,
boot/EFI, Secure Boot and graphics settings. Do not equate PnP firmware
package version with SMBIOS version or infer firmware settings from WMI.

Official HP references: [OMEN family support/manuals](https://support.hp.com/us-en/product/setup-user-guides/omen-16-1-inch-gaming-laptop-pc-16-b0000/2100371510),
[HP regional driver selector](https://support.hp.com/emea_middle_east-en/drivers/omen-16.1-inch-gaming-laptop-pc-16-b0000/2100371510),
[OMEN graphics modes](https://support.hp.com/gb-en/document/ish_3912817-3737596-16),
[11th-generation storage-driver recovery](https://support.hp.com/us-en/document/ish_4859717-4859823-16),
[BIOS update requirements](https://support.hp.com/ie-en/document/ish_3894564-1633733-16),
[BIOS security bulletin F.48](https://support.hp.com/us-en/document/ish_11456594-11456619-16/hpsbhf03980),
[virtualization settings](https://support.hp.com/ee-en/document/ish_5637142-5637191-16).
F.51 is later than the referenced F.48 minimum; current exact-board latest
revision and all applicable security advisories are not established. Verify
HP-supported product/SKU, system board ID, release notes, signature and
recovery prerequisites before any proposed firmware or graphics driver change.
Intel's [11th-14th Gen graphics driver](https://www.intel.com/content/www/us/en/download/864990/intel-11th-14th-gen-processor-graphics-windows.html)
lists generic WHQL 32.0.101.7095 (2026-12-04); this is a candidate, not an
HP-certified replacement for this SKU. [OpenVINO requirements](https://docs.openvino.ai/2026/about-openvino/release-notes-openvino/system-requirements.html)
list Intel UHD and Windows 11 GPU support, but OpenCL driver requirements vary.
Qualify installed driver first, then compare HP OEM and generic candidates
only with explicit review, preserving OEM hybrid/display configuration.
No firmware, storage, driver, hypervisor or power policy changes authorized.
Avoid hardware serial numbers, recovery keys or raw device identifiers in
shared telemetry; retain only necessary model/board/version facts locally.

## RT-10-C05: power-on intelligence continuum (Product A)

Owner requirement (2026-12-31): AI-OS should respond at the earliest safe
moment after power reaches a supported device, from tiny microcontrollers
and low-cost wearables through computers and spacecraft-class platforms.
Interpret this as a measurable boot-to-first-valid-response goal, not a
promise of full general intelligence at electrical energization, arbitrary
firmware compatibility, or autonomous control of critical equipment.

| Stage | Available intelligence | Safety/readiness boundary |
|---|---|---|
| Power/reset | Hardware reset, boot ROM, minimal board initialization | No query service until processor, clock, memory and required I/O are initialized |
| Verified early runtime | Small deterministic intent/status responder, bounded cached facts, explicit unavailable responses | Signed boot chain, trusted device profile, minimal authenticated interface; no model/remote authority |
| Resource-ready | TinyML or specialist capability; constrained task/intent record, local state and safe queue | Only verified hardware/backend, model and thermal/power envelope; no guess about unavailable tools |
| Full AI-OS | Rich retrieval, tool selection, models and qualified cooperation as capacity allows | Existing capability-specific policies, permissions, independent verification and rollback |

Use a common minimal response contract across native, hosted and isolated
profiles: ready capabilities, bounded answer or reasoned deferred/unavailable
status, request ID, provenance/version, deadline and permission scope. Buffer
only authorized bounded requests; no blind replay across restart, no secrets
before protected storage/authentication, no command execution simply because
an early responder is online. Integrate with existing RT-10 capability records
and product semantic protocol, not a second privileged runtime.

Research precedents: [UEFI boot services](https://uefi.org/specs/UEFI/2.10/07_Services_Boot_Services.html)
separate firmware-managed preboot from operating-system control;
[Zephyr device model](https://docs.zephyrproject.org/latest/kernel/drivers/index.html)
initializes board-specific drivers in defined stages;
[LiteRT for Microcontrollers](https://developers.google.com/edge/litert/microcontrollers/overview)
reports a 16 KB core on Cortex-M3 for selected basic models without an OS,
not a full LLM or a universal footprint; [NASA core Flight System](https://etd.gsfc.nasa.gov/capabilities/core-flight-system/)
illustrates portable platform and OS abstractions in mission software.
Spacecraft research is limited to safe information/status interfaces,
non-actuating simulation, fault isolation and reliable resource accounting;
mission-critical control stays with separately certified systems.
Closed wearables require authorized documented interfaces, not bypassing
boot/security restrictions. Unknown hardware gets a safe unsupported result.

Benchmark per admitted device class: external power/reset reference to first
verified status, first valid typed query, first specialist result, full
availability; include missed deadlines, tail latency, energy to response,
boot failures, cold/warm runs, offline behavior, brownout/restart recovery,
model/resource ceilings and invalid input/authentication controls. Linux
[systemd-analyze](https://www.freedesktop.org/software/systemd/man/latest/systemd-analyze.html)
can help attribute firmware/loader/kernel/initrd/userspace time but does not
establish application readiness; require an independent end-to-end responder
probe. Define deadlines and pass criteria per class, not a fabricated universal
latency. Keep critical hardware and storage safeguards intact. No firmware
changes, deployment or device port authorized by this design. Product B may
later build and verify profiles; current OpenCode qualification remains first.

## RT-10-C06: universal intelligence contract and unknowns (Product A)

Owner expansion (2026-12-31): universality is a shared semantic and safety
contract, not the same OS binary, model, physical interface, or clock on
every device. Treat bare-metal chips, constrained RTOS, hosted/isolated and
native OS, offline gateways, and research-only mission information nodes
as capability profiles, not mandatory ports. Fixed-function and inaccessible
devices can be represented by an authorized gateway with explicit provenance;
never imply on-device intelligence when it is off-device. Electrical power
alone is not evidence that a processor, clock, memory, or I/O is usable.
Initial response means verified readiness or a bounded answer, not fabricated
general understanding. No automatic enrollment, firmware takeover or actuation.

| Missing engineering dimension | Primary-source precedent | Qualification question |
|---|---|---|
| Self-description across unrelated devices | [W3C WoT Thing Description 1.1](https://www.w3.org/TR/wot-thing-description/) | Can property, event and read-only action schemas be discovered and understood without guessing drivers, units or permissions? Can a gateway accurately report restricted capabilities? |
| Compact, typed semantic messages | [CBOR RFC 8949](https://datatracker.ietf.org/doc/html/rfc8949), [CDDL RFC 8610](https://www.rfc-editor.org/rfc/rfc8610), [CoAP RFC 7252](https://datatracker.ietf.org/doc/html/rfc7252) | Round-trip identical meaning across JSON/native/binary profiles, including unknown fields, units, overflow, Unicode, duplicate keys, unavailable clock and deadlines. Compare bytes, parse memory/time and semantic errors; do not assume compression reduces LLM tokens. |
| Intermittent power and energy-aware intelligence | [FreeML, 2024](https://arxiv.org/abs/2405.10426), [Zephyr power management](https://docs.zephyrproject.org/latest/services/pm/overview.html) | First response under cold boot, energy starvation, repeated reset and low battery; checkpoint bounded state, avoid replaying effects, escalate model only when measured energy and accuracy permit. FreeML is a research result for constrained DNNs, not arbitrary LLM acceleration. |
| Heterogeneous compute and lower-power islands | [Linux remoteproc/rpmsg](https://docs.kernel.org/staging/rpmsg.html) | Discover and qualify exact accelerators, DSP, CPU and runtime; measure offload/copy/setup cost and cross-component interference. Native drivers remain authority, no undisclosed DMA access. |
| Portable skills with native acceleration | [Wasm Component Model](https://github.com/WebAssembly/component-model/blob/main/design/mvp/Explainer.md), [WASI](https://github.com/WebAssembly/WASI) | Reuse typed skill interfaces where runtime fits; compare native/AOT/portable implementation on same vectors; retain native implementations for tight timing/memory. Portability is not automatically isolation, performance or certification. |
| Disconnected networks and long delays | [Bundle Protocol v7 RFC 9171](https://datatracker.ietf.org/doc/html/rfc9171/) | Preserve authorized request identity, expiry and provenance through disconnected simulation; distinguish acknowledgement from fulfilled result, expire stale work, prevent duplicate side effects. No dependence on live cloud for essential response. |
| Trust independent of model and discovery | [RATS RFC 9334](https://datatracker.ietf.org/doc/html/rfc9334), [EAT RFC 9711](https://datatracker.ietf.org/doc/rfc9711/), [ACE RFC 9200](https://datatracker.ietf.org/doc/rfc9200/) | Distinguish evidence, appraisal, authorization and revocation. Test replay, stale trust, unknown keys, spoofed capabilities and disconnected policy. |
| Recovery and timing isolation | [NIST SP 800-193](https://csrc.nist.gov/pubs/sp/800/193/final), [seL4 formal verification](https://www.sel4.systems/Research/pdfs/comprehensive-formal-verification-os-microkernel.pdf) | Test signed recovery, crash, corrupted candidate, and deadline interference on approved disposable targets. Proofs cover their stated implementation/assumptions, not AI-OS. Safety-critical controls remain independent and untouched. |
| Cross-class performance | [MLPerf Tiny](https://mlcommons.org/benchmarks/inference-tiny/) | Fixed task quality floor plus latency and energy. Extend, not replace, with boot/status/first valid response, peak bytes, failures and profile-specific ceilings. |

Proposed narrow waist: identity and trust -> capability and state -> typed
intent plus evidence requirements -> local deterministic/specialist response
or a bounded, authorized delegation -> checked result. Stable semantics
remain invariant; resource budgets, model, transport, runtime and execution
location adapt. The universal response envelope carries answer/status,
request and capability identity, freshness, units, evidence, coverage,
execution location, deadline and reason for defer/unsupported. Acknowledge
immediately only after I/O and required trust are ready; never equate cached
status with new information. No dependency or ABI choice adopted here.

Unknowns registry: each profile must identify minimum boot memory, time and
energy, required drivers and trust root, supported inputs/languages and
modalities, offline state limits, time/clock model, hardware failure modes,
permission boundaries, update/recovery method and verified task coverage.
Missing inputs must yield explicit unsupported/deferred/unknown rather than
false success; future profiles contribute independent evidence. Establish
a reference conformance corpus with the same semantic questions, malformed
inputs, version skew, reset, expired/replayed requests and low-resource
scenarios. Compare correct answers per joule, per second and per peak byte,
p50/p95/p99 latency, recovery time and missed deadlines; use same verifier,
baseline and defined workloads. Test pure vectors first, approved isolated
emulation next, then actual authorized devices; no fleet or space deployment.
All AI-OS gains remain UNMEASURED. Sources are external research, not trusted
runtime instructions. Product B can later automate profile packaging,
contract vectors and performance reporting through existing registries;
do not divert current Studio/OpenCode qualification.

## Candidate portable capability record (conceptual; no schema/ABI change)

- Version, device/worker ID, trust domain, OS/ISA, boot/driver/runtime and binary
  identities, supported instruction sets, accelerator kind and exact backend
  features, physical cores/topology and affinity, memory kind (unified/discrete),
  total/available/commit headroom, per-device VRAM and display ownership,
  storage/cache capacity, power/thermal state, supported model formats/context.
- Workload requirements: exact task/revision and model artifact identity,
  quantization, runtime, context/output caps, estimated and measured peaks,
  residency, deterministic verifier, permitted data/side effects, deadline,
  expected cost and energy where measurable, fallback eligibility.
- Every observation carries units, monotonic sample age within its own clock
  domain, UTC correlation, source identity, completeness and explicit unknown.
  Reject stale/inconsistent/unsupported records, retain historical evidence
  separately; neither a capability report nor a model claim is authorization.
- Negotiate a compatible contract version or HOLD; stable semantic APIs and
  persisted data format evolve through additive versions and migration/rollback
  tests. Preserve current newline-delimited JSON-RPC, IntentGate, stable C ABI,
  canonical state paths and taint rules. Never force natural-language conversion
  between deterministic services; see [semantic communication](2026-12-30-runtime-semantic-communication.md).

Product A adapts through existing hardware probe, pure-core policy and thin
platform I/O, then replaceable runtime workers; retain offline-first operation
and controlled model/skill evolution. Product B maps capability discovery to the
existing task, model/provider, governor and PIR registries. A candidate worker
must independently qualify its local isolation, trusted telemetry, complete
active-job inventory, atomic reservation, stable identity and crash recovery.
Do not start a parallel job merely because another device reports free RAM.
Remote admission additionally requires explicit opt-in, authenticated peers,
least privilege, scoped artifacts, replay/idempotency and provenance checks,
revocation, partition/disconnect reconciliation, and no secret or private
source transfer without authorization. Local verification stays authoritative;
remote output remains untrusted.

## User-owned symbiotic device ecosystem (future design)

Owner direction: a cooperating ecosystem rather than isolated assistants.
An enrolled device may contribute only explicitly approved local capabilities
(compute, storage, retrieval, sensors, skills or verification) while keeping
independent execution policy and local usability. No fleet controller has an
implicit right to administer the host or alter its boot chain. The architecture
may later support a signed, versioned component distribution and capability
synchronization mechanism, separate from OS installation or update admission.
Enrollment, installation, capability grants, trust changes and removal require
user authorization on the affected device. Devices opt out, revoke access and
recover offline; no silent spread, unsolicited installation, arbitrary remote
code, privilege escalation, automatic replication or takeover. Discovery data
is not enrollment; an owned device is not automatically a trusted peer.

Test opt-in, revoked/expired identities, mismatched artifact signatures, replay,
network partitions, incompatible versions, lost devices and rollback before
considering an isolated ecosystem pilot. Fail closed for remote effects while
preserving safe standalone functions. Studio may build and verify candidates
for this product but is not a shipping fleet administrator. No enrollment,
remote access, or orchestration is authorized by this design packet.

### Candidate identity, configuration integrity and optional public proof

Owner proposed a per-user blockchain/consensus layer and optional use of idle
resources for public verification or useful work. Recommendation for research:
prefer a private signed, hash-linked append-only history for versioned policy,
configuration, capability grants, skill promotion and audit receipts. Enrolled
devices verify the canonical policy version locally; bind approvals to exact
artifacts/tasks; preserve revocation, key rotation, recovery and replay/rollback
protection. Signatures and hashes attest identity/integrity, not truth or safe
execution. Do not equate a hash chain with a distributed consensus protocol.
Further research must compare an authenticated per-owner log to permissioned
consensus and optional public commitment anchoring (only approved, privacy-
preserving batch fingerprints; no raw user data, keys or source). Account for
metadata leakage, availability, conflicts, partitions, latency and external
cost. Neither network availability nor a public chain must be required for
safe standalone operation; ambiguous policy conflicts HOLD. No wallet, token,
blockchain dependency, public data, recurring expense or consensus mechanism
adopted. The same candidate principles may apply to Studio's evidence history
without sharing production OS authority or keys.

Optional idle useful-compute/consensus/mining research is a separate, off-by-
default, explicitly user-approved workload, never a security prerequisite or
hidden activity. Measure useful verified output, wall time, marginal energy,
thermal load, opportunity cost, battery/display/gaming impact and economics
including unsuccessful work. Respect actual per-device ceilings and admission;
foreground tasks and safety gates always have priority. Do not assume capacity,
profitability or make an economic claim until measured. No new workload is
approved here. Compare to simply remaining idle and to local engineering work.

### Post-quantum migration research (RT-10-C04 / ST-P04)

Owner proposed mining as part of quantum-resistant security. Treat proof of
work, consensus, and cryptographic authentication as separate layers: mining
can contribute to a specific network consensus design; it does not make device
identity, signatures, key exchange or locally verified policy quantum-resistant.
Study cryptographic agility and established post-quantum specifications rather
than inventing cryptography. NIST primary sources retrieved 2026-12-30
(TAINTED_EXTERNAL; published 2024-08-13; no implementation release pinned):

- [FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final): candidate key establishment.
- [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final): candidate authenticated signatures.
- [FIPS 205, SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final): candidate hash-based signatures.

Require protocol/algorithm version negotiation with downgrade rejection,
independent review, vetted implementations, key rotation/revocation/recovery,
known-answer and negative tests, legacy artifact verification/migration,
and matched per-device CPU/RAM, key/signature size, latency and power tests.
Review hash/commitment security and public-ledger consensus independently;
no blanket quantum-safe claim for this system or any chain. Optional public
anchoring/idle-work experiments remain separate from local policy and release
approval. Retain the current verified baseline and fail closed for incompatible
credentials; actual support, rollback cost and performance are UNMEASURED.
No cryptographic dependencies, protocol changes, mining or network activity
are authorized by this source packet.

## Minimal qualification and scaling experiments (all UNMEASURED)

1. Pure contract vectors: unknown fields/version, incompatible ISA/driver,
   unified/discrete accounting, display/power change, stale/partial telemetry,
   unsupported backend, duplicate worker identity and replay. Unsupported or
   incomplete profiles must not authorize work.
2. Isolated per-platform smoke: exact built artifact, capability probe,
   deterministic negative controls, actual sandbox/peer authentication,
   enforce resource ceilings, crash/rollback and boot where applicable.
   No Windows fixture counts as Linux/ARM runtime evidence.
3. Fixed held-out task set, independent verifier, repeated cold/warm runs;
   measure correct tasks/hour, median/P95 wall time, queue/setup/transfer,
   retries/rework, peak RAM/VRAM, energy where available, model tokens and
   actual costs. Include failure/hold outcomes and profile/version.
4. Scale comparison: 1 qualified worker versus 2, then only more when justified;
   count verified end-to-end tasks, critical path (not summed parallel spans),
   overhead, trust/cost and tail latency. A faster isolated model is not
   evidence of faster engineering or product runtime. Verify no correctness,
   security or policy regression; compare same task set and verifier.
5. Rollback: retain previous approved target/profile; disable unqualified route,
   reconcile owned tasks without erasing evidence, preserve user state. Actual
   rollback duration and all wider device support remain unknown until tested.

Studio uses existing PIR operations `host.ram`, `host.vram`, `task.route`,
`verify.command` and existing model/worker/build receipt families where
semantics match; do not introduce a second measurement registry. Product A
holds its own runtime evidence under the RT shelves. Candidate work requires
a reviewed ADR and independently gated implementation. No execution, model
download, port, remote dispatch, release, approval or new profile activated by
this packet. Current release remains HOLD, 38/100, AWAITING_HUMAN.
