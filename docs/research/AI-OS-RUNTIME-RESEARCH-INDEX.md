# Final AI-OS runtime research registry

Scope: **Product A, the bootable AI-OS, not Product B, Studio.** Research planning
only; not installed code, approval, a new runtime dependency, or an amendment to
the frozen baseline. The existing [knowledge index](../../knowledge/README.md)
is the discovery entrypoint, and this index is the runtime-specific shelf.
The [product separation](../ARCHITECTURE_SEPARATION.md), [frozen architecture](../ARCHITECTURE.md),
[root rules](../../AGENTS.md), [invariants](../../llms.txt) and applicable ADRs
are authoritative; read current rules before applying a packet.

## Runtime shelves (stable IDs, no folder migration)

| ID | Topic | Existing research or design source | Status |
|---|---|---|---|
| RT-01 | OS base, kernel, scheduling | [Bazzite](2026-12-23-base-bazzite.md), [sched_ext](2026-12-23-kernel-sched-ext.md), [ADR-001](../adr/001-kernel-and-os-base.md) | Historical research / baseline |
| RT-02 | Resource budget, inference, model compatibility | [Inference efficiency](2026-12-27-deep-research-inference-efficiency-compatibility.md), [ADR-002](../adr/002-hardware-and-model-matrix.md), [model manifest](../../benchmarks/models.manifest.json) | Historical research / benchmark input |
| RT-03 | Isolation, kernel enforcement, taint, approval | [Security research](2026-12-27-deep-research-security-kernel-isolation.md), [ADR-003](../adr/003-taint-security-and-sandbox.md) | Historical research / security gates unchanged |
| RT-04 | Desktop, HUD, skills and capability interfaces | [HUD ADR](../adr/004-morphogenic-a2ui-hud.md), [skills ADR](../adr/007-agent-skills-standard-and-nvidia-skill-governance.md) | Existing design; recheck current evidence |
| RT-05 | Runtime architecture and integration | [Enterprise architecture reference](../adr/005-enterprise-os-reference-architecture.md), [comparative research](2026-12-27-enterprise-os-bazzite-comparative-review.md) | Reference; not production approval |
| RT-06 | Exact semantic communication, structured outputs and latent collaboration | [2026-12-30 research packet](2026-12-30-runtime-semantic-communication.md) | Design candidate; runtime UNMEASURED |
| RT-07 | Boot, updates, rollback, readiness | [Roadmap](../ROADMAP.md), [production-readiness research](2026-12-27-deep-research-production-readiness-and-distillation.md) | Current release gates govern; historical claims need recheck |
| RT-08 | Runtime memory, retrieval and self-improvement | [Frozen architecture](../ARCHITECTURE.md), [enterprise reference](../adr/005-enterprise-os-reference-architecture.md), [knowledge provenance rules](../operations/knowledge-transfer.md) | Candidate research backlog; no new runtime mechanism |
| RT-09 | Runtime speed, energy and observability | [Inference research](2026-12-27-deep-research-inference-efficiency-compatibility.md), [model manifest](../../benchmarks/models.manifest.json) | Future matched runtime measurements; Studio PIR is build-side only |
| RT-10 | Device portability, heterogeneous inference and future scale | [Device portability and scale](2026-12-30-device-portability-and-scale.md) | Owner requirement / design candidate; additional profiles UNMEASURED |
| RT-11 | Adaptive information efficiency, micro-models, portable skill deltas and byteification | [Micro-intelligence research](2026-12-31-runtime-micro-intelligence.md) | LAB ONLY; target measurements UNMEASURED |
| RT-12 | Studio-to-runtime transfer, adaptive capability and evidence-based self-improvement | [Capability transfer](2026-12-31-studio-runtime-transfer.md) | LAB/design candidate; runtime UNMEASURED |
| RT-13 | Autonomous specialist capability discovery and composition | [Specialist capability research](2026-12-31-runtime-specialist-capability-discovery.md) | LAB/design candidate; bounded experiments proposed |
| RT-14 | Product compiler, reusable engineering and accelerated software creation | [Product creation research](2026-12-31-runtime-product-creation-factory.md) | LAB/design candidate; seven proposed experiments; UNMEASURED |
| RT-15 | Compounding intelligence, joint optimization and measured synergy | [System-level learning research](2026-12-31-runtime-compounding-intelligence.md) | LAB/design candidate; seven proposed experiments; UNMEASURED |

Historical packets are reference, not a current readiness assessment. Their original
dates, claims, baselines and source links are retained; they are not automatically
accepted as current, correct, safe or implemented.

## Register new evidence without creating a second knowledge system

For each new final-runtime finding, assign the appropriate RT shelf and a stable
claim ID (e.g. RT-06-C01). Append a dated source packet under this existing
`docs/research/` directory using the [source-packet template](source-packet-template.md),
then link it here. Capture exact primary URL, release/commit or unknown, publication
and retrieval date, claim, applicability, affected runtime symbols and dependencies,
hardware/resource impact, failure and rollback, possible alternatives, proposed
experiment, verifier and result/evidence reference. Keep negative outcomes. Mark
external statements `TAINTED_EXTERNAL`, measurements `UNMEASURED` until observed,
and distinguish published performance from verified local/VM/hardware evidence.
Do not treat registration as an adopted decision, execution authorization or safety proof.
Only a reviewed ADR and separately gated implementation may alter runtime contracts.

Agent retrieval: open this index first, select the relevant RT shelf, load just the
linked packet, applicable code and rules, then check current Git/CTO and release
evidence. Preserve source identifiers and trust in handoffs. The original source
bytes may be archived in the existing knowledge pack only when necessary and
permitted; do not ingest or execute their commands. Do not copy entire research
packets into model prompts or automatically package them into the OS.

Studio/Forge may build and benchmark candidates offline with permission, but their
orchestration and performance registry do not become shipping OS components.
No auto-import, new database, crawler, daemon, code, deployment or release action
is established by this index.
