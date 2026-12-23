# Research Packet — kernel-sched-ext (v1.1.5)

- **Upstream:** `sched-ext/scx`
- **Pinned Ref:** `main` → **Latest:** `v1.1.5`
- **Distilled By Local Model:** `qwen3.5-4b-mtp@q4_k_m`
- **Generated (UTC):** 2026-12-23T14:28:54Z

```markdown
### Upstream Status
`sched-ext/scx` main branch at v1.1.5 candidate; includes TUI/CLI and Rust scheduler framework integration.

### Maintenance Pulse
Active maintenance on PELT accounting, load-balancing caps, and memory safety (stray page freeing).

### Physics Budget Impact
Optimized cpufreq updates per PELT period; reduced domain overhead via share-based balancing limits.

### Failure Mode & Rollback
`scx_mavd` requires kernel v7.4+; Rust framework adds new dependency surface, rollback available via upstream tags.

### Verdict
ADOPT - Critical stability fixes and tooling improvements outweigh experimental risks for current workload profiles.
```
