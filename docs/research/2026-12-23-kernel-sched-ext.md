# Research Packet — kernel-sched-ext (v1.1.5)

- **Upstream:** `sched-ext/scx`
- **Pinned Ref:** `main` → **Latest:** `v1.1.5`
- **Distilled By Local Model:** `qwen3.5-4b-mtp@q4_k_m`
- **Generated (UTC):** 2026-12-23T16:53:40Z

```markdown
### Upstream Status
`sched-ext/scx` pinned at `main`, targeting v1.1.5 (Oct 2026 release cycle).

### Maintenance Pulse
Fixes PELT decay accounting (`scx_p2dq`) and load-balancing caps (`scx_lavd`); adds Rust framework integration; TUI/CLI improvements.

### Physics Budget Impact
Improved memory safety prevents arena leaks; refined scheduling metrics enhance latency prediction without increasing CPU overhead.

### Failure Mode & Rollback
`scx_mavd` requires kernel v7.4+ compatibility; rollback via previous scx version or revert config if load-balancing anomalies occur.

### Verdict
ADOPT
```
