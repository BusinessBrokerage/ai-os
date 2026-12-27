# Confined Ephemeral Worker (`sandbox.rs` + `worker.rs`)

- **Identity:** Fail-closed worker trampoline applying Landlock + seccomp + SMT sibling affinity before executing allowlisted commands.
- **Why this shape:** Prevents LLM-suggested or untrusted tasks from spawning arbitrary shells or accessing host secrets outside canonical jailed roots.
- **Shape:**
  - `crates/ai-osd-core/src/sandbox.rs`: spec validation, `NotEnforced` rejection, seccomp floor, explicit fail-closed non-Linux error.
  - `crates/ai-osd/src/worker.rs`: command allowlist + `--exec-confined-worker` trampoline (tested by `crates/ai-osd/tests/confined_worker.rs`).
- **Connected to:** `ai-osd-rpc.md`, `airgap-and-kargs.md` (`landlock` must be present in `lsm=` kargs).
- **If you change this:**
  - **Hits:** `crates/ai-osd/tests/confined_worker.rs`, `os/bootc/20-ai-os-kargs.toml`, `scripts/smoke-linux.sh`.
  - **Does not hit:** `studio/`, `hud/`.
- **Surfaces:** Internal `ai-osd` execution path.
- **See:** `crates/ai-osd-core/src/sandbox.rs`, `crates/ai-osd/src/worker.rs`.
