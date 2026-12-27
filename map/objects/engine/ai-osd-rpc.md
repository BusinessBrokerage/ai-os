# `ai-osd` Control Plane, RPC & Taint Gate

- **Identity:** Pure-`std` Rust daemon serving newline-delimited JSON-RPC over `/run/ai-os/ai-osd.sock` with kernel peer authentication and server-owned taint enforcement.
- **Why this shape:** Zero third-party runtime dependencies keeps RSS ~20 MB and enables deterministic Windows + Linux CI tests without async framework bloat.
- **Shape:**
  - `crates/ai-osd/src/main.rs:1772` (`serve_unix`) verifies `SO_PEERCRED` (`crates/ai-osd/src/peer_auth.rs`), enforces `0o600`/`0o660` socket mode, and routes allowlisted RPC verbs (`crates/ai-osd-core/src/protocol.rs`).
  - `crates/ai-osd/src/taint.rs` owns monotonic-OR `ServerTaintState`; client `tainted`/`secret_read` booleans cannot downgrade server taint.
  - `crates/ai-osd/src/main.rs:258` (`read_hardware_profile`) parses `/run/ai-os/hardware.json` (optional `bar1_total_mb`/`bar1_warning`); `extract_json_u64` (`crates/ai-osd/src/main.rs:304`) uses `.split(...).next()?` (zero slice panic).
  - `crates/ai-osd-core/src/intent.rs` enforces deterministic `IntentGate` rules and canonical `/var/home` + `/var/lib/ai-os` jail.
- **Connected to:** `sdk/python/libaios.py`, `hardware-probe.md`, `confined-worker.md`, `studio/bridge-contract.js`.
- **If you change this:**
  - **Hits:** `sdk/python/libaios.py`, `scripts/smoke-linux.sh`, `crates/ai-osd-core/src/protocol.rs`, `studio/bridge-contract.js` (dynamic parity check).
  - **Does not hit:** `os/Containerfile.llama`.
- **Surfaces:** `ai-osd.service` (root) queried by `ai-ctl`, Python SDK, and `ai-os-ghostpill`.
- **See:** `crates/ai-osd/src/main.rs`, `crates/ai-osd-core/src/intent.rs`.
