# AI-OS v2.4 Wayland HUD (`hud/`)

The HUD is strictly a **presentation layer** with **zero business logic**, talking to `ai-osd` over the typed Varlink-style Unix socket `/run/ai-os/ai-osd.sock` (see `crates/ai-osd-core/src/protocol.rs`).

## Planned Stage 3 Components
1. **MVP (`Quickshell` / forked `GhostInTheQuickshell`, ~150 MB RAM):**
   - Top bar + **System Orb** (active scenario 1–5, VRAM/RAM gauges, AC / `D3cold` badge, taint status).
   - **`Super + Space` Command Bar** (streaming output, `<1 ms` cached intent autocomplete).
   - **HITL Approval Modal** (renders exact raw Intent ABI `verb` + `target` whenever `IntentGate` returns `REQUIRE_HUMAN_APPROVAL`).
2. **Optional Optimization (`Slint` or `Iced` in Rust, ~20–45 MB RAM):**
   - Because all state and logic live inside `ai-osd`, the UI can be swapped later with zero daemon changes.
3. **Screen Vision (`Super + V`):**
   - Captures to `/dev/shm/ai-os/frame.png` (`0600`), auto-tagged `TAINTED_EXTERNAL`, auto-wiped immediately after inference.
