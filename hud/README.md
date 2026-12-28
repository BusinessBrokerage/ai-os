# AI-OS v2.4 Wayland HUD (`hud/`)

The HUD is strictly a **presentation layer** with **zero business logic**, talking to `ai-osd` over the typed newline-framed JSON-RPC Unix socket `/run/ai-os/ai-osd.sock` (see `crates/ai-osd-core/src/protocol.rs`).

## Planned Stage 3 Components
1. **MVP (`Quickshell` / forked `GhostInTheQuickshell`, ~150 MB RAM):**
   - Top bar + **System Orb** (active scenario 1–5, VRAM/RAM gauges, AC / `D3cold` badge, taint status).
   - **Command Bar** (planned streaming output and cached intent autocomplete; Super+Space currently restores the Ghost Pill only).
   - **HITL Approval Modal** (renders exact raw Intent ABI `verb` + `target` whenever `IntentGate` returns `REQUIRE_HUMAN_APPROVAL`).
2. **Optional Optimization (`Slint` or `Iced` in Rust, ~20–45 MB RAM):**
   - Because all state and logic live inside `ai-osd`, the UI can be swapped later with zero daemon changes.
3. **Screen Vision (`Super + V`):**
   - Captures to `/dev/shm/ai-os/frame.png` (`0600`), auto-tagged `TAINTED_EXTERNAL`, auto-wiped immediately after inference.

## P1-2 presentation safeguards (local integration)

The HUD consumes the daemon's newline-framed `HudState` / `HudWatch` response envelope. Heartbeats and duplicate snapshots do not reapply completion, and malformed or failed input clears prior verification. A fresh request ID observed during planning/execution/approval and its sequence must match a later verified receipt (`requestId`, `requestSeq`, `seq`, `status: verified`), otherwise a green completion is withheld. The receipt shape is a presentation fixture contract, not a claim that the current daemon produces it. It currently emits only idle/yield state.

There is **no approve/edit/deny RPC** in the current daemon. The HUD renders a request-bound approval read-only; it does not send decisions, change task state, or take exclusive keyboard focus for an unsupported decision. A future daemon-owned decision channel must independently bind human authorization to the exact request and sequence and acknowledge it before displaying a result. Cancellation status is likewise read-only; a matching acknowledgement is accepted only before the presentation deadline, otherwise the result remains unknown. Gaming yield hides the modal and stops animation; reduced motion suppresses the verification pulse.

Run `python -B -m unittest scripts.test_ui_tokens_and_hud -v` for deterministic presentation fixtures. The Node tests execute the same JS imported by QML; they are not a Qt/Wayland render test or daemon authorization, physical VRAM, boot or rollback evidence. Live compositor and daemon decision evidence remain HOLD.

## P1-5 presentation-only hotkeys (local integration)

- **Super+Space** restores the compact Ghost Pill without opening an exclusive-focus intent field or approving a request.
- **Super+Shift+H** toggles the focused Ghost Pill; hiding also hides its PanelWindow so it cannot retain an invisible pointer mask.
- **Super+Shift+V** displays a voice-unavailable notification. The current daemon has no PTT start/stop RPC, so neither the modal nor the HUD toggles the microphone locally. No recording is enabled.
- Gaming yield blocks both local visibility actions and hides the panel regardless of its prior state. These actions change presentation only, never daemon request/approval state.

The two visibility bindings target the installed QML path via Quickshell's per-instance IPC; they require a running Quickshell instance (launch with `qs -p /usr/share/ai-os/hud/MorphogenicShell.qml` in an isolated Linux session). Inspect `qs -p /usr/share/ai-os/hud/MorphogenicShell.qml ipc show` and invoke the typed `aiosHud restore` / `aiosHud toggleGhostPill` methods. See [Quickshell IpcHandler](https://quickshell.org/docs/v0.3.0/types/Quickshell.Io/IpcHandler/). Verify the runtime binary, instance selection, physical keyboard and pointer/focus behavior on actual Wayland; the current Windows fixture evidence does not establish that Quickshell is packaged or running. PTT requires P1-6 and an independently verified daemon voice lifecycle before activation.

The regression suite first failed on the old status-only bindings, then verifies exact unique commands and executes the same production presentation state transitions in Node.
