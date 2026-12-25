# ADR-004: Morphogenic A2UI v1.0 Wayland HUD

- **Status:** Accepted (AI-OS v2.5)
- **Context:** Agents need a safe, low-latency spatial desktop UI without executing untrusted UI code, stealing dGPU VRAM from models or games, or hijacking pointer focus.

## Decisions
1. **A2UI v1.0 Decoupled Surface/State Model (`crates/ai-osd-core/src/a2ui_protocol.rs`):**
   - Agents stream declarative JSON adjacency updates against a pre-approved catalog via `SceneStreamParser` (`scene.rs`).
   - Mutating actions default to `AllowedCallers::RendererOnly` — agent-originated calls and tainted agent calls return `INVALID_FUNCTION_CALL`. Only a physical human gesture in the renderer may invoke them.
2. **Quickshell Wayland Hit-Masks & Blur (`hud/MorphogenicShell.qml`):**
   - Nested `Quickshell.Region` hit-masks keep inactive screen space 100% click-through.
   - `4px`-inset `BackgroundEffect.blurRegion` (`ext-background-effect-v1`) eliminates `wl_region` corner aliasing.
3. **Qt 6 Shader Bake (`hud/shaders/morphogenic_membrane.frag`):**
   - Written in Vulkan-flavored GLSL `#version 440` with `std140` uniform block.
   - Compiled conditionally in `os/Containerfile` via `qsb-qt6` / `qsb` to `.frag.qsb` (SPIR-V/GLSL ES/desktop).
4. **0 MB dGPU VRAM & Gaming Yield Unmap (`crates/ai-osd-core/src/logic_engine.rs`):**
   - Pinned to Intel Iris Xe iGPU (`0 MB` RTX 3060 VRAM).
   - 6-tier 60 Hz arbiter enforces `GamingYield > CamelApproval > TypingShyness > CompilerReflex > Roaming > Perch`; when `game_vram_mb > 150`, `gamingYieldActive=true` unmaps the overlay and halts `FrameAnimation`.
