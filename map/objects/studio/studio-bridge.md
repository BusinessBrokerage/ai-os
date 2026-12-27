# Studio Control Plane & MCP Bridge (Product B)

- **Identity:** Express Mission Control UI (`studio/`, `:3000`) and strict loopback MCP bridge (`tools/studio_mcp.py`) — never packaged inside `os/Containerfile`.
- **Why this shape:** Keeps web/control-plane iteration decoupled from immutable OS layers and guards against SSRF, open redirects, and unapproved self-promotion.
- **Shape:**
  - `studio/server.js`: security headers, Origin checks, rate limiting, `/api/*` routes.
  - `studio/bridge-contract.js`: dynamic RPC parity, Promotion Gate hash chain, VRAM guardrails, `<= 1,500`-token escalation packs.
  - `studio/os-readiness.js`: Before/After Boot readiness summary.
  - `tools/studio_mcp.py:34` (`resolve_studio_url`): defaults to `http://127.0.0.1:3000`, allowlists loopback ports `3000`/`8795`, blocks redirects and >4 MB responses.
- **Connected to:** `studio/tests/studio.test.mjs`, `tools/ai_forge/tests/test_studio_mcp.py`.
- **If you change this:**
  - **Hits:** `studio/tests/studio.test.mjs`, `tools/ai_forge/tests/test_studio_mcp.py`.
  - **Does not hit:** `os/Containerfile`, `crates/` runtime.
- **Surfaces:** Developer workstation web UI & MCP clients (`G:\GameDevAI`).
- **See:** `studio/server.js`, `tools/studio_mcp.py`.
