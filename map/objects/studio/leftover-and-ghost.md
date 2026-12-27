# Leftover & Ghost Items (Do NOT Audit as Live Bugs)

- **Identity:** Explicit boundary record preventing frontier agents and swarms from wasting tokens auditing superseded or unimplemented roadmap components.
- **Why this shape:** Roadmap docs and historical files mention planned subsystems that are intentionally NOT part of Real Product Test #1.
- **Shape:**
  - **`leftover`:** `tools/ai_forge/webapp.py` (`:8795` legacy headless API porcelain superseded by `studio/` `:3000`); `projects/ai-os-next/` (historical workspace config).
  - **`ghost` (Planned, NOT yet built):** Phase 3 `kernel-ai/` CO-RE BPF-LSM (`aya` `0.13` + `bpf_path_d_path`), sealed-`memfd` 64B telemetry ring, Creator Knowledge Catalog (`ai-osd-core::catalog` + SQLite `FTS5`/`sqlite-vec`), Hyprland + Quickshell `dnf5` packaging (stock Bazzite KDE Plasma runs on first boot), `ai-voice.service` binary (explicitly asserted absent in `scripts/smoke-linux.sh`), legacy `bootc-image-builder --type iso` on Bazzite.
- **Connected to:** `docs/ROADMAP.md`, `docs/adr/005-enterprise-os-reference-architecture.md`.
- **If you change this:**
  - **Hits:** `map/AGENTS.md` universe guidance when a `ghost` feature promotes to `live`.
  - **Does not hit:** Production OS builds.
- **Surfaces:** Read by `scripts/audit_pack.py` shared cache prefix.
- **See:** `docs/ROADMAP.md`, `scripts/smoke-linux.sh`.
