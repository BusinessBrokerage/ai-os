# AI-OS System Map — Entry Catalog

Read this file first (`< 1K` tok) to orient cold without reading the whole repo. Every path below is relative to the repository root.

## Routing Table (2 hops max)

| Task / Question | Open next |
| :--- | :--- |
| Bootable image, `os/Containerfile`, `layers.py` | [objects/boot/_index.md](objects/boot/_index.md) |
| First boot, Greenboot, `tmpfiles.d`, disk image builder (`build-iso.yml`) | [objects/boot/_index.md](objects/boot/_index.md) |
| `ai-osd` RPC, taint security, `peer_auth`, confined workers | [objects/engine/_index.md](objects/engine/_index.md) |
| `ai-hw-probe`, VRAM/BAR1 caps, `ai-core.slice`, udev hotplug | [objects/engine/_index.md](objects/engine/_index.md) |
| GitHub Actions, Cosign OIDC, `nftables` airgap, `kargs` | [objects/ci-security/_index.md](objects/ci-security/_index.md) |
| Studio `:3000`, `studio_mcp.py`, leftover/ghost items | [objects/studio/_index.md](objects/studio/_index.md) |
| "What breaks if I edit X?" | [effects/CONTEXT.md](effects/CONTEXT.md) |
| Run ChatGPT / Claude / `/swarm` audit (10x+ cheaper) | `python scripts/audit_pack.py --all --swarm-manifest` |
| Review only a PR / branch diff | `python scripts/audit_pack.py --diff master` |
| Verify & merge findings from agents | `python scripts/audit_merge.py --results-dir <dir> --out-dir <dir>` |

## Universes

| Universe | Meaning |
| :--- | :--- |
| `live` | Active production path. Audit and cite against these. |
| `leftover` | Still on disk, superseded. Touch only if explicitly scoped. |
| `ghost` | Planned / unimplemented. **Do NOT report as bugs.** |

## Name Collisions

- **Product A (Immutable OS + Rust Engine):** `os/`, `crates/`, `hud/`, `sdk/`, `benchmarks/`.
- **Product B (Dev Control Plane):** `studio/` (`:3000`, sole UI) + `tools/`. Never copied into `os/Containerfile`.
- **Legacy Forge UI:** `tools/ai_forge/webapp.py` (`:8795`) is `leftover` headless porcelain; `studio/` (`:3000`) is the live dashboard.
- **Disk builder workflow:** `.github/workflows/build-iso.yml` builds `qcow2` and `raw` only (`iso` removed: Bazzite lacks legacy repo key).

## Keep-Out List (Never Slurp Into Context)

- `knowledge/packs/*/original.md` (~340K tok raw external research archive)
- `studio/package-lock.json`, `studio/bun.lock`, `Cargo.lock` (~180K tok lockfiles)
- `tasks/queue.json` (~31K tok ticket log), `assets/`, `target/`, `studio/node_modules/`, `_audit_packs/`
- Any `*.key`, `*.pem`, `.env`, `.env.*`, `*.secret`, `*.gguf`, `*.bin`, `*.qsb`

## Walk Rules

See [CONTEXT.md](CONTEXT.md) for shard mappings and external consumers pointing into this repo.
