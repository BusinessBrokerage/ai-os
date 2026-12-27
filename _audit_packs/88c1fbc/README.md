# AI-OS Audit Pack Bundle (`88c1fbc`)

| File | Est. Tokens | Files | Stripped Test Lines | Status |
| :--- | ---: | ---: | ---: | :--- |
| `00_MASTER_SKELETON.md` | 4,965 | index | 0 | OK |
| `01_shard_os_boot_delivery.md` | 28,078 | 50 | 0 | OK |
| `02_shard_rust_daemon_security.md` | 51,377 | 13 | 2237 | WARN (>32K) |
| `03_shard_hw_cli_sdk_hud.md` | 30,133 | 14 | 381 | OK |
| `04_shard_ci_supplychain_plan.md` | 22,768 | 15 | 0 | OK |
| `05_shard_studio_forge_control.md` | 60,966 | 7 | 0 | WARN (>32K) |

**Total (Master + 5 Disjoint Shards):** 198,287 est. tokens (zero overlap across workers).

## How to Run with ChatGPT 6.3 / Swarm
1. Paste/upload `00_MASTER_SKELETON.md` + one shard per chat tab (or fan out via `swarm_dispatch.json`).
2. Save each reply into `C:/Users/G_mou/.gemini/antigravity/scratch/ai-os/_audit_packs/88c1fbc/results/shard-XX.md` (or `.jsonl`).
3. Run `python scripts/audit_merge.py --results-dir C:/Users/G_mou/.gemini/antigravity/scratch/ai-os/_audit_packs/88c1fbc/results --out-dir C:/Users/G_mou/.gemini/antigravity/scratch/ai-os/_audit_packs/88c1fbc`.
