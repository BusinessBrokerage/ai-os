# Primary-Source Research Packet Template

Copy this file into `docs/research/YYYY-MM-DD-<topic>.md` before adding any new repository, kernel feature, model, or library to AI-OS. **Skip secondary blog/social summaries; cite primary source trees, release tags, PRs, or reproducible benchmarks.**

---

## Candidate
- **Name / Repo / Model ID:** `owner/repo` or `hf-org/model-name`
- **Pinned Commit / Release Tag:** `<exact SHA or tag>`
- **Primary Source URLs:**
  - Source 1:
  - Source 2:

## 5-Point Adversarial Verification Gate

| Criterion | Verified Fact | Evidence / Link |
| :--- | :--- | :--- |
| **1. Upstream Status** | Mainline / Official release / Out-of-tree fork? Exact kernel/driver version required? | |
| **2. Maintenance Pulse** | Commits in last 90 days? Bus factor? Active issue triage? | |
| **3. Exact Physics Budget** | Measured VRAM (MB), RSS RAM (MB), disk (MB), wattage (W), P99 latency (ms). *(Mark unmeasured as `unknown`.)* | |
| **4. Failure Mode** | What breaks if it crashes, OOMs, or hits an OS upgrade? Does desktop stay usable? | |
| **5. Rollback Cost** | Seconds/commands required to revert cleanly? | |

## Verdict
- [ ] **ADOPT (Production)** — meets all v2.4 invariants
- [ ] **LAB ONLY (v3.0 Branch)** — promising, needs custom build/testing
- [ ] **REJECT** — incompatible with hardware or maintenance budget

**Rationale (2–3 sentences):**
