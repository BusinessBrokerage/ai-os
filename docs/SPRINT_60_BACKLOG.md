# AI-OS Studio & OS — 60-Item Improvement Sprint Backlog (`S-01`–`S-60`)

Tracked separately from `tasks/queue.json` (`L-01`–`L-130`) so OpenCode's Rust/OS queue remains untouched.

## Sprint Execution Status
- **Completed in Studio Waves 1–4 (v5.3–v5.6, 40/60):** `S-03`, `S-07` (Studio test guard), `S-14`, `S-21`, `S-22`, `S-23`, `S-24`, `S-25`, `S-26`, `S-27`, `S-28`, `S-29`, `S-30`, `S-31` (auto-refresh), `S-32`, `S-33`, `S-34`, `S-35`, `S-36`, `S-37`, `S-38` (elapsed timer), `S-39`, `S-40`, `S-41`, `S-42`, `S-45`, `S-46`, `S-47`, `S-48`, `S-49`, `S-50`, `S-51`, `S-52`, `S-53`, `S-54`, `S-55`, `S-56`, `S-57`, `S-59`, `S-60`.
- **Remaining (20/60):** OS/hardware/CI proofs (require Linux/GitHub sign-in & coordination with OpenCode) and larger modular refactors (`S-43`, `S-44`, `S-58`).

---

## Track A — Before Boot: CI, ISO & Release Proof
- [ ] `S-01` (P0 · T3) Resolve `L-130` (`escalated`), 1 failed ticket, and 2 pending tickets in `tasks/queue.json`.
- [ ] `S-02` (P0 · T2) Capture a real green `ci-bootc.yml` + `build-iso.yml` GitHub Actions receipt on `main`.
- [x] `S-03` (P0 · T2) Automated `tasks/queue.json` schema/duplicate-ID/status check (`tests/studio.test.mjs`).
- [ ] `S-04` (P1 · T2) Shellcheck + `bash -n` gate across all 15 scripts in `os/scripts/`.
- [ ] `S-05` (P1 · T2) Unit tests for `ai-os-first-boot-check.sh` and `ai-os-thermal-guard.sh`.
- [ ] `S-06` (P1 · T2) `systemd-analyze verify` CI step for all units in `os/systemd/`.
- [x] `S-07` (P1 · T2) Automated Containerfile boundary guard verifying 0 Studio files in `COPY` lines (`tests/studio.test.mjs`; wire into `code-quality.yml` too).
- [ ] `S-08` (P1 · T2) Pin SHA digests on workflow actions and base images.
- [ ] `S-09` (P2 · T2) Emit signed build manifest JSON artifact (`iso_sha256`, `git_sha`, `enabled_units`, `model_manifest_hash`).
- [ ] `S-10` (P2 · T2) Artifact size & build-duration regression warnings in `build-iso.yml`.

## Track B — After Boot: Running OS, Services & Hardware Proof
- [ ] `S-11` (P0 · T3) Boot generated ISO in VM/spare USB and save first-boot receipt.
- [ ] `S-12` (P0 · T2) Verify all 7 core boot units reach `active` on first boot.
- [ ] `S-13` (P1 · T2) Decide `ai-voice.service` packaging path (optional sysext or `os/optional/systemd/`).
- [x] `S-14` (P1 · T2) One-click copy enable/disable command for optional `ai-os-ghostpill.service` in **After Boot**.
- [ ] `S-15` (P1 · T2) Live GPU VRAM yield test (`gaming-vram-yield.sh`) on RTX 3060.
- [ ] `S-16` (P1 · T2) Live `nvidia-smi` check of `5,300 MB` / `4,800 MB` caps.
- [ ] `S-17` (P1 · T3) Independent Linux validation of `ai-os-airgap.nft`, Landlock & BPF/LSM kargs.
- [ ] `S-18` (P1 · T2) Live `benchmarks/bench_matrix.py` baseline on target hardware.
- [ ] `S-19` (P2 · T2) Audit `hud/ai-os-studio.qml` vs `hud/MorphogenicShell.qml` (archive/clarify legacy).
- [ ] `S-20` (P2 · T2) Smoke test `sdk/python/libaios.py` and `sdk/c/libaios.h` against mock socket.

## Track C — Studio UI/UX & Compactness
- [x] `S-21` (P1 · T2) Removed dead `.step-pill` and `#sprint-live-dot` references in `public/app.js`.
- [x] `S-22` (P1 · T2) URL hash routing (`#overview`, `#before/ci`, `#before/tasks`, `#before/updates`, `#after/runtime`, `#after/profiles`, `#models`).
- [x] `S-23` (P1 · T2) Keyboard arrow navigation (`ArrowLeft` / `ArrowRight`) on Overview map node selector.
- [x] `S-24` (P1 · T2) Live stale-data indicator on `#readiness-updated-at` when readiness polling fails.
- [x] `S-25` (P1 · T2) Actionable empty states with inline **Sign in with GitHub** / **Refresh** buttons in runs & PR lists.
- [x] `S-26` (P2 · T2) Compact inline **Scope** detail drawer for **Before Boot → Tasks & PRs** (target files, tier, goal, verify command, last note).
- [x] `S-27` (P2 · T2) Persist table filter states across reloads (`ai-os-kb-filter`, `ai-os-cap-filter`, `ai-os-task-filter`).
- [x] `S-28` (P2 · T2) Responsive QA sweep at `768px` and `480px`/`390px` (topbar, automation strip, subtabs, tables, modals).
- [x] `S-29` (P2 · T2) `Escape`-to-close across `#profile-modal`, `#onboarding-backdrop`, and `#gh-confirm-modal`.
- [x] `S-30` (P2 · T2) One-click **Export** readiness snapshot (`GET /api/os-readiness/export?format=md|json`).

## Track D — Automation-First Workflows & GitHub Control
- [x] `S-31` (P0 · T2) Post-trigger auto-refresh of CI status & GitHub runs (full run-polling link pending live token).
- [x] `S-32` (P1 · T2) Inline **Retry** button on `#autopilot-progress-strip` when pipeline fails.
- [x] `S-33` (P1 · T2) Unified Cancel Pipeline abort button covering SSE job cancellation, promise settlement, and sprint polling.
- [x] `S-34` (P1 · T2) **Auto-fill from Queue** button inside New Draft PR form.
- [x] `S-35` (P1 · T2) Bot review thread summary strip (CodeRabbit / DeepSource / CodeQL) inside PR inspector.
- [x] `S-36` (P1 · T2) GitHub API `403`/`429` poll backoff honoring `rate_limit.reset`.
- [x] `S-37` (P2 · T2) **Nightly Auto-Check** preset (`1440m` / Daily) in **Before Boot**.
- [x] `S-38` (P2 · T2) Live elapsed timer (`00:00`) inside `#autopilot-progress-strip`.
- [x] `S-39` (P2 · T2) Surface `git status` ahead/behind counts (`↑`/`↓`) vs upstream in **Before Boot** (`GET /api/git/status` with safe fallback).
- [x] `S-40` (P2 · T2) **Copy Escalation Pack** button (`<= 1,500` tokens per `AGENTS.md`) on **Tasks & PRs**.

## Track E — Studio Backend Modularity, Tests & Reliability
- [x] `S-41` (P0 · T2) Built-in `node --test` suite (`tests/studio.test.mjs`) wired to `npm test`.
- [x] `S-42` (P0 · T2) Permanent DOM contract test (unique IDs, zero missing JS IDs, zero mojibake, asset version sync).
- [ ] `S-43` (P1 · T2) Split `server.js` (1,832 LOC) into `routes/*.js` modules.
- [ ] `S-44` (P1 · T2) Split `public/app.js` (3,157 LOC) into zero-bundler ES modules.
- [x] `S-45` (P1 · T2) Structured non-leaking warning logger (`logStudioWarn`) replacing silent operational catches in `server.js`.
- [x] `S-46` (P1 · T2) 5s TTL + signature cache on `/api/os-readiness` with `?refresh=1` bypass.
- [x] `S-47` (P1 · T2) Single-flight guards across `loadOsReadiness()`, `pollState()`, and `pollSprintLive()`.
- [x] `S-48` (P1 · T2) Graceful `SIGTERM` / `SIGINT` shutdown in `server.js`.
- [x] `S-49` (P2 · T2) Shared request-body validation helpers (`readJsonObject`, `readTrimmedStr`) across key `POST` routes.
- [x] `S-50` (P2 · T2) `npm run check` combining `lint` and `test`.

## Track F — Security, Repo Hygiene & Separation Hardening
- [x] `S-51` (P0 · T3) Iframe-compatible security headers middleware (`nosniff`, `Referrer-Policy`, `Permissions-Policy`, strict `CSP`).
- [x] `S-52` (P0 · T3) Audited `server.js` recipes & paths; added `ALLOWED_RECIPES`, `safeHttpUrl()`, fixed-arg `execFileSync('git')`, and duplicate project check.
- [x] `S-53` (P1 · T3) Audited `innerHTML` & URL handling in `public/*.js`; escaped `"`/`'` in `esc()` and added `safeHref()` helper.
- [x] `S-54` (P1 · T2) In-memory rate limiting on auth/mutation endpoints (`60 req/min/IP`).
- [x] `S-55` (P1 · T2) Same-host `Origin` check on state-changing `/api/*` endpoints.
- [x] `S-56` (P1 · T2) Reconciled `.env.example` against all runtime env vars (verified by test).
- [x] `S-57` (P1 · T2) Documented `projects/default` vs `projects/ai-os-next` in `projects/README.md`.
- [ ] `S-58` (P2 · T2) Optional move of Studio root files into `studio/` (coordinate with OpenCode first).
- [x] `S-59` (P2 · T2) Reconciled `docs/ARCHITECTURE.md` and `docs/ROADMAP.md` with current v5.5 Studio separation status.
- [x] `S-60` (P2 · T2) Added concise "Two Products, One Repo" quick start to top of `README.md`.
