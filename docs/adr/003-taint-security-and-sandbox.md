# ADR-003: Deterministic Taint Security, Intent ABI & Consolidated Sandbox

- **Status:** Accepted (v2.4 Production Baseline)
- **Date:** 2026-12-23

## Context
Tagging rows `TAINTED` in SQLite alone does not stop indirect prompt injection once untrusted text (web, PDF, OCR, external logs) enters an LLM prompt. Additionally, stacking five overlapping sandboxes (`bpfjailer`, `kerneleye`, `Sandlock`, `OpenShell`, `Landlock`) creates maintenance conflict and false confidence.

## Decision
1. **Strict Intent ABI:** All AI-to-OS actions pass through `ai-osd-core::intent::IntentGate` as typed allowlisted verbs + validated target arguments. Raw shell string passthrough from LLMs is forbidden. Any shell metacharacter (`;`, `|`, `&`, `$`, `` ` ``, `>`, `<`, `\n`) is immediately denied (`DenyInvalidSyntax`).
2. **CaMeL-Style Deterministic Privilege Drop:** `ai-osd` tracks context taint outside the LLM. If *any* `TAINTED_EXTERNAL` chunk enters a turn (including all `Super + V` screen OCR output), every mutating/privileged intent is deterministically forced to `RequireHumanApproval` via an out-of-band Quickshell modal displaying the exact raw verb and target.
3. **3-Strike Circuit Breaker:** Three consecutive failed/reverted intents lock autonomous execution (`DenyCircuitBreakerLocked`) until explicit human reset. Pre-action Btrfs snapshots protect `/var/lib/ai-os`.
4. **Split Kernel Enforcement Model (Race-Free Sandbox):**
   - **Outer layer (system services):** `systemd` hardening (`ProtectSystem=strict`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, cgroup v2 limits) + Fedora `SELinux`.
   - **Never validate paths via `seccomp_unotify` + `SECCOMP_USER_NOTIF_FLAG_CONTINUE`:** A malicious worker thread can swap path pointers between check and syscall execution (TOCTOU race).
   - **Verify `lsm=...,bpf` in `/proc/cmdline`** so `BPF_PROG_TYPE_LSM` runs alongside `SELinux`.

   | Enforcement Layer | Kernel Primitive | What It Blocks / Virtualizes | Latency |
   | :--- | :--- | :--- | ---: |
   | 1. Static Syscall Floor | `seccomp-bpf` allowlist | Blocks `ptrace`, `bpf`, `io_uring_setup`, `userfaultfd`, `mount`, `kexec_load` inside AI workers | ~0.1 µs |
   | 2. Race-Free Path & Net ACL | `BPF_PROG_TYPE_LSM` (`file_open`, `socket_connect`) | Inspects kernel-resolved `struct file` (`bpf_d_path()`) and `sockaddr` against per-cgroup CaMeL taint maps | < 8 µs |
   | 3. Brokered Capabilities | `seccomp_unotify` + `SECCOMP_IOCTL_NOTIF_ADDFD` | Intercepts `connect()` / privileged `openat()`, validates intent in `ai-osd-core`, injects vetted FD directly | ~10s µs |
5. **Skill Promotion Pipeline (`/var/lib/ai-os/skills/`):** Draft → static lint (`ruff`/`shellcheck`) → dry-run inside ephemeral sandbox → explicit human approval → SHA256-pinned registration.

## Consequences
- Prompt injection cannot silently execute privileged OS changes even if the local 0.8B/4B/9B model is completely fooled.
- Dramatic reduction in security maintenance surface area compared to stacking 5 redundant frameworks.
