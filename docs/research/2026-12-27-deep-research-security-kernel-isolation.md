# Research Packet: Linux Kernel Security, Sandboxing, Airgap & Supply Chain

- **Date:** 2026-12-27
- **Status:** `TAINTED_EXTERNAL` (web primary-source research; pending human & bare-metal verification)
- **Method:** Live web primary-source research (`search_web`).
- **Context:** Defense-in-depth hardening for immutable Fedora Atomic / Bazzite `bootc` AI-OS (`ai-osd` `AF_UNIX` daemon, ephemeral workers, Phase 3 `kernel-ai/` BPF-LSM + SPSC IPC, `nftables` airgap, keyless OIDC Cosign supply chain).

---

## Primary Source URLs Retrieved
- Landlock ABI v5 (6.10) & ABI v6 (6.12) + `seccomp-BPF` + `PR_SET_NO_NEW_PRIVS`:
  - `kernel.org` Landlock docs: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHQZ7wqMDasjlykVimUCs3-dYpaEVyYXlSvrE_peqkDmdmqwmPbSFaU8d0Pwd_p8FXYifSy-_zYygtP7ed1U3Q9-QkPLEmkXHCp6qdFvfeTmd8U2zKEllEFGrPwRTjKYHFMFKZvls9JPHU=`
  - `landlock.io` ABI v5 (`IOCTL_DEV`): `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFiIiS8YxshN1bxUB6C67Mmu7ccDfaza5D9H4ryY4qhq_38K42aUirBxkrKh6qGCXJrenbCgy0SHwEEtFZaxWAjldHMJ4b3B-l34g_Vi3pmSBG1EheoVjb-tzW224x0EwQDduEhQRiQxLXyIXOhtGftriob`
  - `landlock.io` ABI v6 (IPC scoping): `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEQ4ZP-tEtEZfMa7M5pFC5UgHvjWl0qADdHd77XNlSAscmjn2HemRNF2u2cg1QS3W9SUhaOMs3LA5LzGvNMfF940lZiug1T8ItXEdQbNR1ymeU=`
  - `man7.org` `landlock_create_ruleset(2)`: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFUJmd4yMPvy03GfHj10TPeVNbofcI0nINDqaarlo5YU3afVaafjGQEczB5Yhi9vLiuV3UIfA6TROJE8yORf8TdHULNg44jiqRUvIDVesguaPzX0qNBfRMVY9E1uCYkp1tAQTkDhHFo0XqLBg==`
- Fedora `CONFIG_BPF_LSM`, `lsm=` ordering, `bootc/kargs.d`, SELinux coexistence, `BPF_MAP_TYPE_CGRP_STORAGE`:
  - `kernsec.org` LSM ordering: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQG2wOqIBRpkezKwyU0qiSouYqddbu2h0ir8A0AHHoaIQahtm1B6MrhcnAoDHz0NMR2EDqDbLAnRPDnO6brk5v6GSHtIVKsrfLqhyv3xpP7hy-Xwaizmr8VzBIiIlUj_wJEu3L38Nj6nx-wgDDytHFuKrk0jopNt7tbNq_12ancjIAAZqVVoFvem8RDN`
  - `bootc.dev` `kargs.d` declarative kernel args: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGrzhb1ybo_1nlOIDZ1iG4We-GykUdUSsT0x4eiueHwHfovZLRQSrKwbLxOZa7Gk_gsJoHbMwUylgEn-0T5sp_iJOZfmc-1aoZvIYc564lG7WSiS7g2-5wTf_1pWHKsF7mtk9Wa9QdAMJrzeFKxRjEx4QAEdg==`
  - `eunomia.dev` BPF LSM hooks: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQF_JVoUW5khgE5wNzC9YHhK1D24Zy8Dgs9F9FS47gXKTQJuPOC9C3v6CB5Fel-uhn-pI-fAP_AYuVhWPZPw-iMpiygKvGDvGDv7jQFxbmCHG7LHiSa4thLvzELP4NjpT9d2si74=`
- `memfd_create` + `F_SEAL_SHRINK` / `F_SEAL_GROW` SPSC IPC:
  - `man7.org` `memfd_create(2)`: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQF5BwachCfNXBLHHzPd4DKW4T73wpvp_EoDV7AS1HiLw6i4cCLM0ayqRbzBmGDWWa2-DKnhisTAFmXoMcrWv1517dDhfhG-tJZAJnKPrQr5oYKw9nhispIUD82QuvqJrHepgR-IRt90fBwA0e859d4=`
  - `lwn.net` file sealing design: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGYsmE0eytOu70A2GB_a0X6hxAb6SnaybQCfOOdy0S610lbd4Al1A0QWOMcJgbEAErCG_yqJYp9e9zgLkIDW9kUuqKyebvC-WDW8iOP1CHkFRAlOD6Ug==`
- `bootc` `/etc/containers/policy.json`, Sigstore Cosign keyless OIDC, SLSA:
  - `bootc.dev` signature docs: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGQPpZtFyFNEL6nSgl8un0HPS59g9W2rfcRHOUv4UrJH-z2nFqQ1AuH-rNyeDoqlVCCQtifzxcSJJrfhSwDM531pyD1j7nufsUBG-bjbXLe2-2CEgqfYOWH02OSfgLpcvYEg3E=`
  - `sigstore.dev` OCI attachments: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQET5tVNm2bOXQzfPH0zzIdG-hdNolGLGjRq9qw0WbZ95uy5YTrDBdfrGDUJOMzcnr89bDucKb4Ty7bXQ0XaFgpUhCBpliK5O_ZrpcK2if-WQtvRjr0-M-juxGvju3OS4rT3PNVZGGrtb2EqfDp6LdEf5frUTW7Sgw==`
  - `redhat.com` `containers/image` `sigstoreSigned` policy: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFA834f-p83Bq5qMuwAy4fphvMjxbr9WfXXONv1SAkXEux2j-QIxYVgnf05fBRgIr4AHrE_F4vp6KurAYBHz3Ji7sw2Uf2L35oRQs5o2ffhF_hHhDrN3Uldp0eQdWv9XjEyXqysVRB65CD9piS5SDheD_rsoCY6tVLo9prdsSR9YXrnKaJm6BzYKPMqrBFbMPxjJtN_aP20nYOtDo0IXSniFDi3YTGIoR-hRxe4_h4fIQ53ffuDUfzwizFVcSqCGaBM_LSqwDUqBZZdyl3EQtnFPrq0-0p7PaA4mqZ0rvb311myHREifFYDBgh5z3NP4t5kKQ==`
  - `github.com` `containers/image` `sigstore.yaml` example: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGpgk9dzJ8zsQ9CaJHSBUGj_upmbChqp3Y_i6N6NcL8HU5jZRW_VMoxinREj6gW2QUaN9p0EPcylaYsgDwQnndoxgdoktMR5lycMUBDLAnfXcXV4yplIo2fJOmNByn2y0Dd5246drzVgFWpVA==`
- `nftables` default-deny egress + loopback airgap:
  - `archlinux.org` `nftables` wiki: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFUxgTv7R0NfDM8_fhPOoMSzFPEf1hb7jFWHP6pqLyqUG85wThKFkotDjDceJssH2pk2uE0_6wjaF4MgWEyb6fouA1v9sToWtrCpNadlDcc7_ITnewFTXtY_h2k6Rs7ow==`
  - `freelinuxtutorials.com` default-deny ruleset: `https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHePBsJ9xOlkmRsT6g8FT0uuJTJqyCP2MdVcPBghzLUKKqiA0qn4TrOgIWlYjpaIZZ8LVmhrhEVL7geQjYi4XjFCcj5ikVckQegXLG9Xyj0fpdNY6vfAxV4cBjUuftfx1Hkl0zqeOIlVHZZ1L_JpWunSFwx1d0VdeVHidSV9WpsQJs4Nagql_p_potaMd2S_4dBw==`

---

## Key Security Findings & Concrete Hardening Upgrades

### 1. Ephemeral Worker Sandbox: Upgrade from Landlock ABI v5 → v6 Runtime Probe
- **Already implemented (`dca147c`):** `PR_SET_NO_NEW_PRIVS`, seccomp-BPF syscall filter, Landlock ABI v5 (`LANDLOCK_ACCESS_FS_IOCTL_DEV`, Linux 6.10+), `SO_PEERCRED` peer auth, server-derived taint.
- **Concrete Phase 3 upgrade:** **Landlock ABI v6 (Linux 6.12+)** introduces IPC scoping via `scoped` ruleset attributes:
  - `LANDLOCK_SCOPE_SIGNAL` — prevents confined workers from sending signals (`SIGKILL`/`SIGTERM`) outside their sandbox domain.
  - `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` — blocks connecting to abstract `AF_UNIX` sockets created outside the sandbox domain.
  - Always probe `LANDLOCK_CREATE_RULESET_VERSION` at runtime and gracefully apply v6 scoping whenever the host kernel supports it (Linux 6.12+ on Bazzite).

### 2. Phase 3 CO-RE BPF-LSM & SELinux Coexistence on Fedora `bootc`
- `CONFIG_BPF_LSM=y` compiled into the kernel is **not sufficient** unless `bpf` is explicitly listed in the `lsm=` boot parameter!
- **Declarative `bootc` configuration:** `/usr/lib/bootc/kargs.d/20-bpf-lsm.toml` must declare:
  ```toml
  kargs = ["lsm=lockdown,yama,landlock,integrity,selinux,bpf"]
  ```
  (`capability` is always implicitly prepended by the kernel.)
- **SELinux coexistence:** SELinux and BPF-LSM stack cleanly, *but* `BPF_MAP_TYPE_CGRP_STORAGE` requires cgroup v2 + `CAP_BPF`/`CAP_SYS_ADMIN` and can trigger SELinux AVC denials (`journalctl -t audit -g avc`) if policy contexts aren't allowed. Test in enforcing mode (`getenforce`) in the Phase B Linux VM before claiming production readiness.

### 3. Sealed `memfd` SPSC Ring Buffer IPC Security Invariants
- `memfd_create("...", MFD_CLOEXEC | MFD_ALLOW_SEALING)` + `ftruncate` + `F_SEAL_SHRINK | F_SEAL_GROW` (optionally `F_SEAL_SEAL` to lock seals permanently):
  - **Prevents `SIGBUS` crash DoS** (peer truncation fails with `EPERM`).
  - **Locks ring-buffer bounds** (`F_SEAL_GROW` prevents resizing).
  - **Eliminates `/tmp`/`/dev/shm` path races** (anonymous fd passed via `AF_UNIX` `SCM_RIGHTS`).
- **Caveat:** File seals are **not** access control policies — any process holding an RW fd can still mutate contents inside the ring (omit `F_SEAL_WRITE` for dynamic ring buffers; validate every ring header/bounds on consumer side as untrusted input!).

### 4. Default-Deny `nftables` Airgap (Loopback-Safe)
- Default `policy drop` on `input`, `forward`, and `output` inside `table inet filter`, with explicit:
  - `iif "lo" accept` and `oif "lo" accept` (preserves `127.0.0.1` `llama-server` inference and local IPC).
  - Anti-spoofing drops: `iif != "lo" ip daddr 127.0.0.0/8 drop` and `iif != "lo" ip6 daddr ::1/128 drop`.
  - `ct state established,related accept`.
- Validate with `nft -c -f /etc/nftables/ai-os-airgap.nft` in CI/VM before enforcing.

### 5. Supply-Chain Closing Loop (`bootc` Signature & SLSA Verification)
- Signing in CI (`cosign sign --yes`) is **only half the guarantee**. Client nodes must enforce verification during `bootc upgrade` / `bootc switch`:
  1. `/etc/containers/registries.d/sigstore.yaml` with `use-sigstore-attachments: true` for `ghcr.io/businessbrokerage`.
  2. `/etc/containers/policy.json` with default `reject` and `sigstoreSigned` matching `fulcio.oidcIssuer: https://token.actions.githubusercontent.com`, pinned workflow certificate identity, `rekorPublicKeyPath`, and `signedIdentity.type: matchRepository`.
  3. Enforce `bootc switch --enforce-container-sigpolicy ...` (aborts if signature is absent/invalid).
  4. **SLSA attestations:** `containers/image` `policy.json` verifies signatures natively, while full `in-toto` SLSA provenance (`slsaprov`) should be verified via `cosign verify-attestation` as a CI gate and inside `bootc-image-builder` pre-build checks.
  5. **Model/LoRA supply chain:** Pin exact SHA-256 digests in `benchmarks/models.manifest.json` and `os/lora/adapters.manifest.json` (verify prior to `llama-server` load).

---

## 5-Point Adversarial Verification Gate

| Criterion | Verified Fact | Evidence / Link |
| :--- | :--- | :--- |
| **1. Upstream Status** | Landlock v5/v6, seccomp-BPF, `memfd_create` seals, BPF-LSM + `CGRP_STORAGE`, `nftables`, Sigstore `sigstoreSigned` are all mainline upstream Linux / `containers/image`. | `kernel.org`, `landlock.io`, `man7.org`, `bootc.dev`, `sigstore.dev` |
| **2. Maintenance Pulse** | Actively maintained core Linux kernel & Sigstore/Red Hat `bootc` components. | Retrieved 2026-12-27 |
| **3. Exact Physics Budget** | Exact Bazzite `/sys/kernel/security/lsm` contents, AVC denial count, and BPF-LSM hook latency overhead: **`unknown`** until Phase B Linux VM inspection. | Pending Phase B VM |
| **4. Failure Mode** | Omitting `bpf` from `lsm=` breaks BPF-LSM loader silently at boot; SELinux AVC denials can block map creation; missing `sigstore.yaml` causes `policy.json` verification to reject legitimate upgrades; missing `oif "lo" accept` breaks local `llama-server` inference. | `kernsec.org`, `bootc.dev`, `nftables` docs |
| **5. Rollback Cost** | Low: `bootc` atomic rollback (`bootc rollback` / Greenboot) reverts broken `kargs.d` or `policy.json` layers on failed health check. | `bootc` + Greenboot design |

## Verdict
- [x] **ADOPT (Immediate / Phase A–B)** — Ship `/etc/containers/registries.d/sigstore.yaml` + `/etc/containers/policy.json` keyless OIDC verification (with Rekor pubkey & workflow identity) and `cosign verify-attestation` CI checks for `ai-os-llama` & `ai-os`; verify `nftables` anti-spoofing + loopback rules.
- [x] **ADOPT (Phase 3)** — Upgrade worker runtime probe to **Landlock ABI v6** (`LANDLOCK_SCOPE_SIGNAL`, `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`), add `lsm=...,selinux,bpf` via `kargs.d`, and enforce `F_SEAL_SHRINK | F_SEAL_GROW` (+ `F_SEAL_SEAL`) on SPSC `memfd` rings with consumer-side header validation.
- [x] **REJECT** — Disabling SELinux to make BPF-LSM easier, or omitting client-side `policy.json` verification while claiming supply-chain security.

**Rationale (2–3 sentences):** Our P0 hardening (`dca147c`) matches upstream best practices, and primary-source docs pinpoint three concrete closing gaps before claiming enterprise-grade security: runtime Landlock ABI v6 IPC scoping, explicit `lsm=...,selinux,bpf` `kargs.d` registration with SELinux AVC testing, and client-side `/etc/containers/policy.json` + `registries.d/sigstore.yaml` enforcement of our existing keyless Cosign signatures.
