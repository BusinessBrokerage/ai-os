<!-- STATIC_CACHE_PREFIX_START -->
# AI-OS Audit Protocol (Shared Static Prefix)

## Role & Tier-0 Sieve
- Assume formatting, syntax, Clippy, Ruff, ShellCheck, CodeQL, and DeepSource already passed.
- Report **ONLY** real logic bugs, boot/race/lockout hazards, security flaws, contract mismatches, or plan contradictions.
- Do **NOT** report `ghost` (unimplemented roadmap) features as bugs: Phase 3 `kernel-ai/` eBPF-LSM, Creator Catalog Engine, Hyprland/Quickshell `dnf5` packaging, `ai-voice.service`, and legacy `bootc-image-builder --type iso` are intentionally absent.
- Product B (`studio/` `:3000`, `tools/`) is never packaged inside `os/Containerfile`; `tools/ai_forge/webapp.py` (`:8795`) is `leftover`.

## Hard Invariants
PRIMARY_HARDWARE: Intel i7-11800H (8C/16T, AVX2/FMA/F16C portable build) | NVIDIA RTX 3060 Laptop (6,144 MB GDDR6, sm_86, nvidia-open) | 16 GB DDR4-3200 | NVMe
SECONDARY_TOPOLOGY: UNIFIED_MEM APUs (GPU cap <= 45% usable RAM after UMA carve-out)
TIER_0_SAFE_FLOOR: RAM < 8,192 MB OR physical_cores < 4 -> autonomous AI daemons suspended
- KERNEL: Stock ublue-os/bazzite-nvidia-open kernel ONLY in v3.0 production (sched_ext scx_lavd, MGLRU, Landlock, SELinux, composefs). DO NOT introduce cache_ext (v6.6.8 fork) or out-of-tree gpu_ext patches into production.
- VRAM_CAP_INTERNAL_DISPLAY_MB: 5300 (6 GB dGPU)
- VRAM_CAP_EXTERNAL_DISPLAY_MB: 4800 (6 GB dGPU when HDMI/DP scanout attached to dGPU)
- RAM_CEILING_16GB_HOST_MB: 13500 (desktop + AI combined peak)
- GAMING_VRAM_YIELD: POST http://127.0.0.1:8080/models/unload (500ms timeout -> systemctl stop ai-gpu-router.service). Verify 0 MB AI VRAM. NEVER claim 312us VRAM eviction.
- D3COLD_RULE: d3cold_eligible = (!on_ac_power) && (!external_dgpu_display_connected). External monitors wired to dGPU prevent D3cold.
- CPU_AFFINITY: Always parse /sys/devices/system/cpu/cpu*/topology/core_cpus_list dynamically. NEVER hardcode 0,2,4,6 or 8,10 (Tiger Lake often splits SMT siblings as 0,8 / 1,9).
- TAINT_SECURITY: Deterministic privilege drop in ai-osd-core IntentGate. Any TAINTED_EXTERNAL input in context forces RequireHumanApproval on all mutating/privileged intents.
- INTENT_ABI: Strict allowlisted verbs + alphanumeric/safe target validation only. NO raw shell command passthrough from LLMs.
- CIRCUIT_BREAKER: 3 consecutive failures lock autonomous execution until human reset.
- MUTABLE_STATE_ROOT: /var/lib/ai-os/{models,skills,memory} (NEVER /opt/ai-os/ on immutable bootc root).
- EVIDENCE_RULE: Deterministic local runs/logs are NOT Linux/VM/bare-metal proof. Mark Linux kernel/VM/boot items BLOCKED and human approvals AWAITING_HUMAN; never fabricate receipts.
- PRODUCT_SURFACES: studio/ (:3000) is the sole dashboard; tools/ai_forge/webapp.py (:8795) is legacy headless API porcelain and is never packaged in os/Containerfile. tools/studio_mcp.py defaults to Studio :3000 with strict loopback allowlist (:3000/:8795).
- RPC_FRAMING: ai-osd uses newline-delimited JSON-RPC over /run/ai-os/ai-osd.sock; do not silently switch to Varlink NUL-terminated framing; preserve SDK compatibility and frame regression tests.
- SIGNING: Keep keyless OIDC Cosign in ci-bootc.yml; never commit cosign.key or use unencrypted long-lived signing keys or unsigned initial production rebases. Pin known-good deployments; promotion/rollback requires named human approval.

## Strict Output Contract (<= 800 output tokens; zero prose essays)
Emit **one JSON object per line (JSONL)** for each finding using exact real 1-based line numbers shown before `|`:
```jsonl
{"shard":"01","severity":"P0","file":"relative/path.rs","line":42,"title":"short bug title","proof":"exact mechanism citing line","minimal_diff":"concrete fix","hits":["other/file"]}
```
If zero real defects exist in this shard, emit exactly: `NO_FINDINGS`
<!-- STATIC_CACHE_PREFIX_END -->

# 00 Master Architecture Skeleton (`feat/agent-audit-icm` @ `88c1fbc`)

## Recent Verified Lessons (Do Not Repeat / Verify Fixes Hold)
- **L037** (P0): is_scoped_path allowed /var/lib/aios instead of canonical /var/lib/ai-os -> Reconcile is_scoped_path to canonical /var/home and /var/lib/ai-os only, rejecting /var/lib/aios and prefix-confusion paths
- **L038** (P0): 20-ai-os-kargs.toml lsm= omitted landlock -> Set lsm=lockdown,yama,landlock,integrity,selinux,bpf, add check_landlock in ai-os-boot-verify.sh, and assert in tests
- **L039** (P0): ai-os-airgap.service cgroup v2 race and non-idempotent nft load -> Add Wants=ai-core.slice, After=ai-core.slice, idempotent flush table in ai-os-airgap.nft, and nft checks in smoke-linux.sh
- **L040** (P0): llama.cpp missing GGML_CUDA_FA_ALL_QUANTS=ON and 10 GB GHA cache eviction -> Add -DGGML_CUDA_FA_ALL_QUANTS=ON, decouple os/Containerfile.llama + build-llama-artifact.yml, switch to GHCR :buildcache, and use PR --target verify
- **L041** (P1): Hardcoded AllowedCPUs=1-6,9-15 in os/systemd/ai-core.slice -> Remove static AllowedCPUs= and emit runtime /run/systemd/system/ai-core.slice.d/10-topology.conf from ai-hw-probe
- **L042** (P1): tools/studio_mcp.py targeted legacy Forge :8795 instead of Studio :3000 -> Default resolve_studio_url() to http://127.0.0.1:3000 with strict loopback/port allowlist (3000/8795) and loopback HTTP tests
- **L043** (P1): Hardcoded GGML_AVX512=ON and deprecated GGML_CUDA_FA_ALL_QUANTS=ON -> Keep GGML_STATIC=ON with portable GGML_AVX2/FMA/F16C and targeted GGML_CUDA_FA_QUANTS preset matrix
- **L044** (P1): ai-os-first-boot.sh quoted heredoc/perms and build-iso.yml iso crash -> Evaluate timestamp before printf, align fallback hardware.json schema, enforce 0700/0750/0755 modes, add systemd-tmpfiles-setup ordering, and add qcow2 + mkdir -p output/image
- **L045** (P1): Ampere 256 MiB BAR1 lockup risk and unverified hybrid cache-reuse -> Add pure-std parse_nvidia_smi_bar1_mb(), bar1_total_mb/bar1_warning in hardware.json + stderr warning, and require Stage 0 turn-2 prompt-eval telemetry
- **L046** (P0): build-iso.yml SSH/sudo lockout and legacy iso bazzite-45 repo failure -> Enable sshd gated by ConditionPathExists=/etc/ai-os/ssh-enabled with key-only drop-in, provision marker + sudoers.d in build-iso.yml, and restrict choices to qcow2/raw
- **L047** (P0): ai-os-first-boot 226/NAMESPACE and ai-hw-probe udev/hotplug race -> Use StateDirectory/RuntimeDirectoryPreserve, add /run/ai-os to tmpfiles.d, order after systemd-udev-settle, and split ai-hw-probe-refresh.service
- **L048** (P1): Unapplied ai-core.slice AllowedCPUs, core-0 conflict, Greenboot double-run and /tmp lint warning -> Call systemctl set-property --runtime, skip core 0 in compute_profile, clamp <6GB VRAM, drop /etc/greenboot symlink, remove ldd tmp file, expand systemd-analyze verify, and guard build-llama-artifact refs

## Containerfile Stages & Gates
- L6: `FROM docker.io/library/rust:1.100.1-slim-trixie AS rust-builder`
- L19: `FROM docker.io/nvidia/cuda:12.8.0-devel-ubuntu24.04 AS llama-builder`
- L43: `FROM ghcr.io/ublue-os/bazzite-nvidia-open:stable AS os-final`
- L118: `RUN systemctl enable greenboot-healthcheck.service ai-os-airgap.service ai-hw-probe.service ai-osd.service ai-cpu-router.service ai-gpu-router.service ai-os-fir`
- L128: `RUN bootc container lint`
- L131: `FROM os-final AS verify`

## Systemd Unit Ordering Graph
- `os/systemd/ai-core.slice`: Before=slices.target
- `os/systemd/ai-cpu-router.service`: After=ai-hw-probe.service; Requires=ai-hw-probe.service; Slice=ai-core.slice; ExecStart=/usr/bin/llama-server --host 127.0.0.1 --port 8081 --models-max 3 --models-preset /run/ai-os/cpu_preset.ini --spec-type ngram-simple --spec-draft-n-max 2 --cache-reuse 256 -ctk q8_0 -ctv q8_0
- `os/systemd/ai-gpu-router.service`: After=graphical.target ai-hw-probe.service; Requires=ai-hw-probe.service; Slice=ai-core.slice; ExecStart=/usr/bin/llama-server --host 127.0.0.1 --port 8080 --models-max 1 --slot-save-path /var/lib/ai-os/kv-cache --models-preset /run/ai-os/gpu_preset.ini --cache-reuse 512 -b 512 -ub 512
- `os/systemd/ai-hw-probe-refresh.service`: After=local-fs.target systemd-udevd.service; ExecStart=/usr/bin/ai-hw-probe --out-dir /run/ai-os
- `os/systemd/ai-hw-probe.service`: Wants=systemd-udev-settle.service; After=local-fs.target systemd-udev-settle.service; Before=ai-osd.service ai-cpu-router.service ai-gpu-router.service ai-os-first-boot.service; ExecStart=/usr/bin/ai-hw-probe --out-dir /run/ai-os
- `os/systemd/ai-os-airgap.service`: Wants=ai-core.slice; After=ai-core.slice; Before=ai-osd.service ai-cpu-router.service ai-gpu-router.service ai-os-thermal-guard.service ai-os-ghostpill.service; ConditionPathExists=/etc/nftables/ai-os-airgap.nft; ExecStart=/usr/sbin/nft -f /etc/nftables/ai-os-airgap.nft
- `os/systemd/ai-os-first-boot.service`: Wants=systemd-tmpfiles-setup.service; After=ai-hw-probe.service systemd-sysusers.service systemd-tmpfiles-setup.service; Before=ai-osd.service ai-cpu-router.service ai-gpu-router.service; ConditionPathExists=!/var/lib/ai-os/.first-boot-complete; ExecStart=/usr/bin/ai-os-first-boot
- `os/systemd/ai-os-ghostpill.service`: After=ai-osd.service; Slice=ai-core.slice; ExecStart=/usr/bin/ai-os-ghostpill
- `os/systemd/ai-os-thermal-guard.service`: After=local-fs.target ai-core.slice; ConditionPathExists=/usr/bin/ai-os-thermal-guard; ExecStart=/usr/bin/ai-os-thermal-guard; Slice=ai-core.slice
- `os/systemd/ai-os-thermal-guard.timer`: 
- `os/systemd/ai-osd.service`: After=ai-hw-probe.service; Wants=ai-hw-probe.service; Slice=ai-core.slice; ExecStart=/usr/bin/ai-osd --serve --socket /run/ai-os/ai-osd.sock
- `os/systemd/ai-voice.service`: After=ai-hw-probe.service pipewire.service; Wants=ai-hw-probe.service; Slice=ai-core.slice; ExecStart=/usr/bin/ai-voice --host 127.0.0.1 --port 8083

## GitHub Workflows Map
- `.github/workflows/build-iso.yml`: jobs=[build-iso]
- `.github/workflows/build-llama-artifact.yml`: jobs=[build-llama]
- `.github/workflows/ci-bootc.yml`: jobs=[test-engine, test-windows, verify-bootc, build-bootc, smoke-test-linux]
- `.github/workflows/code-quality.yml`: jobs=[static-linters, codeql-security]

## Rust Public Symbol & RPC Skeleton
- `crates/ai-hw-probe/src/main.rs`: parse_nvidia_smi_bar1_mb@247, parse_nvidia_smi_total_mb@293
- `crates/ai-osd-core/src/a2ui_protocol.rs`: AllowedCallers@7, CallerKind@19, PeerAttestation@26, is_valid_human_gesture@34, verify_invocation@40, verify_invocation_attested@58, SurfaceState@87, create_surface@92, update_data_model@100, resolve_binding@117, delete_surface@121
- `crates/ai-osd-core/src/hardware.rs`: MemoryTopology@7, as_str@17, HardwareProfile@28, HardwareProbeInput@48, parse_core_cpus_list@64, parse_smt_sibling_cpus@104, compute_profile@149, render_gpu_preset_ini@262, estimate_preset_vram_mb@361, validate_preset_vram@388, render_cpu_preset_ini@422, render_cpu_affinity_dropin@457, render_voice_affinity_dropin@463, compute_slice_allowed_cpus@470, render_slice_topology_dropin@514, render_hardware_json@527, PsiMemoryReading@562, MemoryPressureAction@569
- `crates/ai-osd-core/src/intent.rs`: TrustLevel@7, as_str@17, IntentVerb@29, parse@48, as_str@67, is_mutating@85, always_requires_hitl@93, IntentRequest@103, cache_key@109, IntentDecision@116, as_str@132, is_sensitive_path@145, is_safe_target@165, is_allowed_service@185, is_allowed_container@220, CANONICAL_STATE_ROOT@233, CANONICAL_HOME_ROOT@235, is_scoped_path@240 | rpc=upgrade_bootc
- `crates/ai-osd-core/src/locomotion.rs`: SHYNESS_WPM_THRESHOLD@4, Spring2D@7, new@16, step@27, choose_target_with_shyness@40
- `crates/ai-osd-core/src/logic_engine.rs`: HudMode@2, HudInputs@12, HudDecision@21, arbitrate_hud@29
- `crates/ai-osd-core/src/memory.rs`: MemoryKind@9, MemoryEntry@19, reciprocal_rank_fusion@35, retention_score@55, HYPOTHESIS_PRUNE_THRESHOLD@64, should_prune_hypothesis@75, consolidate_entries@93
- `crates/ai-osd-core/src/protocol.rs`: DEFAULT_SOCKET_PATH@4, RpcMethod@8, as_str@26, parse@47, RequestPriority@62, should_preempt@70, as_priority_level@74, RpcRequest@85, format_request_json@92, write_response_json@113, format_response_json@126, TaintDetail@134, QuboMetrics@141, A2UiScene@149, HudStateResponse@156, SCHEMA_VERSION@170, to_json@172, parse_response_ok@227
- `crates/ai-osd-core/src/quantum_ising.rs`: Qubo@11, new@18, set@22, evaluate@30, QuboResult@45, solve_qubo_bifurcation@56
- `crates/ai-osd-core/src/sandbox.rs`: UNSUPPORTED_PLATFORM_ERROR@10, WorkerSandboxSpec@14, validate_sandbox_spec@21, confine_ephemeral_worker@45, confine_ephemeral_worker@150
- `crates/ai-osd-core/src/scene.rs`: SceneStreamParser@5, new@13, push_chunk@18
- `crates/ai-osd-core/src/security.rs`: TAINT_CLEAN@6, TAINT_EXTERNAL@7, TAINT_SECRET_READ@8, TAINT_LETHAL_TRIFECTA@9, IntentVerdict@12, SocketDomain@19, CgroupTaintTable@27, new@32, taint@36, get@43, clear@48, evaluate_socket_connect@55, gate_mutating_intent@69
- `crates/ai-osd-core/src/subagent.rs`: Taint@13, fn@16, fn@17, merge@19, is_tainted@20, ModelKvPolicy@25, BlackboardState@32, new@38, insert_trusted@41, insert_untrusted@46, get@51, merge_child_result@62, authorize_child_a2ui@78, record_taint_event@93, taint_count@97
- `crates/ai-osd-core/src/varlink_events.rs`: HudVarlinkEvent@4, to_json@44
- `crates/ai-osd-pilot/src/lib.rs`: Rect@4, center@12, A11yNode@18, PilotTier@28, PilotActionPlan@34, parse_hyprland_window_origin@54, resolve_screen_coordinates@71, requires_human_approval@76, plan_gui_action@94
- `crates/ai-osd/src/btrfs_snapshot.rs`: SNAPSHOT_ROOT@5, SnapshotRecord@8, validate_snapshot_destination@16, create_atomic_snapshot@24, create_atomic_snapshot@85
- `crates/ai-osd/src/compiler_reflex.rs`: CompilerDiagnostic@4, GhostPillVerifiedEvent@12, parse_cargo_json_errors@20
- `crates/ai-osd/src/main.rs`: HudStateSnapshot@60, invalidate_hud_cache@138, handle_rpc_line_with_context@1574, handle_rpc_line@1613
- `crates/ai-osd/src/peer_auth.rs`: ALLOWED_UIDS_ENV@7, PeerCredentials@11, PeerIdentity@19, PeerPolicy@29, for_daemon@36, strict_uids@48, authorize@57, delegates_extra_uid@68, parse_allowed_uids_env_and_args@98, classify_cgroup_content@152, current_euid@196, query_peer_credentials@202, SOL_SOCKET@245, SO_PEERCRED@246, RawUcred@249, getsockopt@256, geteuid@263, current_euid@277
- `crates/ai-osd/src/taint.rs`: RUNTIME_TAINT_FILE@18, CallerContext@22, from_peer@29, local_stdio@37, EffectiveTaint@47, to_trust_levels@54, ServerTaintState@69, record_cgroup_taint@77, record_sensitive_access@83, record_untrusted_observation@89, set_trusted_plan@95, blackboard_value@101, blackboard_hash_values@107, server_mask@130, resolve_effective_taint@143, aggregate_taint_mask@165, read_runtime_taint_mask@186
- `crates/ai-osd/src/worker.rs`: WorkerCommand@21, WorkerOutput@73, probe_worker_smt_cpus@81, run_confined_worker_with_bin@153, run_confined_worker@227, run_confined_compiler_reflex@238, exec_confined_worker_cli@389
- `crates/libaios/src/lib.rs`: AiosError@27

# Change-Impact Index

Open the listed cards and run the verification command before editing a subsystem.

| Changed Path Prefix | Open Card(s) | Hits (First-Order) | Does NOT Hit | Verify |
| :--- | :--- | :--- | :--- | :--- |
| `tools/ai_forge/layers.py` | [bootc-image.md](../objects/boot/bootc-image.md) | `os/Containerfile` (regenerate via `validate.py --render`), `test_layers.py`, `test_preboot_gates.py`, `test_bench_matrix.py` | `studio/`, `crates/` | `python scripts/validate.py` |
| `os/Containerfile.llama` | [llama-artifact.md](../objects/boot/llama-artifact.md) | `.github/workflows/build-llama-artifact.yml`, `tools/ai_forge/layers.py`, `projects/default/layers.manifest.json`, `os/Containerfile` | `crates/`, `studio/` | `test_layers.py`, `test_preboot_gates.py` |
| `os/scripts/ai-os-first-boot.sh`, `os/systemd/*` | [first-boot-and-greenboot.md](../objects/boot/first-boot-and-greenboot.md) | `os/Containerfile` COPY/verify list, `scripts/smoke-linux.sh`, `os/udev/99-ai-os-hardware.rules` | `studio/`, `benchmarks/` | `bash -n`, `test_preboot_gates.py` |
| `os/ssh/*`, `os/systemd/sshd-ai-os-keyonly.conf`, `.github/workflows/build-iso.yml` | [disk-builder-bib.md](../objects/boot/disk-builder-bib.md) | `tools/ai_forge/layers.py`, `os/Containerfile`, `scripts/smoke-linux.sh` | `crates/`, `studio/` | `test_layers.py`, `test_preboot_gates.py` |
| `crates/ai-osd-core/src/hardware.rs`, `crates/ai-hw-probe/src/main.rs` | [hardware-probe.md](../objects/engine/hardware-probe.md) | `crates/ai-osd/src/main.rs` (`read_hardware_profile`), `crates/ai-ctl/src/main.rs`, `os/scripts/ai-os-first-boot.sh` fallback schema | `os/Containerfile.llama`, `studio/` | `cargo test --workspace --locked` |
| `crates/ai-osd/src/*`, `crates/ai-osd-core/src/{intent,protocol,sandbox}.rs` | [ai-osd-rpc.md](../objects/engine/ai-osd-rpc.md), [confined-worker.md](../objects/engine/confined-worker.md) | `sdk/python/libaios.py`, `scripts/smoke-linux.sh`, `studio/bridge-contract.js` | `os/Containerfile.llama` | `cargo test --workspace --locked` |
| `.github/workflows/{ci-bootc,code-quality}.yml` | [ci-workflows.md](../objects/ci-security/ci-workflows.md) | Cosign regex match with `build-llama-artifact.yml`, GHCR `:buildcache` | `crates/` runtime | `actionlint` (CI) |
| `os/bootc/20-ai-os-kargs.toml`, `os/nftables/ai-os-airgap.nft` | [airgap-and-kargs.md](../objects/ci-security/airgap-and-kargs.md) | `os/scripts/ai-os-boot-verify.sh`, `os/systemd/ai-os-airgap.service`, `scripts/smoke-linux.sh` | `studio/` | `test_preboot_gates.py`, `test_bench_matrix.py` |
| `studio/*.js`, `tools/studio_mcp.py` | [studio-bridge.md](../objects/studio/studio-bridge.md) | `studio/tests/studio.test.mjs`, `tools/ai_forge/tests/test_studio_mcp.py` | `os/Containerfile` (excluded by `.dockerignore`) | `npm --prefix studio run check` |
| `knowledge/lessons.jsonl`, `docs/ERROR_LEDGER.md` | (this index) | `scripts/audit_pack.py` (`00_MASTER_SKELETON.md`), `scripts/local_worker.py` | `os/` runtime | JSONL parse check |

## Branch Diff Stat vs `master`
```text
.coderabbit.yaml                                   |   23 +-
 .containerignore                                   |   10 +
 .deepsource.toml                                   |    9 +-
 .dockerignore                                      |   10 +
 .gitattributes                                     |   14 +
 .githooks/post-push                                |   27 +
 .github/workflows/build-iso.yml                    |  128 +-
 .github/workflows/build-llama-artifact.yml         |   90 +
 .github/workflows/ci-bootc.yml                     |   81 +-
 .github/workflows/ci-candidate.yml                 |   45 -
 .github/workflows/code-quality.yml                 |  102 +
 .gitignore                                         |   69 +-
 .opencode/commands/fix-reviews.md                  |   22 +
 .opencode/commands/ship.md                         |   10 +
 AGENTS.md                                          |    8 +
 Containerfile.overlay                              |    3 +
 Dockerfile.builder                                 |   13 +
 Justfile                                           |    6 +-
 README.md                                          |  133 +-
 benchmarks/bench_matrix.py                         |  341 +-
 benchmarks/models.manifest.json                    |    6 +
 benchmarks/test_bench_matrix.py                    |   61 +-
 commit_msg.txt                                     |    1 -
 crates/ai-ctl/src/main.rs                          |  346 +-
 crates/ai-hw-probe/src/main.rs                     |  371 +-
 crates/ai-osd-core/src/hardware.rs                 |  305 +-
 crates/ai-osd-core/src/intent.rs                   |  174 +-
 crates/ai-osd-core/src/lib.rs                      |    2 +
 crates/ai-osd-core/src/protocol.rs                 |  244 +
 crates/ai-osd-core/src/quantum_ising.rs            |  136 +
 crates/ai-osd-core/src/sandbox.rs                  |  157 +-
 crates/ai-osd-core/src/subagent.rs                 |  169 +
 crates/ai-osd/src/main.rs         
```
