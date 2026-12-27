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

# Delta Review Pack (`master...HEAD`)
- **Changed files (164):** `.coderabbit.yaml`, `.containerignore`, `.deepsource.toml`, `.dockerignore`, `.gitattributes`, `.githooks/post-push`, `.github/workflows/build-iso.yml`, `.github/workflows/build-llama-artifact.yml`, `.github/workflows/ci-bootc.yml`, `.github/workflows/ci-candidate.yml`, `.github/workflows/code-quality.yml`, `.gitignore`, `.opencode/commands/fix-reviews.md`, `.opencode/commands/ship.md`, `AGENTS.md`, `Containerfile.overlay`, `Dockerfile.builder`, `Justfile`, `README.md`, `benchmarks/bench_matrix.py`, `benchmarks/models.manifest.json`, `benchmarks/test_bench_matrix.py`, `commit_msg.txt`, `crates/ai-ctl/src/main.rs`, `crates/ai-hw-probe/src/main.rs`, `crates/ai-osd-core/src/hardware.rs`, `crates/ai-osd-core/src/intent.rs`, `crates/ai-osd-core/src/lib.rs`, `crates/ai-osd-core/src/protocol.rs`, `crates/ai-osd-core/src/quantum_ising.rs`, `crates/ai-osd-core/src/sandbox.rs`, `crates/ai-osd-core/src/subagent.rs`, `crates/ai-osd/src/main.rs`, `crates/ai-osd/src/peer_auth.rs`, `crates/ai-osd/src/taint.rs`, `crates/ai-osd/src/worker.rs`, `crates/ai-osd/tests/confined_worker.rs`, `docs/ARCHITECTURE.md`, `docs/ARCHITECTURE_SEPARATION.md`, `docs/ERROR_LEDGER.md`

## Impacted Change-Impact Rows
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

## Unified Diff
```diff
diff --git a/.coderabbit.yaml b/.coderabbit.yaml
index 99dd62a..66d9361 100644
--- a/.coderabbit.yaml
+++ b/.coderabbit.yaml
@@ -1,5 +1,6 @@
 # yaml-language-server: $schema=https://coderabbit.ai/integrations/schema.v2.json
 language: "en-US"
+early_access: false
 reviews:
   profile: "assertive"
   request_changes_workflow: false
@@ -11,16 +12,30 @@ reviews:
     enabled: true
     auto_incremental_review: true
     drafts: false
+    base_branches:
+      - "master"
+      - "main"
+  path_filters:
+    - "!target/**"
+    - "!output/**"
+    - "!iso-evidence/**"
+    - "!studio/node_modules/**"
   path_instructions:
     - path: "crates/**/*.rs"
-      instructions: "Check for compile errors, unsafe blocks, cross-platform cfg(unix)/cfg(windows) issues, unwrap/panic risks, and clippy warnings."
+      instructions: "Check for compile errors, unsafe blocks, cross-platform cfg(unix)/cfg(windows) issues, unwrap/panic risks, and clippy warnings. Enforce pure-std default features in crates/ai-osd-core."
+    - path: "kernel-ai/**"
+      instructions: "Verify zero FP math, zero dynamic heap allocation, bounded loops, CO-RE BPF_CORE_READ, sealed memfd SPSC ABI, and _Static_assert parity."
     - path: "**/*.py"
-      instructions: "Check for import errors, type mismatches, exception handling, and deterministic test coverage."
+      instructions: "Check for import errors, type mismatches, exception handling, Python 3.12+ stdlib compatibility, and deterministic test coverage."
     - path: "os/Containerfile"
-      instructions: "Verify COPY paths exist in the repository, package names are valid, and build steps are ordered for layer caching."
+      instructions: "Verify COPY paths exist in the repository, exclude studio/ and tools/, package names are valid, and changes match tools/ai_forge/layers.py."
     - path: "hud/**/*.qml"
       instructions: "Check QML imports, shader uniform bindings, and process lifecycle safety."
     - path: "scripts/**"
-      instructions: "Check Windows PowerShell and Git Bash compatibility, exit codes, clean checkouts and negative tests for validation failures."
+      instructions: "Check Windows PowerShell 5.1 and Git Bash compatibility, exit codes, clean checkouts, and negative tests."
+    - path: "**/*.sh"
+      instructions: "Enforce strict Unix LF line endings and set -euo pipefail."
     - path: ".github/workflows/**"
       instructions: "Review required checks, trigger coverage, token permissions, and isolation between pull request builds and publishing."
+chat:
+  auto_reply: true
diff --git a/.containerignore b/.containerignore
index b6a4bae..675efac 100644
--- a/.containerignore
+++ b/.containerignore
@@ -45,6 +45,16 @@ tools/ai_forge/state/
 .state/
 *.log
 
+# Product B, documentation and non-OS workspace directories
+docs/
+studio/
+tools/
+knowledge/
+workstation/
+README.md
+AGENTS.md
+llms.txt
+
 # Editor/IDE
 .idea/
 .vscode/
diff --git a/.deepsource.toml b/.deepsource.toml
index b6a0f0b..7a08250 100644
--- a/.deepsource.toml
+++ b/.deepsource.toml
@@ -3,11 +3,15 @@ version = 1
 test_patterns = [
   "**/tests/**",
   "**/*_test.py",
-  "**/test_*.py"
+  "**/test_*.py",
+  "benchmarks/test_*.py"
 ]
 
 exclude_patterns = [
   "target/**",
+  "output/**",
+  "iso-evidence/**",
+  "studio/node_modules/**",
   "**/__pycache__/**",
   "**/*.qsb"
 ]
@@ -21,6 +25,8 @@ name = "python"
 enabled = true
   [analyzers.meta]
   runtime_version = "3.x.x"
+  max_line_length = 120
+  skip_doc_coverage = ["module", "magic", "class", "nonpublic"]
 
 [[analyzers]]
 name = "shell"
@@ -31,6 +37,7 @@ name = "docker"
 enabled = true
   [analyzers.meta]
   dockerfile_paths = ["os/Containerfile"]
+  trusted_registries = ["ghcr.io", "docker.io", "quay.io"]
 
 [[analyzers]]
 name = "javascript"
diff --git a/.dockerignore b/.dockerignore
index b6a4bae..675efac 100644
--- a/.dockerignore
+++ b/.dockerignore
@@ -45,6 +45,16 @@ tools/ai_forge/state/
 .state/
 *.log
 
+# Product B, documentation and non-OS workspace directories
+docs/
+studio/
+tools/
+knowledge/
+workstation/
+README.md
+AGENTS.md
+llms.txt
+
 # Editor/IDE
 .idea/
 .vscode/
diff --git a/.gitattributes b/.gitattributes
index 1d2b882..98f701b 100644
--- a/.gitattributes
+++ b/.gitattributes
@@ -9,11 +9,25 @@
 *.rs text eol=lf
 *.py text eol=lf
 *.sh text eol=lf
+*.ps1 text eol=lf
 *.toml text eol=lf
 *.yaml text eol=lf
 *.yml text eol=lf
 *.json text eol=lf
+*.jsonl text eol=lf
 *.md text eol=lf
+*.service text eol=lf
+*.timer text eol=lf
+*.slice text eol=lf
+*.nft text eol=lf
+*.conf text eol=lf
+*.rules text eol=lf
+*.qml text eol=lf
+*.frag text eol=lf
+*.js text eol=lf
+*.mjs text eol=lf
+*.css text eol=lf
+*.html text eol=lf
 
 # Binary files - no normalization
 *.png binary
diff --git a/.githooks/post-push b/.githooks/post-push
new file mode 100755
index 0000000..5c3ea28
--- /dev/null
+++ b/.githooks/post-push
@@ -0,0 +1,27 @@
+#!/usr/bin/env bash
+# Launch the zero-token AI-OS review watcher detached after every git push.
+set -u
+
+repo_root="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
+cd "$repo_root" || exit 0
+
+watcher="$repo_root/scripts/watch-reviews.ps1"
+[ -f "$watcher" ] || exit 0
+
+if command -v powershell.exe >/dev/null 2>&1; then
+  ps_exe="$(command -v powershell.exe)"
+elif [ -x "/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe" ]; then
+  ps_exe="/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
+else
+  exit 0
+fi
+
+if command -v cygpath >/dev/null 2>&1; then
+  watcher_win="$(cygpath -w "$watcher")"
+else
+  watcher_win="$watcher"
+fi
+
+nohup "$ps_exe" -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "$watcher_win" -SingleShot </dev/null >/dev/null 2>&1 &
+disown 2>/dev/null || true
+exit 0
diff --git a/.github/workflows/build-iso.yml b/.github/workflows/build-iso.yml
index a40cc84..c4051b9 100644
--- a/.github/workflows/build-iso.yml
+++ b/.github/workflows/build-iso.yml
@@ -8,9 +8,21 @@ on:
         required: false
         default: "canary"
         type: string
+      artifact_type:
+        description: "bootc-image-builder target type (qcow2 for QEMU WHPX VM, raw for USB SSD; legacy Bazzite ISO unsupported upstream)"
+        required: false
+        default: "qcow2"
+        type: choice
+        options:
+          - qcow2
+          - raw
+      ssh_pubkey:
+        description: "SSH public key for key-only wheel access (required for qcow2/raw images)"
+        required: true
+        type: string
 
 concurrency:
-  group: ${{ github.workflow }}-${{ inputs.image_tag || 'canary' }}
+  group: ${{ github.workflow }}-${{ inputs.image_tag || 'canary' }}-${{ inputs.artifact_type || 'qcow2' }}
   cancel-in-progress: true
 
 jobs:
@@ -22,7 +34,9 @@ jobs:
       packages: read
     steps:
       - name: Checkout repository
-        uses: actions/checkout@v4
+        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
+        with:
+          persist-credentials: false
 
       - name: Free GitHub runner disk space
         run: |
@@ -54,39 +68,111 @@ jobs:
           sudo podman pull "${{ steps.vars.outputs.image }}"
 
       - name: Build direct-boot USB disk image with bootc-image-builder
+        env:
+          ARTIFACT_TYPE: ${{ inputs.artifact_type }}
+          SSH_PUBKEY: ${{ inputs.ssh_pubkey }}
         run: |
           mkdir -p output
-          sudo podman run \
+          cat > bib-containers.conf <<'EOF'
+          [engine]
+          cgroup_manager = "cgroupfs"
+          [containers]
+          cgroups = "disabled"
+          EOF
+          python3 - <<'PY'
+          import json, os, pathlib
+          art = os.environ["ARTIFACT_TYPE"].strip()
+          key = os.environ["SSH_PUBKEY"].strip()
+          if art not in ("raw", "qcow2"):
+              raise SystemExit(f"unsupported artifact_type: {art!r} (expected raw or qcow2)")
+          if not key:
+              raise SystemExit(f"{art} images require ssh_pubkey input (hardcoded plaintext passwords are forbidden)")
+          cfg = pathlib.Path("/tmp/bib-config.toml")
+          if "\n" in key or "\r" in key or not key.startswith(("ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-")):
+              raise SystemExit("invalid ssh_pubkey format")
+          cfg.write_text(
+              "\n".join([
+                  "[[customizations.user]]",
+                  'name = "ai-os"',
+                  f"key = {json.dumps(key)}",
+                  'groups = ["wheel"]',
+                  "",
+                  "[[customizations.directories]]",
+                  'path = "/etc/ai-os"',
+                  'mode = "0755"',
+                  "",
+                  "[[customizations.files]]",
+                  'path = "/etc/ai-os/ssh-enabled"',
+                  'mode = "0644"',
+                  'data = "enabled-by-build-iso-key-only\\n"',
+                  "",
+                  "[[customizations.files]]",
+                  'path = "/etc/sudoers.d/ai-os-wheel"',
+                  'mode = "0440"',
+                  'data = "ai-os ALL=(ALL) NOPASSWD: ALL\\n"',
+                  "",
+              ]),
+              encoding="utf-8",
+          )
+          PY
+          sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 || true
+          sudo apt-get update -qq && sudo apt-get install -y -qq apparmor-utils >/dev/null 2>&1 || true
+          for p in /etc/apparmor.d/*bwrap*; do
+            [ -f "$p" ] && sudo aa-complain "$p" 2>/dev/null || true
+            [ -f "$p" ] && sudo apparmor_parser -R "$p" 2>/dev/null || true
+          done
+          sudo docker run \
             --rm \
+            --cgroupns=host \
             --privileged \
-            --pull=newer \
             --security-opt apparmor=unconfined \
-            --security-opt label=type:unconfined_t \
+            --security-opt seccomp=unconfined \
+            --security-opt label=disable \
             -v "${PWD}/output:/output" \
+            -v "${PWD}/bib-containers.conf:/etc/containers/containers.conf:ro" \
+            -v /tmp/bib-config.toml:/config.toml:ro \
             -v /var/lib/containers/storage:/var/lib/containers/storage \
             quay.io/centos-bootc/bootc-image-builder:latest \
-            --type raw \
+            --config /config.toml \
+            --type "${ARTIFACT_TYPE}" \
             --rootfs btrfs \
             "${{ steps.vars.outputs.image }}"
-          ls -lh output/image/
+          mkdir -p output/image
+          find output -maxdepth 2 -ls
 
-      - name: Compress raw image (.raw.xz) and write SHA256 checksum
+      - name: Compress artifact and write SHA256 checksum
         id: pkg
         run: |
-          RAW_NAME="ai-os-${{ steps.vars.outputs.tag }}.raw"
-          XZ_NAME="${RAW_NAME}.xz"
-          mv output/image/disk.raw "output/image/${RAW_NAME}"
-          xz -T0 -3 "output/image/${RAW_NAME}"
-          (cd output/image && sha256sum "${XZ_NAME}" > "${XZ_NAME}.sha256")
-          SIZE_BYTES="$(stat -c%s "output/image/${XZ_NAME}")"
-          echo "img_name=${XZ_NAME}" >> "$GITHUB_OUTPUT"
-          echo "size_bytes=${SIZE_BYTES}" >> "$GITHUB_OUTPUT"
-          ls -lh "output/image/${XZ_NAME}" "output/image/${XZ_NAME}.sha256"
+          ARTIFACT_TYPE="${{ inputs.artifact_type }}"
+          TAG="${{ steps.vars.outputs.tag }}"
+          sudo chown -R "$(id -un):$(id -gn)" output
+          mkdir -p output/image
+          if [[ "${ARTIFACT_TYPE}" == "qcow2" ]]; then
+            QCOW2_NAME="ai-os-${TAG}.qcow2"
+            XZ_NAME="${QCOW2_NAME}.xz"
+            mv output/qcow2/disk.qcow2 "output/image/${QCOW2_NAME}"
+            xz -T0 -3 "output/image/${QCOW2_NAME}"
+            (cd output/image && sha256sum "${XZ_NAME}" > "${XZ_NAME}.sha256")
+            SIZE_BYTES="$(stat -c%s "output/image/${XZ_NAME}")"
+            echo "img_name=${XZ_NAME}" >> "$GITHUB_OUTPUT"
+            echo "size_bytes=${SIZE_BYTES}" >> "$GITHUB_OUTPUT"
+            ls -lh "output/image/${XZ_NAME}" "output/image/${XZ_NAME}.sha256"
+          else
+            RAW_NAME="ai-os-${TAG}.raw"
+            XZ_NAME="${RAW_NAME}.xz"
+            mv output/image/disk.raw "output/image/${RAW_NAME}"
+            xz -T0 -3 "output/image/${RAW_NAME}"
+            (cd output/image && sha256sum "${XZ_NAME}" > "${XZ_NAME}.sha256")
+            SIZE_BYTES="$(stat -c%s "output/image/${XZ_NAME}")"
+            echo "img_name=${XZ_NAME}" >> "$GITHUB_OUTPUT"
+            echo "size_bytes=${SIZE_BYTES}" >> "$GITHUB_OUTPUT"
+            ls -lh "output/image/${XZ_NAME}" "output/image/${XZ_NAME}.sha256"
+          fi
 
-      - name: Upload USB image as GitHub Actions artifact
-        uses: actions/upload-artifact@v4
+      - name: Upload disk image as GitHub Actions artifact
+        uses: actions/upload-artifact@330a01c490aca151604b8cf639adc76d48f6c5d4 # v5
         with:
-          name: ai-os-${{ steps.vars.outputs.tag }}-usb-image
+          name: ai-os-${{ steps.vars.outputs.tag }}-${{ inputs.artifact_type || 'qcow2' }}-image
           path: |
             output/image/${{ steps.pkg.outputs.img_name }}
             output/image/${{ steps.pkg.outputs.img_name }}.sha256
@@ -97,7 +183,7 @@ jobs:
         env:
           GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
         run: |
-          TAG_REL="${{ steps.vars.outputs.tag }}-usb"
+          TAG_REL="${{ steps.vars.outputs.tag }}-${{ inputs.artifact_type || 'qcow2' }}"
           gh release create "${TAG_REL}" \
             "output/image/${{ steps.pkg.outputs.img_name }}" \
             "output/image/${{ steps.pkg.outputs.img_name }}.sha256" \
diff --git a/.github/workflows/build-llama-artifact.yml b/.github/workflows/build-llama-artifact.yml
new file mode 100644
index 0000000..57c4ebf
--- /dev/null
+++ b/.github/workflows/build-llama-artifact.yml
@@ -0,0 +1,90 @@
+name: Build & Sign Prebuilt llama.cpp CUDA Artifact
+
+on:
+  push:
+    branches: [main, master]
+    paths:
+      - "os/Containerfile.llama"
+      - "projects/default/layers.manifest.json"
+      - ".github/workflows/build-llama-artifact.yml"
+  workflow_dispatch:
+    inputs:
+      cuda_arch:
+        description: "CUDA architecture (e.g. 86 for RTX 3060, 86;89 for Ampere+Ada)"
+        required: false
+        default: "86"
+        type: string
+
+permissions:
+  contents: read
+
+concurrency:
+  group: ${{ github.workflow }}-${{ github.ref }}-${{ inputs.cuda_arch || '86' }}
+  cancel-in-progress: true
+
+jobs:
+  build-llama:
+    name: Build & Sign llama.cpp CUDA Artifact
+    if: github.ref == 'refs/heads/main' || github.ref == 'refs/heads/master' || startsWith(github.ref, 'refs/tags/v')
+    runs-on: ubuntu-latest
+    timeout-minutes: 60
+    permissions:
+      contents: read
+      packages: write
+      id-token: write
+    steps:
+      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
+        with:
+          persist-credentials: false
+      - name: Reclaim runner space
+        run: |
+          sudo rm -rf /usr/share/dotnet /usr/local/lib/android /opt/ghc
+          df -h
+      - name: Resolve pinned LLAMA_CPP_REF and image tags
+        id: meta
+        env:
+          INPUT_ARCH: ${{ inputs.cuda_arch || '86' }}
+        run: |
+          python3 - <<'PY'
+          import json, os, pathlib, re
+          manifest = json.loads(pathlib.Path("projects/default/layers.manifest.json").read_text(encoding="utf-8"))
+          layer = next(l for l in manifest["layers"] if l["id"] == "inference-llamacpp")
+          ref = layer["ref"].strip()
+          if not re.fullmatch(r"[0-9a-f]{40}", ref):
+              raise SystemExit(f"inference-llamacpp ref must be 40-char hex SHA, got: {ref!r}")
+          arch = os.environ["INPUT_ARCH"].strip()
+          if not re.fullmatch(r"[0-9]+(;[0-9]+)*", arch):
+              raise SystemExit(f"invalid cuda_arch: {arch!r}")
+          arch_slug = arch.replace(";", "_")
+          repo_lower = os.environ["GITHUB_REPOSITORY"].lower()
+          image = f"ghcr.io/{repo_lower}-llama"
+          tag = f"{ref[:12]}-sm{arch_slug}"
+          with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
+              out.write(f"ref={ref}\n")
+              out.write(f"cuda_arch={arch}\n")
+              out.write(f"image={image}\n")
+              out.write(f"tag={tag}\n")
+          PY
+      - uses: docker/setup-buildx-action@f87e5991a6d7451dcb8d9637bfbc97413f497069 # v4.4.1
+      - uses: docker/login-action@8aa5831fb8d48d8f76594c7ddde61ae58019f550 # v4.8.0
+        with:
+          registry: ghcr.io
+          username: ${{ github.actor }}
+          password: ${{ secrets.GITHUB_TOKEN }}
+      - name: Build and push llama.cpp artifact image
+        id: build
+        uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc # v7.4.0
+        with:
+          context: .
+          file: ./os/Containerfile.llama
+          target: artifact
+          push: true
+          tags: ${{ steps.meta.outputs.image }}:${{ steps.meta.outputs.tag }}
+          build-args: |
+            LLAMA_CPP_REF=${{ steps.meta.outputs.ref }}
+            CUDA_ARCH=${{ steps.meta.outputs.cuda_arch }}
+          cache-from: type=registry,ref=${{ steps.meta.outputs.image }}:buildcache
+          cache-to: type=registry,ref=${{ steps.meta.outputs.image }}:buildcache,mode=max
+      - uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4
+      - name: Sign pushed llama.cpp artifact digest (keyless OIDC)
+        run: cosign sign --yes "${{ steps.meta.outputs.image }}@${{ steps.build.outputs.digest }}"
diff --git a/.github/workflows/ci-bootc.yml b/.github/workflows/ci-bootc.yml
index 5bf6e52..454a7cc 100644
--- a/.github/workflows/ci-bootc.yml
+++ b/.github/workflows/ci-bootc.yml
@@ -6,6 +6,7 @@ on:
     tags: ["v*"]
     paths:
       - "os/**"
+      - "Dockerfile.builder"
       - "crates/**"
       - "Cargo.*"
       - "benchmarks/**"
@@ -61,6 +62,17 @@ jobs:
             ${{ runner.os }}-cargo-
       - name: Pre-build validation, Rust, Python and pre-boot fixtures
         run: ./scripts/pre-build.sh
+      - name: Check Linux feature build and shell entrypoints
+        run: |
+          cargo check --locked --features ai-osd/linux-baremetal
+          shellcheck scripts/qemu-preflight.sh os/scripts/gaming-vram-yield.sh
+      - name: Verify the base builder toolchain
+        run: docker build --target builder-base - < Dockerfile.builder
+      - name: Check QEMU accelerator startup (no guest OS)
+        run: |
+          sudo apt-get update
+          sudo apt-get install -y --no-install-recommends qemu-system-x86
+          bash scripts/qemu-preflight.sh
       - name: Test Linux feature paths without host enforcement
         run: cargo test --workspace --locked --features ai-osd/linux-baremetal
 
@@ -88,6 +100,9 @@ jobs:
     if: github.event_name == 'pull_request' || (github.event_name == 'workflow_dispatch' && github.ref != 'refs/heads/main' && github.ref != 'refs/heads/master')
     runs-on: ubuntu-latest
     timeout-minutes: 75
+    permissions:
+      contents: read
+      packages: read
     steps:
       - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
         with:
@@ -97,21 +112,41 @@ jobs:
           sudo rm -rf /usr/share/dotnet /usr/local/lib/android /opt/ghc
           df -h
       - uses: docker/setup-buildx-action@f87e5991a6d7451dcb8d9637bfbc97413f497069 # v4.4.1
-      - name: Build for this runner only
+      - uses: docker/login-action@8aa5831fb8d48d8f76594c7ddde61ae58019f550 # v4.8.0
+        with:
+          registry: ghcr.io
+          username: ${{ github.actor }}
+          password: ${{ secrets.GITHUB_TOKEN }}
+      - uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4
+      - name: Compute image metadata & resolve prebuilt llama.cpp artifact
+        id: meta
+        run: |
+          repo="ghcr.io/${GITHUB_REPOSITORY,,}"
+          echo "repo=$repo" >> "$GITHUB_OUTPUT"
+          llama_sha="$(python3 -c 'import json,pathlib; m=json.loads(pathlib.Path("projects/default/layers.manifest.json").read_text()); print(next(l["ref"] for l in m["layers"] if l["id"]=="inference-llamacpp"))')"
+          llama_tag="${repo}-llama:${llama_sha:0:12}-sm86"
+          if digest="$(docker buildx imagetools inspect "$llama_tag" --format '{{.Manifest.Digest}}' 2>/dev/null)" && [[ "$digest" == sha256:* ]]; then
+            pinned="${repo}-llama@${digest}"
+            cosign verify \
+              --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
+              --certificate-identity-regexp "^https://github\\.com/${GITHUB_REPOSITORY}/\\.github/workflows/build-llama-artifact\\.yml@refs/(heads/(main|master)|tags/v)" \
+              "$pinned" >/dev/null
+            echo "Verified signed prebuilt llama.cpp artifact: $pinned"
+            echo "llama_context=llama-builder=docker-image://${pinned}" >> "$GITHUB_OUTPUT"
+          else
+            echo "Prebuilt llama.cpp artifact not yet published at $llama_tag; falling back to inline stage"
+            echo "llama_context=" >> "$GITHUB_OUTPUT"
+          fi
+      - name: Build and verify offline (cacheonly, no PR cache write)
         uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc # v7.4.0
         with:
           context: .
           file: ./os/Containerfile
+          target: verify
           push: false
-          load: true
-          tags: ai-os:validation
-          cache-from: type=gha
-          cache-to: type=gha,mode=max
-      - name: Run live Linux container checks
-        run: |
-          docker run --rm -i --network none --entrypoint /bin/bash \
-            -v "$GITHUB_WORKSPACE/sdk/python/libaios.py:/tmp/libaios.py:ro" \
-            ai-os:validation -s < scripts/smoke-linux.sh
+          outputs: type=cacheonly
+          build-contexts: ${{ steps.meta.outputs.llama_context }}
+          cache-from: type=registry,ref=${{ steps.meta.outputs.repo }}:buildcache
 
   build-bootc:
     name: Build & Sign Immutable bootc OCI Image
@@ -139,7 +174,8 @@ jobs:
           registry: ghcr.io
           username: ${{ github.actor }}
           password: ${{ secrets.GITHUB_TOKEN }}
-      - name: Compute image tags
+      - uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4
+      - name: Compute image tags & resolve prebuilt llama.cpp artifact
         id: tags
         run: |
           image="ghcr.io/${GITHUB_REPOSITORY,,}"
@@ -149,17 +185,32 @@ jobs:
           else
             echo "list=$image:canary" >> "$GITHUB_OUTPUT"
           fi
-      - name: Build and push bootc OCI image with GHA layer cache
+          llama_sha="$(python3 -c 'import json,pathlib; m=json.loads(pathlib.Path("projects/default/layers.manifest.json").read_text()); print(next(l["ref"] for l in m["layers"] if l["id"]=="inference-llamacpp"))')"
+          llama_tag="${image}-llama:${llama_sha:0:12}-sm86"
+          if digest="$(docker buildx imagetools inspect "$llama_tag" --format '{{.Manifest.Digest}}' 2>/dev/null)" && [[ "$digest" == sha256:* ]]; then
+            pinned="${image}-llama@${digest}"
+            cosign verify \
+              --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
+              --certificate-identity-regexp "^https://github\\.com/${GITHUB_REPOSITORY}/\\.github/workflows/build-llama-artifact\\.yml@refs/(heads/(main|master)|tags/v)" \
+              "$pinned" >/dev/null
+            echo "Verified signed prebuilt llama.cpp artifact: $pinned"
+            echo "llama_context=llama-builder=docker-image://${pinned}" >> "$GITHUB_OUTPUT"
+          else
+            echo "Prebuilt llama.cpp artifact not yet published at $llama_tag; falling back to inline stage"
+            echo "llama_context=" >> "$GITHUB_OUTPUT"
+          fi
+      - name: Build and push bootc OCI image with GHCR registry cache
         id: build
         uses: docker/build-push-action@c3c9e263c25

[TRUNCATED diff at 24000 chars of 3562517 total; inspect specific files directly]
```
