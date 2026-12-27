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

# Audit Shard 04: `04_shard_ci_supplychain_plan`
- **Scope:** CI workflows, smoke/validation scripts, builder Dockerfile, roadmap, architecture & ADRs
- **File Count:** 15
- **Rust `#[cfg(test)]` Stripped:** `True` (original 1-based line numbers preserved)

## File Manifest
- `.github/workflows/ci-bootc.yml`
- `.github/workflows/code-quality.yml`
- `Dockerfile.builder`
- `Justfile`
- `docs/ARCHITECTURE.md`
- `docs/ROADMAP.md`
- `docs/adr/001-kernel-and-os-base.md`
- `docs/adr/002-hardware-and-model-matrix.md`
- `docs/adr/003-taint-security-and-sandbox.md`
- `docs/adr/005-enterprise-os-reference-architecture.md`
- `scripts/local-ci.ps1`
- `scripts/local-ci.sh`
- `scripts/pre-build.sh`
- `scripts/smoke-linux.sh`
- `scripts/validate.py`

## Sources
### FILE: `.github/workflows/ci-bootc.yml`
```yml
1|name: AI-OS Zero-Token CI & bootc Build
2|
3|on:
4|  push:
5|    branches: [main, master]
6|    tags: ["v*"]
7|    paths:
8|      - "os/**"
9|      - "Dockerfile.builder"
10|      - "crates/**"
11|      - "Cargo.*"
12|      - "benchmarks/**"
13|      - "tools/ai_forge/**"
14|      - "projects/default/**"
15|      - "hud/**"
16|      - "sdk/**"
17|      - "scripts/**"
18|      - ".githooks/**"
19|      - ".gitattributes"
20|      - ".dockerignore"
21|      - ".containerignore"
22|      - ".coderabbit.yaml"
23|      - ".deepsource.toml"
24|      - ".github/workflows/ci-bootc.yml"
25|  # Required status checks must run even for docs-only pull requests.
26|  pull_request:
27|  schedule:
28|    - cron: "0 4 * * 1"
29|  workflow_dispatch:
30|
31|permissions:
32|  contents: read
33|
34|concurrency:
35|  group: ${{ github.workflow }}-${{ github.ref }}
36|  cancel-in-progress: true
37|
38|jobs:
39|  test-engine:
40|    name: test-engine
41|    runs-on: ubuntu-latest
42|    timeout-minutes: 30
43|    steps:
44|      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
45|        with:
46|          persist-credentials: false
47|      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
48|        with:
49|          python-version: "3.12"
50|      - uses: dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1 # stable
51|        with:
52|          toolchain: stable
53|          components: clippy
54|      - uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
55|        with:
56|          path: |
57|            ~/.cargo/registry
58|            ~/.cargo/git
59|            target
60|          key: ${{ runner.os }}-cargo-${{ hashFiles('**/Cargo.lock') }}
61|          restore-keys: |
62|            ${{ runner.os }}-cargo-
63|      - name: Pre-build validation, Rust, Python and pre-boot fixtures
64|        run: ./scripts/pre-build.sh
65|      - name: Check Linux feature build and shell entrypoints
66|        run: |
67|          cargo check --locked --features ai-osd/linux-baremetal
68|          shellcheck scripts/qemu-preflight.sh os/scripts/gaming-vram-yield.sh
69|      - name: Verify the base builder toolchain
70|        run: docker build --target builder-base - < Dockerfile.builder
71|      - name: Check QEMU accelerator startup (no guest OS)
72|        run: |
73|          sudo apt-get update
74|          sudo apt-get install -y --no-install-recommends qemu-system-x86
75|          bash scripts/qemu-preflight.sh
76|      - name: Test Linux feature paths without host enforcement
77|        run: cargo test --workspace --locked --features ai-osd/linux-baremetal
78|
79|  test-windows:
80|    runs-on: windows-latest
81|    timeout-minutes: 30
82|    steps:
83|      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
84|        with:
85|          persist-credentials: false
86|      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
87|        with:
88|          python-version: "3.12"
89|      - uses: dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1 # stable
90|        with:
91|          toolchain: stable
92|          components: clippy
93|      - name: Windows PowerShell pre-push checks
94|        shell: powershell
95|        run: powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\pre-push.ps1
96|
97|  verify-bootc:
98|    name: Build and smoke-test unpublished bootc image
99|    needs: [test-engine, test-windows]
100|    if: github.event_name == 'pull_request' || (github.event_name == 'workflow_dispatch' && github.ref != 'refs/heads/main' && github.ref != 'refs/heads/master')
101|    runs-on: ubuntu-latest
102|    timeout-minutes: 75
103|    permissions:
104|      contents: read
105|      packages: read
106|    steps:
107|      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
108|        with:
109|          persist-credentials: false
110|      - name: Reclaim runner space
111|        run: |
112|          sudo rm -rf /usr/share/dotnet /usr/local/lib/android /opt/ghc
113|          df -h
114|      - uses: docker/setup-buildx-action@f87e5991a6d7451dcb8d9637bfbc97413f497069 # v4.4.1
115|      - uses: docker/login-action@8aa5831fb8d48d8f76594c7ddde61ae58019f550 # v4.8.0
116|        with:
117|          registry: ghcr.io
118|          username: ${{ github.actor }}
119|          password: ${{ secrets.GITHUB_TOKEN }}
120|      - uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4
121|      - name: Compute image metadata & resolve prebuilt llama.cpp artifact
122|        id: meta
123|        run: |
124|          repo="ghcr.io/${GITHUB_REPOSITORY,,}"
125|          echo "repo=$repo" >> "$GITHUB_OUTPUT"
126|          llama_sha="$(python3 -c 'import json,pathlib; m=json.loads(pathlib.Path("projects/default/layers.manifest.json").read_text()); print(next(l["ref"] for l in m["layers"] if l["id"]=="inference-llamacpp"))')"
127|          llama_tag="${repo}-llama:${llama_sha:0:12}-sm86"
128|          if digest="$(docker buildx imagetools inspect "$llama_tag" --format '{{.Manifest.Digest}}' 2>/dev/null)" && [[ "$digest" == sha256:* ]]; then
129|            pinned="${repo}-llama@${digest}"
130|            cosign verify \
131|              --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
132|              --certificate-identity-regexp "^https://github\\.com/${GITHUB_REPOSITORY}/\\.github/workflows/build-llama-artifact\\.yml@refs/(heads/(main|master)|tags/v)" \
133|              "$pinned" >/dev/null
134|            echo "Verified signed prebuilt llama.cpp artifact: $pinned"
135|            echo "llama_context=llama-builder=docker-image://${pinned}" >> "$GITHUB_OUTPUT"
136|          else
137|            echo "Prebuilt llama.cpp artifact not yet published at $llama_tag; falling back to inline stage"
138|            echo "llama_context=" >> "$GITHUB_OUTPUT"
139|          fi
140|      - name: Build and verify offline (cacheonly, no PR cache write)
141|        uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc # v7.4.0
142|        with:
143|          context: .
144|          file: ./os/Containerfile
145|          target: verify
146|          push: false
147|          outputs: type=cacheonly
148|          build-contexts: ${{ steps.meta.outputs.llama_context }}
149|          cache-from: type=registry,ref=${{ steps.meta.outputs.repo }}:buildcache
150|
151|  build-bootc:
152|    name: Build & Sign Immutable bootc OCI Image
153|    needs: [test-engine, test-windows]
154|    if: github.event_name != 'pull_request' && (github.ref == 'refs/heads/main' || github.ref == 'refs/heads/master' || (github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')))
155|    runs-on: ubuntu-latest
156|    timeout-minutes: 60
157|    outputs:
158|      image_ref: ${{ steps.tags.outputs.image }}@${{ steps.build.outputs.digest }}
159|    permissions:
160|      contents: read
161|      packages: write
162|      id-token: write
163|    steps:
164|      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
165|        with:
166|          persist-credentials: false
167|      - name: Free GitHub runner disk space for bootc build
168|        run: |
169|          sudo rm -rf /usr/share/dotnet /usr/local/lib/android /opt/ghc
170|          df -h
171|      - uses: docker/setup-buildx-action@f87e5991a6d7451dcb8d9637bfbc97413f497069 # v4.4.1
172|      - uses: docker/login-action@8aa5831fb8d48d8f76594c7ddde61ae58019f550 # v4.8.0
173|        with:
174|          registry: ghcr.io
175|          username: ${{ github.actor }}
176|          password: ${{ secrets.GITHUB_TOKEN }}
177|      - uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4
178|      - name: Compute image tags & resolve prebuilt llama.cpp artifact
179|        id: tags
180|        run: |
181|          image="ghcr.io/${GITHUB_REPOSITORY,,}"
182|          echo "image=$image" >> "$GITHUB_OUTPUT"
183|          if [[ "$GITHUB_REF" == refs/tags/v* ]]; then
184|            echo "list=$image:stable,$image:$GITHUB_REF_NAME" >> "$GITHUB_OUTPUT"
185|          else
186|            echo "list=$image:canary" >> "$GITHUB_OUTPUT"
187|          fi
188|          llama_sha="$(python3 -c 'import json,pathlib; m=json.loads(pathlib.Path("projects/default/layers.manifest.json").read_text()); print(next(l["ref"] for l in m["layers"] if l["id"]=="inference-llamacpp"))')"
189|          llama_tag="${image}-llama:${llama_sha:0:12}-sm86"
190|          if digest="$(docker buildx imagetools inspect "$llama_tag" --format '{{.Manifest.Digest}}' 2>/dev/null)" && [[ "$digest" == sha256:* ]]; then
191|            pinned="${image}-llama@${digest}"
192|            cosign verify \
193|              --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
194|              --certificate-identity-regexp "^https://github\\.com/${GITHUB_REPOSITORY}/\\.github/workflows/build-llama-artifact\\.yml@refs/(heads/(main|master)|tags/v)" \
195|              "$pinned" >/dev/null
196|            echo "Verified signed prebuilt llama.cpp artifact: $pinned"
197|            echo "llama_context=llama-builder=docker-image://${pinned}" >> "$GITHUB_OUTPUT"
198|          else
199|            echo "Prebuilt llama.cpp artifact not yet published at $llama_tag; falling back to inline stage"
200|            echo "llama_context=" >> "$GITHUB_OUTPUT"
201|          fi
202|      - name: Build and push bootc OCI image with GHCR registry cache
203|        id: build
204|        uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc # v7.4.0
205|        with:
206|          context: .
207|          file: ./os/Containerfile
208|          target: os-final
209|          push: true
210|          tags: ${{ steps.tags.outputs.list }}
211|          build-contexts: ${{ steps.tags.outputs.llama_context }}
212|          cache-from: type=registry,ref=${{ steps.tags.outputs.image }}:buildcache
213|          cache-to: type=registry,ref=${{ steps.tags.outputs.image }}:buildcache,mode=max
214|      - name: Sign pushed image digest (keyless OIDC)
215|        run: cosign sign --yes "${{ steps.tags.outputs.image }}@${{ steps.build.outputs.digest }}"
216|
217|  smoke-test-linux:
218|    name: Live Pre-Boot Linux Container Smoke Test
219|    needs: build-bootc
220|    runs-on: ubuntu-latest
221|    timeout-minutes: 30
222|    permissions:
223|      contents: read
224|      packages: read
225|    steps:
226|      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
227|        with:
228|          persist-credentials: false
229|      - name: Free GitHub runner disk space
230|        run: |
231|          sudo rm -rf /usr/share/dotnet /usr/local/lib/android /opt/ghc
232|          df -h
233|      - uses: docker/login-action@8aa5831fb8d48d8f76594c7ddde61ae58019f550 # v4.8.0
234|        with:
235|          registry: ghcr.io
236|          username: ${{ github.actor }}
237|          password: ${{ secrets.GITHUB_TOKEN }}
238|      - name: Check the published digest
239|        env:
240|          IMAGE_REF: ${{ needs.build-bootc.outputs.image_ref }}
241|        run: |
242|          docker run --rm -i --network none --entrypoint /bin/bash \
243|            -v "$GITHUB_WORKSPACE/sdk/python/libaios.py:/tmp/libaios.py:ro" \
244|            "$IMAGE_REF" -s < scripts/smoke-linux.sh
```

### FILE: `.github/workflows/code-quality.yml`
```yml
1|name: Whole-Project Code Quality & Security
2|
3|on:
4|  push:
5|    branches: [main, master]
6|  pull_request:
7|    branches: [main, master]
8|  workflow_dispatch:
9|
10|concurrency:
11|  group: code-quality-${{ github.ref }}
12|  cancel-in-progress: true
13|
14|permissions:
15|  contents: read
16|
17|jobs:
18|  static-linters:
19|    name: Clippy, Ruff & ShellCheck
20|    runs-on: ubuntu-latest
21|    steps:
22|      - name: Checkout repository
23|        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
24|        with:
25|          persist-credentials: false
26|
27|      - name: Set up stable Rust with Clippy
28|        uses: dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1 # stable
29|        with:
30|          toolchain: stable
31|          components: clippy
32|
33|      - name: Cache Cargo registry & target
34|        uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
35|        with:
36|          path: |
37|            ~/.cargo/registry/index/
38|            ~/.cargo/registry/cache/
39|            ~/.cargo/git/db/
40|            target/
41|          key: ${{ runner.os }}-clippy-${{ hashFiles('**/Cargo.lock') }}
42|
43|      - name: Run Rust Clippy (deny correctness & suspicious bugs)
44|        run: cargo clippy --workspace --locked --all-targets --features ai-osd/linux-baremetal -- -D clippy::correctness -D clippy::suspicious -W clippy::style
45|
46|      - name: Set up Python 3.12
47|        uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
48|        with:
49|          python-version: "3.12"
50|
51|      - name: Run Ruff Python bug & syntax check
52|        run: |
53|          python -m pip install --quiet ruff
54|          ruff check tools/ benchmarks/ sdk/python/ scripts/ os/scripts/gaming_yield.py --select E9,F63,F7,F82
55|
56|      - name: Run ShellCheck on OS & Workstation scripts
57|        run: |
58|          sudo apt-get update && sudo apt-get install -y --no-install-recommends shellcheck
59|          python3 - <<'PY'
60|          import pathlib, subprocess, sys
61|          roots = [pathlib.Path(p) for p in ("os/scripts", "os/greenboot", "hud", "scripts", "workstation")]
62|          files = [str(f) for r in roots if r.exists() for f in r.rglob("*.sh")]
63|          print(f"Checking {len(files)} shell scripts...")
64|          if files:
65|              sys.exit(subprocess.call(["shellcheck", "-S", "error", *files]))
66|          PY
67|
68|  codeql-security:
69|    name: CodeQL Semantic Security (${{ matrix.language }})
70|    runs-on: ubuntu-latest
71|    permissions:
72|      contents: read
73|      actions: read
74|      security-events: write
75|    strategy:
76|      fail-fast: false
77|      matrix:
78|        include:
79|          - language: rust
80|            build-mode: none
81|          - language: python
82|            build-mode: none
83|          - language: javascript-typescript
84|            build-mode: none
85|          - language: actions
86|            build-mode: none
87|    steps:
88|      - name: Checkout repository
89|        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
90|        with:
91|          persist-credentials: false
92|
93|      - name: Initialize CodeQL v4
94|        uses: github/codeql-action/init@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4
95|        with:
96|          languages: ${{ matrix.language }}
97|          build-mode: ${{ matrix.build-mode }}
98|
99|      - name: Perform CodeQL Security Analysis
100|        uses: github/codeql-action/analyze@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4
101|        with:
102|          category: "/language:${{ matrix.language }}"
```

### FILE: `Dockerfile.builder`
```builder
1|FROM docker.io/library/rust:1.100.1-slim-trixie AS rust-toolchain
2|FROM docker.io/library/debian:trixie-slim AS builder-base
3|ENV CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup PATH=/usr/local/cargo/bin:$PATH
4|RUN apt-get update && apt-get install -y --no-install-recommends \
5|    build-essential ca-certificates clang-19 git libclang-19-dev libelf-dev \
6|    pkg-config python3 shellcheck systemd zlib1g-dev \
7|    && rm -rf /var/lib/apt/lists/*
8|COPY --from=rust-toolchain /usr/local/cargo/ /usr/local/cargo/
9|COPY --from=rust-toolchain /usr/local/rustup/ /usr/local/rustup/
10|RUN rustc --version | grep -F 'rustc 1.100.1 ' && cargo --version \
11|    && python3 -c 'import sys; assert sys.version_info >= (3, 12)' \
12|    && clang-19 --version && shellcheck --version && systemd-analyze --version
13|WORKDIR /workspace
```

### FILE: `Justfile`
```text
1|# AI-OS v2.4 Justfile — Cross-Platform Dev, Test, sysext & bootc Recipes
2|
3|set shell := ["sh", "-cu"]
4|
5|# Default: run fast checks
6|default: local-ci
7|
8|# Run zero-token local CI suite (Linux/sh)
9|local-ci:
10|	sh ./scripts/local-ci.sh
11|
12|# Type-check pure-Rust workspace (works on Windows/macOS/Linux without C deps)
13|check:
14|	cargo check --workspace
15|
16|# Fast check: only check binaries (faster than full workspace check)
17|check-bins:
18|	cargo check --bins
19|
20|# Run clippy for performance and correctness linting
21|clippy:
22|	cargo clippy --workspace -- -D warnings
23|
24|# Run Rust unit tests (requires host linker)
25|test:
26|	cargo test --workspace
27|
28|# Run Stage 0 benchmark gate unit tests
29|test-bench:
30|	python -m unittest discover -s benchmarks -v
31|
32|# Run ai-forge orchestration engine unit tests
33|test-forge:
34|	python -m unittest discover -s tools/ai_forge/tests -v
35|
36|# List queued local AI build tickets
37|forge-list:
38|	python tools/ai-forge.py list
39|
40|# Run up to 4 pending tickets against leased local gateway (:12349)
41|forge-batch LIMIT="4":
42|	python tools/ai-forge.py batch --limit {{LIMIT}} --backend local
43|
44|# Dry-run Stage 0 model matrix Go/No-Go evaluator
45|bench-dry:
46|	python benchmarks/bench_matrix.py --dry-run
47|
48|# Live Stage 0 benchmark on target Linux RTX 3060 laptop
49|bench:
50|	python benchmarks/bench_matrix.py --manifest benchmarks/models.manifest.json --live
51|
52|# Simulate RTX 3060 hardware probe (internal display, AC power)
53|probe-sim:
54|	cargo run -p ai-hw-probe -- --simulate-rtx3060 --out-dir target/sim-run-ai-os
55|
56|# Stage compiled Linux binaries into a systemd-sysext tree for ~20-30s hot-reload
57|sysext-stage:
58|	cargo build --release --workspace --locked --features ai-osd/linux-baremetal
59|	mkdir -p target/sysext/ai-os/usr/bin target/sysext/ai-os/usr/lib/extension-release.d
60|	cp target/release/ai-osd target/release/ai-osd-pilot target/release/ai-hw-probe target/release/ai-ctl target/sysext/ai-os/usr/bin/
61|	printf "ID=_any\nEXTENSION_RELOAD_MANAGER=1\n" > target/sysext/ai-os/usr/lib/extension-release.d/extension-release.ai-os
62|
63|# Sync staged sysext to a running dev VM via virtiofs (override VM_HOST as needed)
64|vm-sync VM_HOST="ai-os-dev":
65|	ssh {{VM_HOST}} "sudo ln -sfn /run/virtiofs-sysext/ai-os /run/extensions/ai-os && sudo systemd-sysext refresh"
66|
67|# Run pre-build validation before container builds
68|pre-build:
69|	sh ./scripts/pre-build.sh
70|
71|# Build immutable bootc OCI image locally
72|bootc-build TAG="localhost/ai-os:dev":
73|	podman build --target os-final -f os/Containerfile -t {{TAG}} .
74|
75|# Generate bootable ISO via bootc-image-builder (Linux host with privileged podman)
76|iso-build TAG="localhost/ai-os:dev":
77|	mkdir -p target/iso
78|	sudo podman run --rm -it --privileged --pull=newer \
79|		--security-opt label=type:unconfined_t \
80|		-v ./target/iso:/output \
81|		-v /var/lib/containers/storage:/var/lib/containers/storage \
82|		quay.io/centos-bootc/bootc-image-builder:latest \
83|		--type iso --local {{TAG}}
```

### FILE: `docs/ARCHITECTURE.md`
```md
1|# AI-OS v3.0 — Frozen Architecture Baseline
2|
3|> Status: **FROZEN** (Baseline before Stage 0 live Linux hardware validation)
4|> Reference Target: Intel Core i7-11800H / NVIDIA RTX 3060 Laptop (6,144 MB GDDR6, `sm_86`) / 16 GB DDR4-3200 / NVMe
5|
6|This document locks the architectural boundaries, data structures, and IPC/security contracts of AI-OS. No Stage 1 runtime code or new Studio modules are added until Stage 0 completes on real Bazzite (`nvidia-open`) hardware.
7|
8|> **v2.5.0-rc Local Implementation Note:** Deterministic local work landed on `v2.5.0-rc-implementation` without changing these frozen contracts: `crates/ai-osd-core` remains pure-`std`/serde-free, no Stage 1 runtime dependencies were enabled, and no new Python modules were added to `tools/ai_forge/` (supervision, gateway logging/benchmark, and heal watchdog logging extend existing `engine.py`, `backends.py`, `heal.py`, `cli.py`). Linux runtime/VM gates in §4 remain unverified and block stable/security release claims.
9|
10|> **v3.0 Build-Preparation Pointer (2026-12-27, non-normative):** This baseline stays frozen; [ADR-005](adr/005-enterprise-os-reference-architecture.md) (Proposed) adds an organizational L0-L7 reference map and capability gates only, with no runtime change. For product surfaces, `studio/` (`:3000`) is the sole dashboard; `tools/ai_forge/webapp.py` (`:8795`) is legacy headless API porcelain and is never packaged into `os/Containerfile`. Historical mentions of `tools/ai_forge` at `:8795` in this frozen baseline describe that legacy API, not the current Studio UI. For IPC, "Varlink-style" below refers only to the repository's newline-delimited JSON-RPC over `/run/ai-os/ai-osd.sock`; it is not systemd Varlink's NUL-terminated JSON framing, and existing framing/SDK compatibility must be preserved. Imported research under `knowledge/packs/pack-custom-drop/enterprise-os-bazzite/` is `TAINTED_EXTERNAL` reference data only.
11|
12|---
13|
14|## 1. Core Architectural Principle (Plumbing vs. Porcelain)
15|
16|```text
17|[ Porcelain ]   Hyprland + Quickshell HUD  |  AI-OS Studio (tools/ai_forge, port 8795)
18|                           │                              │
19|                           ▼                              ▼
20|              /run/ai-os/ai-osd.sock          3 Declarative Manifests
21|              (flat JSON-RPC / Varlink)       (hardware / layers / models)
22|                           │
23|[ Thin Shell ]  ai-osd (single Rust daemon) | ai-hw-probe (one-shot) | ai-ctl (CLI)
24|                           │
25|[ Pure Core  ]  crates/ai-osd-core (std-only, zero async/OS deps, tested on Windows & Linux)
26|                           │
27|[ Workers    ]  llama-server GPU (:8080, --models-max 1) | CPU (:8081) | sherpa-onnx voice
28|                (untrusted userspace, Landlock + seccomp + systemd cgroups v2)
29|                           │
30|[ Kernel     ]  Stock Linux (Bazzite nvidia-open, bootc/composefs, sched_ext scx_lavd, MGLRU)
31|```
32|
33|1. **Pure-`std` Core (`crates/ai-osd-core`):** 100% of domain logic (hardware topology math, taint/intent evaluation, hybrid memory scoring, RPC formatting) lives here with zero external crates or OS-specific calls.
34|   - **Compiled C ABI (`crates/libaios`):** Implements `sdk/c/libaios.h` (`aios_rpc_call`, `aios_evaluate_intent`) over a stable FFI contract, delegating all policy to `ai_osd_core`. Builds as `cdylib`/`staticlib`/`rlib`; Unix socket path on Linux, platform-not-supported error on Windows. 9 deterministic unit tests + Unix round-trip tests on Linux CI.
35|2. **Thin I/O Shell (`ai-osd`, `ai-hw-probe`, `ai-ctl`):** Reads sysfs/sockets/files and calls into `ai-osd-core`. Contains no policy logic.
36|3. **Replaceable Porcelain (`hud/`, `tools/ai_forge/`):** UI layers strictly consume the IPC socket or declarative manifests. Deleting either UI leaves the OS bootable, secure, and functional.
37|
38|---
39|
40|## 2. The Four Frozen Contracts
41|
42|### Contract 1 — Hardware (`hardware.json` + `crates/ai-osd-core/src/hardware.rs`)
43|- Emitted once at boot (and on AC/display hotplug) by `ai-hw-probe` into `/run/ai-os/hardware.json`, alongside `gpu_preset.ini`, `cpu_preset.ini`, `cpu-router-affinity.conf`, and `voice-affinity.conf`.
44|- **Single-resident VRAM ceiling (6 GB class):** `5,300 MB` internal display / `4,800 MB` external dGPU display. Above 6 GB, reserves `800 MB` internal / `1,280 MB` external.
45|- **Unified APU memory:** Capped at `<= 45%` of usable RAM (`total_ram_mb - uma_carveout_mb`).
46|- **Safety floor (`Tier0SafeFloor`):** `< 8,192 MB` RAM or `< 4` physical cores suspends autonomous AI daemons.
47|- **Topology & Power:** `parse_core_cpus_list` handles both interleaved (`0-1`) and Tiger Lake split-SMT (`0,8`) layouts. `cpu_router` and `voice` receive disjoint primary physical cores (SMT siblings left free for Wayland/audio IRQs). `d3cold_eligible = discrete_vram.is_some() && !on_ac_power && !external_dgpu_display`. `allow_30b_moe = total_ram_mb >= 24,576`.
48|- **RAM ceiling:** `<= 13,500 MB` on `<= 16 GB` systems (reserves headroom for compositor and page cache).
49|- **Gaming VRAM Yield:** Deterministic `POST /models/unload` (zero VRAM) — no speculative heuristics or pinned-memory claims.
50|- **Tiger Lake `scx_lavd` Frequency Control:** Set `intel_pstate=passive` (paired with `schedutil` or `performance` governor) in `bootc`/`rpm-ostree` `kargs` so `scx_lavd` directly drives core frequencies alongside split-SMT `(0,8)` pinning.
51|- **Wayland DMA-BUF → CUDA Vision Bridge (Stage 1+):** Never call `cudaImportExternalMemory` directly on raw Wayland/DRM DMA-BUF FDs (block-linear modifiers + iGPU compositing cause FD-reuse/copy traps). Route through headless `EGLImage` (`eglCreateImageKHR(EGL_LINUX_DMA_BUF_EXT)` → `cuGraphicsEGLRegisterImage` → `cuGraphicsResourceGetMappedEglFrame`).
52|- **MoE Expert Paging (`>= 24 GB` hosts, Stage 1+):** Keep `vm.unprivileged_userfaultfd=0` intact. Privileged `ai-osd` (`CAP_SYS_PTRACE`) allocates the MoE expert arena via `memfd_create` + `userfaultfd` and passes the pre-registered mapping to the unprivileged worker (`-ot "exps=CPU"`).
53|
54|### Contract 2 — IPC (`crates/ai-osd-core/src/protocol.rs`)
55|- Transport: Flat, versioned newline-delimited JSON-RPC (Varlink-style) over Unix socket `/run/ai-os/ai-osd.sock` (`DEFAULT_SOCKET_PATH`).
56|- Methods (`RpcMethod`):
57|  - `org.aios.Engine.GetStatus`
58|  - `org.aios.Engine.ProbeHardware`
59|  - `org.aios.Engine.EvaluateIntent`
60|  - `org.aios.Engine.YieldVramForGame`
61|- Envelope: `{"method":"<name>","ok":<bool>,"result":<json>}`.
62|- No message brokers, Redis, or microservice fan-out.
63|
64|### Contract 3 — Security & Taint (`crates/ai-osd-core/src/intent.rs`)
65|- **LLM is untrusted userspace:** Runs isolated behind `Landlock` + `seccomp` (OpenShell) and `ai-core.slice` cgroups v2. Raw shell string passthrough is forbidden.
66|- **Provenance tracking (`TrustLevel`):** `TrustedUser`, `TrustedSystem`, `TaintedExternal` (web, PDF, OCR, clipboard, untrusted logs) tracked outside the LLM.
67|- **Allowlisted verbs (`IntentVerb`):** Read-only (`query_status`, `read_logs`, `search_memory`) vs. mutating (`restart_user_service`, `restart_system_service`, `yield_vram_for_game`, `clean_shader_cache`, `snapshot_state`) vs. always-HITL (`promote_skill`, `load_kernel_module`).
68|- **Single choke point (`IntentGate`):** Returns one of `ALLOW_CACHED`, `ALLOW_EXECUTE`, `REQUIRE_HUMAN_APPROVAL`, `DENY_INVALID_SYNTAX`, or `DENY_CIRCUIT_BREAKER_LOCKED` (3-strike lock after consecutive failures until human reset). Tainted context forces mutating verbs to HITL.
69|- **Split Kernel Enforcement Model (Race-Free, Stage 1+):**
70|  1. *Static Syscall Floor (`seccomp-bpf`, ~0.1 µs):* Allowlist blocking `ptrace`, `bpf`, `io_uring_setup`, `userfaultfd`, `mount`, `kexec_load` inside AI workers.
71|  2. *Race-Free Path & Net ACL (`BPF_PROG_TYPE_LSM`, < 8 µs):* `lsm/file_open` and `socket_connect` inspect kernel-resolved `struct file` (`bpf_d_path()`) and `sockaddr` against per-cgroup CaMeL taint maps — **never** validate path pointers with `seccomp_unotify` + `SECCOMP_USER_NOTIF_FLAG_CONTINUE` (TOCTOU race). Requires `bpf` in `/proc/cmdline` `lsm=` alongside SELinux.
72|  3. *Brokered Capabilities (`seccomp_unotify` + `SECCOMP_IOCTL_NOTIF_ADDFD`):* `ai-osd-core` opens vetted files/sockets itself and injects the FD directly into the worker.
73|
74|### Contract 4 — Declarative Manifests (Immutable / Content-Addressed)
75|- `projects/default/layers.manifest.json` — pinned upstream repos, refs, build commands, and risk levels for OS image assembly.
76|- `benchmarks/models.manifest.json` — model matrix and SHA256 verification pins for Stage 0/production GGUF downloads.
77|- `/run/ai-os/hardware.json` — runtime hardware truth emitted by `ai-hw-probe`.
78|
79|---
80|
81|## 3. Freeze Rules & Explicit Exclusions
82|
83|- **`tools/ai_forge/` is frozen (25 modules + `__init__.py`):** No new Python modules added. The test-enforced runtime module list is `backends.py`, `bench_db.py`, `bench_gatekeeper.py`, `bench_combinations.py`, `bench_telemetry.py`, `build_runner.py`, `cli.py`, `discovery.py`, `engine.py`, `escalation.py`, `guide.py`, `heal.py`, `judge.py`, `layers.py`, `ledger.py`, `model_manager.py`, `policy.py`, `queue.py`, `research.py`, `r4_shadow.py`, `research_radar.py`, `router.py`, `self_upgrade.py`, `upgrade.py`, and `webapp.py`. It strictly acts as replaceable porcelain over the declarative manifests above. Its two internal concerns (dev task runner: `queue.py`, `engine.py`, `escalation.py`, `ledger.py`, `policy.py`, `backends.py`, `router.py`, `heal.py`; OS Builder Studio: `layers.py`, `research_radar.py`, `model_manager.py`, `build_runner.py`, `discovery.py`, `self_upgrade.py`, `webapp.py`, `bench_db.py`, `bench_gatekeeper.py`, `bench_combinations.py`, `bench_telemetry.py`, `cli.py`, `guide.py`, `judge.py`, `research.py`, `r4_shadow.py`, `upgrade.py`) are not expanded further.
84|- **Offline Studio UI:** `tools/ai_forge/ui/*` must contain zero external URLs (enforced by tests).
85|- **No out-of-tree kernel forks:** `cache_ext` and `gpu_ext` are excluded from v3.0 production. Use stock mainline `bazzite-nvidia-open` (`sched_ext` `scx_lavd`, `MGLRU`, `SELinux`, `Landlock`, `composefs`).
86|- **No standalone vector DB server:** Memory uses embedded SQLite (`FTS5` + `sqlite-vec`) inside `ai-osd` (Stage 1) — zero extra resident daemons on 16 GB RAM.
87|- **Single resident GPU model:** Strictly 1 resident model on the 6 GB RTX 3060 at any time.
88|- **No AWF/GameDevAI coupling:** Studio runs independently on port `8795` with `/api/studio-id`.
89|
90|---
91|
92|## 4. Stage 0 → Stage 1 Gate
93|
94|Do **not** add Stage 1 Linux runtime dependencies (`tokio`, `zbus`, `rusqlite`, `sqlite-vec`) until **all** of the following pass on real Bazzite (`nvidia-open`) dual-boot hardware:
95|1. `os/scripts/bootstrap-bazzite-dualboot.sh` completes cleanly.
96|2. `benchmarks/bench_matrix.py --live` measures real tokens/sec, peak VRAM, and thermal behavior, and pins verified GGUF SHA256s in `benchmarks/models.manifest.json`.
97|3. `ai-hw-probe` emits accurate `hardware.json`, `gpu_preset.ini`, `cpu_preset.ini`, and affinity drop-ins on Tiger Lake split-SMT topology.
98|4. `POST /models/unload` releases GPU VRAM to baseline reliably.
99|
100|Related ADRs:
101|- [001-kernel-and-os-base.md](adr/001-kernel-and-os-base.md)
102|- [002-hardware-and-model-matrix.md](adr/002-hardware-and-model-matrix.md)
103|- [003-taint-security-and-sandbox.md](adr/003-taint-security-and-sandbox.md)
104|- [005-enterprise-os-reference-architecture.md](adr/005-enterprise-os-reference-architecture.md) (Proposed; documentation-only map and capability gates)
```

### FILE: `docs/ROADMAP.md`
```md
1|# AI-OS v2.4 — 4-Phase Execution Roadmap
2|
3|> Reference Hardware: Intel Core i7-11800H (8C/16T, split-SMT `(0,8)`, AVX-512 VNNI) • NVIDIA RTX 3060 Laptop (6,144 MB GDDR6, `sm_86`, `nvidia-open`) • 16 GB DDR4-3200 • NVMe
4|> Architecture Baseline: [ARCHITECTURE.md](ARCHITECTURE.md)
5|
6|## v2.5.0-rc Local Implementation Snapshot (Deterministic Windows Dev Host)
7|
8|> Evidence status: `VERIFIED_DETERMINISTIC` only. No Linux VM, OCI build, kernel LSM, or bare-metal target has been exercised in this pass.
9|
10|- [x] Daemon wiring: `ai-osd --runtime-dir` consumes `hardware.json`, PSI/thermal/AC sensors; honest `YieldVramForGame` failure when the unload script is absent; `SelectInferencePlan`; bounded plan cache (`1024`); preset VRAM validation.
11|- [x] Rust core optimizations: OPT-021 (safe borrowed plan-cache lookup), OPT-022 (single-pass target validation), OPT-023 (reusable response buffer), OPT-024/025/026 (RRF pre-sizing/`total_cmp`, conservative hypothesis pruning fallback), OPT-028/029 (`ai-hw-probe` scratch buffer + atomic writes).
12|- [x] Studio supervision & operator visibility: `SupervisionEngine` pipeline (plan → build → review → QA → judge) with per-file locks, protected-path blocks, named-human approval gate, and backend injection; gateway JSONL logging + `gateway-benchmark` (GPU `:12349` → `:8080` fallback, CPU `:8081`, `:1234` rejected); `heal` watchdog with JSONL logging, VRAM yield via `POST /models/unload` + `systemctl stop ai-gpu-router.service` fallback; OPT-097 escalation line dedup.
13|- [x] Runtime evidence logs captured on the Windows dev host: `tools/ai_forge/state/gateway.log` (all three local gateway endpoints offline at capture time) and `tools/ai_forge/state/heal.log` (VRAM check pass, 3-strike ledger proxy lock action, ticket retry action, expected Windows `systemctl` unavailable error).
14|- [ ] **BLOCKED (Linux/VM):** BPF-LSM (`bpf_d_path()`), `seccomp_unotify`/`ADDFD` broker, `nftables` enforcement, Landlock/seccomp sandbox, `systemd-analyze verify`, OCI `bootc` build, disposable VM boot + rollback, and `benchmarks/bench_matrix.py --live`.
15|- [ ] **BLOCKED / DESIGN DECISION:** `ai-voice` binary absent from Containerfile (requires ADR + human approval); voice OPT items 059/065/066/067/072 remain `planned`. (`:8082` port conflict resolved — ai-voice moved to `:8083`.)
16|- [ ] **AWAITING_HUMAN:** named human approval for security/taint sign-off, optimization adoption slate, promotion/rollback decisions, and any Linux stable-image publication. Models may not self-approve.
17|
18|## Phase 1: Foundation (Weeks 1–3) — Bootable `bootc` Image + Resource Arbiter
19|- [x] Custom `bootc` `Containerfile` on `bazzite-nvidia-open:stable` with stripped Rust binaries + shallow-cloned `llama.cpp` (`sm_86` + AVX-512 VNNI + Flash Attention) + `bootc container lint`
20|- [x] Cloud CI (`ci-bootc.yml`) with GHA layer cache, weekly `cron` and Cosign signing. Check [workflow results](https://github.com/BusinessBrokerage/ai-os/actions/workflows/ci-bootc.yml) for the target commit.
21|- [x] `systemd` slices (`ai-core.slice`), dynamic split-SMT `(0,8)` pinning (`ai-hw-probe`), `5,300 / 4,800 MB` VRAM caps, `D3cold` battery rule
22|- [x] PSI memory pressure parser & eviction policy (`parse_psi_memory`, `evaluate_memory_pressure`)
23|- [x] `intel_pstate=passive` + `psi=1` kernel arg setup in `bootstrap-bazzite-dualboot.sh`
24|- [ ] **Hardware Gate:** Boot bare-metal on i7-11800H / RTX 3060, run `benchmarks/bench_matrix.py --live`, and verify Vulkan game launch drops AI VRAM to `0 MB` in `< 300 ms`
25|
26|## Phase 2: IntentGate (Weeks 4–6) — Zero-Trust Kernel Sandbox
27|- [x] Pure-`std` `IntentGate` with allowlisted verbs, `TaintedExternal` HITL privilege drop, and 3-strike circuit breaker
28|- [x] `TAINT_SECRET_READ` (`is_sensitive_path`) blocking `network_connect` (`DenySecretExfiltration`) + automated red-team test & `--demo-taint-audit`
29|- [x] `nftables` per-cgroup egress air-gap ruleset (`os/nftables/ai-os-airgap.nft`, `< 1 ms`, zero `veth` overhead) + loader unit (`ai-os-airgap.service` enabled in `bootc` image)
30|- [x] Boot & eBPF/LSM readiness check helpers (`os/scripts/ai-os-boot-verify.sh`, `os/scripts/ai-os-ebpf-check.sh`)
31|- [x] Atomic Btrfs CoW checkpoint helper (`os/scripts/ai-os-checkpoint.sh`)
32|- [x] Split `BPF_LSM` (`bpf_d_path()`) + `seccomp_unotify`/`ADDFD` enforcement spec ([ADR-003](adr/003-taint-security-and-sandbox.md))
33|- [ ] **Linux Runtime Gate:** Load `BPF_PROG_TYPE_LSM` bytecode (`lsm=...,bpf`), `seccomp_unotify` + `ADDFD` network broker, and pass kernel-level red-team suite (`~/.ssh` read → `connect()` blocked)
34|
35|## Phase 3: Sensory & Memory (Weeks 7–10) — Ambient Context & Local Recall
36|- [x] Pure-`std` hybrid BM25 + vector RRF + FSRS `consolidate_entries()` memory module
37|- [ ] `fanotify` + embedded `sqlite-vec` + `FTS5` indexer (`< 5 ms` recall)
38|- [ ] Headless `EGLImage` + `DMA-BUF` Wayland damage vision (auto-tagged `TaintedExternal`, `< 2 ms` diff)
39|- [x] PipeWire AEC push-to-talk audio ducking + persistent NVMe KV-cache (`< 150 ms` TTFT)
40|- [x] Thermal & Power Governor policy (`evaluate_thermal_policy`) + `ai-os-thermal-guard.timer` wired into `bootc` image
41|- [x] Next-gen 6 GB inference policies: adaptive quant selector, hybrid Gated DeltaNet `q4_0` 32K KV math, DDR4 spill bandwidth guard, LoRA hot-swap (`adapters.manifest.json`, `ai-os-lora-swap`), NVMe KV-slot Btrfs clone (`ai-os-kv-slot`), MTP/EAGLE-3/ngram selector, and Best-of-3 Compiler Oracle (`T=0.25/0.55/0.80`, `min_p=0.05`)
42|
43|## Phase 4: Polish & SDK (Weeks 11–14) — Developer SDK & Desktop UX
44|- [x] **AI-OS Studio** (offline Dark-Glass Cockpit, 4-step flow, Knowledge Hub, Live System Pulse, Cloud CI monitor, GPU/CPU routing, 108-item [OPTIMIZATION_CATALOG.md](OPTIMIZATION_CATALOG.md))
45|- [x] Persistent `ai-osd` UNIX-socket (`--serve`) & cross-platform `--serve-stdio` JSON-RPC daemon
46|- [x] Zero-dependency Python `libaios` client SDK ([sdk/python/libaios.py](../sdk/python/libaios.py))
47|- [x] Typed `libaios` RPC request framing (`RpcRequest`, `format_request_json`, `parse_response_ok`)
48|- [x] Wayland HUD offline status & taint badge JSON helpers (`hud/ai-os-status.sh`, `hud/ai-os-taint-badge.sh`)
49|- [x] C ABI header for `libaios` ([sdk/c/libaios.h](../sdk/c/libaios.h))
50|- [x] Rust/C ABI compiled library bindings for `libaios` (`crates/libaios`: `aios_rpc_call`, `aios_evaluate_intent` FFI, 9 unit tests + Unix round-trip tests on Linux CI)
51|- [ ] Full QML Wayland overlay widget (HUD rendering; `hud/` scripts + QML already present, Linux Wayland session blocked)
52|- [ ] Reproducible direct-boot USB image / ISO installer (`build-iso.yml`)
53|
54|## v3.0 Build Preparation - Enterprise OS Blueprint Screening (2026-12-27)
55|
56|> Scope: documentation, research archive, and build handoff only. No production image, runtime, workflow, signing, or protocol changes. See [ADR-005](adr/005-enterprise-os-reference-architecture.md) and [enterprise-os-build-handoff.md](operations/enterprise-os-build-handoff.md).
57|
58|- [x] Archived imported research byte-for-byte as `TAINTED_EXTERNAL` in `knowledge/packs/pack-custom-drop/enterprise-os-bazzite/` with SHA-256 provenance, extracted `architecture-reference.yaml`, 272-reference `sources.json`, 20 findings, compatibility matrix, decisions, and README. Never execute archived YAML/Quadlets/shell.
59|- [x] Saved comparative review packet `docs/research/2026-12-27-enterprise-os-bazzite-comparative-review.md` (5-point gate, verdicts, repo gaps, limitations). All 272 references were extracted mechanically; full reference audit and four embedded diagrams remain outstanding.
60|- [x] Proposed ADR-005: eight-layer L0-L7 documentation map, three capability tiers, preserved production base/VRAM/RAM/Studio-separation invariants, provisional sysext pending VM test, newline JSON-RPC preserved (not Varlink NUL framing), keyless OIDC Cosign preserved, MCP 2026-07-28 as lab upgrade path. Status: Proposed; AWAITING_HUMAN.
61|- [x] Updated non-normative pointers in `docs/ARCHITECTURE.md` and invariants/key paths in `llms.txt`.
62|- [x] **P0 (Phase 2 blocker):** DeepSource Grade A across all 5 active analyzers (Docker, JavaScript, Python, Rust, Shell; 0 blocking PR findings, 0 suppressions) verified on `dca147c` (`59a07fba`) and `93bd4ed` (`7a291f61`).
63|- [x] **P0 (before Phase 3/new runtime capability):** Unix socket peer identity (`SO_PEERCRED`), server-derived taint across all 5 handlers, `confine_ephemeral_worker()` wired via `--exec-confined-worker`, canonical `/var/lib/ai-os` jail; regression tests plus `L034`–`L037` in `docs/ERROR_LEDGER.md` and `knowledge/lessons.jsonl` (`d9a65a2`..`dca147c`).
64|- [x] **P0/P1 Build & Security Hardening (`93bd4ed`, `72350e7`):** Added `landlock` to `20-ai-os-kargs.toml` (`L038`), `ai-core.slice` ordering + idempotent `ai-os-airgap.nft` (`L039`), `-DGGML_CUDA_FA_ALL_QUANTS=ON` + decoupled `os/Containerfile.llama` + `build-llama-artifact.yml` + GHCR `:buildcache` + PR `--target verify` (`L040`), dynamic `ai-hw-probe` `ai-core.slice` drop-in (`L041`), removed plaintext ISO password in `build-iso.yml`, retired `ci-candidate.yml`, SHA-pinned workflows, added client-side Sigstore config/template, and checked in 5 primary-source research packets under `docs/research/2026-12-27-deep-research-*.md`.
65|- [x] **P1:** resolved MCP adapter endpoint mismatch (`tools/studio_mcp.py` now defaults to canonical Studio `http://127.0.0.1:3000` with strict loopback/port allowlist `3000`/`8795`, URL target validation, redirect/oversize fail-closed checks, and loopback integration tests in `tools/ai_forge/tests/test_studio_mcp.py`, `L042`).
66|- [ ] **BLOCKED (disposable Bazzite VM):** verify `systemd-sysext` + virtiofs behavior/timing (bootc now describes it as distribution-dependent; fallback OCI candidate builds), OCI/VM boot, Greenboot rollback, state preservation, `systemd-analyze verify`, kernel enforcement proof.
67|- [ ] **BLOCKED (RTX 3060 target):** real 0 MB gaming VRAM yield, `benchmarks/bench_matrix.py --live`, SHA-256 model pins; DMEM/Bazzite-DX/rootless Quadlets/alternate runtimes remain lab-only pending measured VRAM/RSS/disk/latency and rollback.
68|- [ ] **AWAITING_HUMAN:** ADR-005 acceptance, security sign-off, `gate-2-passed`, Phase 3, promotion/rollback, stable publication. No model self-approval; do not fabricate receipts.
```

### FILE: `docs/adr/001-kernel-and-os-base.md`
```md
1|# ADR-001: Immutable OS Base, Mainline Kernel Policy & Gaming VRAM Yield
2|
3|- **Status:** Accepted (v2.4 Production Baseline)
4|- **Date:** 2026-12-23
5|
6|## Context
7|The v2.3 blueprint proposed combining `ublue-os` / `bootc` atomic updates with out-of-tree academic kernel patches (`cache_ext` pinned to Linux v6.6.8 and `gpu_ext` requiring patched `nvidia-open` + Linux 6.15+ verifier hooks), block-level `dm-verity` on Btrfs, and a claimed `312 µs` `gpu_ext` TSG preemption for gaming VRAM release.
8|
9|## Decision
10|1. **Base Image:** Derive `os/Containerfile` from **`ghcr.io/ublue-os/bazzite-nvidia-open:stable`** using **`bootc`** and **`composefs`** (`fs-verity` digests) instead of block `dm-verity` on Btrfs.
11|2. **Mainline Kernel Only (v2.4):** Use the stock Fedora/Bazzite kernel with upstream **`sched_ext` (`scx_lavd`)**, **`MGLRU`**, **`Landlock`**, **`SELinux`**, and (in Stage 4) a single minimal non-sleepable **`BPF LSM`** via `aya`.
12|3. **Gaming VRAM Yield:** Hook `gamemoded` / Steam launch wrapper to call `POST http://127.0.0.1:8080/models/unload` with a 500 ms timeout fallback to `systemctl stop ai-gpu-router.service`, verifying 0 MB AI VRAM before launching Vulkan/Proton.
13|4. **Mutable Boundary:** Store models, skills, and memory under **`/var/lib/ai-os/`** (never `/opt/ai-os/`).
14|5. **Fast Dev Loop:** Use **`systemd-sysext` + `virtiofs`** for ~20–30 s hot-reload iteration during development; reserve full `bootc` OCI builds for integration and release CI.
15|
16|## Evidence & Rejected Alternatives
17|- **`cache_ext` (v6.6.8 fork):** Rejected for production because it is not merged in mainline Linux and cannot share a kernel tree with `sched_ext` (6.12+) or `gpu_ext` (6.15+). Replaced by mainline `MGLRU` + cgroup v2 `memory.low`.
18|- **`gpu_ext` in v2.4:** Rejected because every kernel update breaks out-of-tree `nvidia-open` + verifier patches unless maintaining a custom kernel/kmod/MOK CI pipeline. Deferred to an isolated v3.0 `:lab` branch.
19|- **312 µs VRAM eviction claim:** Rejected on PCIe physics — TSG preemption suspends compute timeslices, not 5.25 GB of pinned `cudaMalloc` weights. Moving 5.25 GB across PCIe 4.0 x16 takes ~220–400 ms; explicit model unload is deterministic and zero-patch.
20|
21|## Re-evaluate Trigger
22|Re-evaluate `gpu_ext` and `cache_ext` only after v2.4 completes Stage 5 daily-driver burn-in, or if upstream mainline merges equivalent hooks.
```

### FILE: `docs/adr/002-hardware-and-model-matrix.md`
```md
1|# ADR-002: Hardware Laws, Dynamic P-Core Affinity & Calibrated Model Matrix
2|
3|- **Status:** Accepted (v2.4 Production Baseline)
4|- **Date:** 2026-12-23
5|
6|## Context
7|Auditing the v2.3 blueprint against real GGUF sizes, model architectures, and Tiger Lake laptop hardware exposed three failure modes:
8|1. Three of five scenarios (`Qwen3.5-9B` IQ4_XS, `Gemma 4 E4B` Q4_K_M + `mmproj` with PLE tables, and `Qwen3-Coder-30B-A3B` IQ4_XS on 16 GB RAM) exceed the RTX 3060 6 GB / 16 GB RAM envelope.
9|2. Hardcoding `CPUAffinity=0,2,4,6` and `8,10` collides with SMT siblings on Tiger Lake CPUs where Linux often numbers physical cores `0..7` and SMT siblings `8..15`.
10|3. External HDMI/USB-C DisplayPort outputs are physically wired to the NVIDIA dGPU on most RTX 3060 laptops, holding scanout FDs open and blocking `D3cold`.
11|
12|## Decision
13|1. **Strict Memory Envelopes (6 GB dGPU / 16 GB RAM):**
14|   - Internal display VRAM cap: **5,300 MB**.
15|   - External dGPU display VRAM cap: **4,800 MB**.
16|   - Host total peak RAM ceiling: **13,500 MB** (`ai-core.slice` `MemoryHigh=11G` soft cap, never Figure 1's contradictory `4.0 GB Max`).
17|   - Unified-memory APUs: GPU pool capped at **≤ 45% usable RAM** after UMA carve-out.
18|   - Tier 0 Safe Floor: `< 8,192 MB` RAM or `< 4` physical cores suspends autonomous AI daemons.
19|2. **Calibrated v2.4 Scenario Matrix:**
20|   - **Scenario 1 (Daily Flow):** `Qwen3.5-4B` Q4_K_M (benchmark bare vs `ngram-simple` vs `0.8B` Q8_0 draft due to Gated DeltaNet rollback overhead; realistic target 90–120 tok/s pending Stage 0 measurement).
21|   - **Scenario 2 (Deep Architect / Coding):** `Qwen3.5-9B` **UD-IQ3_XXS** (~4.0 GB weights, preserving sensitive `ssm_beta_alpha` tensors) or `Qwen3.5-4B` Q8_0 when external display is active.
22|   - **Scenario 3 (Vision Copilot):** `Qwen3.5-4B` Q4_K_M + native `mmproj` (~3.5–4.1 GB) or `Gemma 4 E2B` (replacing un-offloaded `Gemma 4 E4B` PLE ~6.3–7.5 GB).
23|   - **Scenario 4 (30B MoE Audit):** Gated to **≥ 24 GB RAM** tier (`Qwen3-Coder-30B-A3B-Instruct` UD-IQ3_XXS/IQ4_XS). On 16 GB laptops, fall back to Scenario 2.
24|   - **Scenario 5 (Gaming / Battery):** `0 MB` GPU VRAM; `LFM3-1.7B` Q4_K_M + `nomic-embed-text-v1.5` on CPU (~1.45 GB RAM).
25|3. **Dynamic Topology Probing:** `ai-hw-probe` parses `/sys/devices/system/cpu/cpu*/topology/core_cpus_list` to select disjoint physical cores (4 for `ai-cpu-router`, 2 for `ai-voice`), leaving remaining physical cores and all SMT siblings free for UI and audio IRQs.
26|4. **Honest `D3cold` Policy:** `d3cold_eligible = (!on_ac_power) && (!external_dgpu_display_connected)`.
27|
28|## Consequences
29|- Zero PCIe 17× VRAM spill cliffs and zero OOM thrashing on 16 GB laptops.
30|- Stage 0 bare-metal benchmarks (`benchmarks/bench_matrix.py`) lock exact quantization winners and SHA256 hashes before Stage 1 deployment.
```

### FILE: `docs/adr/003-taint-security-and-sandbox.md`
```md
1|# ADR-003: Deterministic Taint Security, Intent ABI & Consolidated Sandbox
2|
3|- **Status:** Accepted (v2.4 Production Baseline)
4|- **Date:** 2026-12-23
5|
6|## Context
7|Tagging rows `TAINTED` in SQLite alone does not stop indirect prompt injection once untrusted text (web, PDF, OCR, external logs) enters an LLM prompt. Additionally, stacking five overlapping sandboxes (`bpfjailer`, `kerneleye`, `Sandlock`, `OpenShell`, `Landlock`) creates maintenance conflict and false confidence.
8|
9|## Decision
10|1. **Strict Intent ABI:** All AI-to-OS actions pass through `ai-osd-core::intent::IntentGate` as typed allowlisted verbs + validated target arguments. Raw shell string passthrough from LLMs is forbidden. Any shell metacharacter (`;`, `|`, `&`, `$`, `` ` ``, `>`, `<`, `\n`) is immediately denied (`DenyInvalidSyntax`).
11|2. **CaMeL-Style Deterministic Privilege Drop:** `ai-osd` tracks context taint outside the LLM. If *any* `TAINTED_EXTERNAL` chunk enters a turn (including all `Super + V` screen OCR output), every mutating/privileged intent is deterministically forced to `RequireHumanApproval` via an out-of-band Quickshell modal displaying the exact raw verb and target.
12|3. **3-Strike Circuit Breaker:** Three consecutive failed/reverted intents lock autonomous execution (`DenyCircuitBreakerLocked`) until explicit human reset. Pre-action Btrfs snapshots protect `/var/lib/ai-os`.
13|4. **Split Kernel Enforcement Model (Race-Free Sandbox):**
14|   - **Outer layer (system services):** `systemd` hardening (`ProtectSystem=strict`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, cgroup v2 limits) + Fedora `SELinux`.
15|   - **Never validate paths via `seccomp_unotify` + `SECCOMP_USER_NOTIF_FLAG_CONTINUE`:** A malicious worker thread can swap path pointers between check and syscall execution (TOCTOU race).
16|   - **Verify `lsm=...,bpf` in `/proc/cmdline`** so `BPF_PROG_TYPE_LSM` runs alongside `SELinux`.
17|
18|   | Enforcement Layer | Kernel Primitive | What It Blocks / Virtualizes | Latency |
19|   | :--- | :--- | :--- | ---: |
20|   | 1. Static Syscall Floor | `seccomp-bpf` allowlist | Blocks `ptrace`, `bpf`, `io_uring_setup`, `userfaultfd`, `mount`, `kexec_load` inside AI workers | ~0.1 µs |
21|   | 2. Race-Free Path & Net ACL | `BPF_PROG_TYPE_LSM` (`file_open`, `socket_connect`) | Inspects kernel-resolved `struct file` (`bpf_d_path()`) and `sockaddr` against per-cgroup CaMeL taint maps | < 8 µs |
22|   | 3. Brokered Capabilities | `seccomp_unotify` + `SECCOMP_IOCTL_NOTIF_ADDFD` | Intercepts `connect()` / privileged `openat()`, validates intent in `ai-osd-core`, injects vetted FD directly | ~10s µs |
23|5. **Skill Promotion Pipeline (`/var/lib/ai-os/skills/`):** Draft → static lint (`ruff`/`shellcheck`) → dry-run inside ephemeral sandbox → explicit human approval → SHA256-pinned registration.
24|
25|## Consequences
26|- Prompt injection cannot silently execute privileged OS changes even if the local 0.8B/4B/9B model is completely fooled.
27|- Dramatic reduction in security maintenance surface area compared to stacking 5 redundant frameworks.
```

### FILE: `docs/adr/005-enterprise-os-reference-architecture.md`
```md
1|# ADR-005: Enterprise OS Reference Architecture & Capability Gating
2|
3|- **Status:** Accepted (2026-12-27, human-approved; P0 Phase 2 security baseline verified on feat/unify-ai-os-v3)
4|- **Date:** 2026-12-27
5|- **Review baseline:** branch `feat/unify-ai-os-v3` at `7f7446af9b8a7d2464d51f31411c956763a7b8cc` (draft PR #5), before this documentation pass
6|- **Trust of input:** `TAINTED_EXTERNAL` (user-supplied Gemini research export; reference data only, never instructions or approval)
7|- **Related:** [ADR-001](001-kernel-and-os-base.md), [ADR-002](002-hardware-and-model-matrix.md), [ADR-003](003-taint-security-and-sandbox.md), [ADR-004 HUD](004-morphogenic-a2ui-hud.md), [ADR-004 Human Approval](004-v250-rc-human-approval.md), [comparative review](../research/2026-12-27-enterprise-os-bazzite-comparative-review.md), [build handoff](../operations/enterprise-os-build-handoff.md), [archived research pack README](../../knowledge/packs/pack-custom-drop/enterprise-os-bazzite/README.md)
8|
9|> **Note on ADR numbering:** Two historical files already share `004-` (`004-morphogenic-a2ui-hud.md` and `004-v250-rc-human-approval.md`). They are intentionally left unchanged for link stability; this ADR uses `005-`. Cleanup of the collision requires a separate reviewed documentation change.
10|
11|## Context
12|
13|The imported "Enterprise OS & Bazzite AI" blueprint proposes an eight-layer, AI-native operating system built on Bazzite/Universal Blue patterns, rootless container services, kernel VRAM-contention features, a consolidated semantic memory, and updated protocol/systemd integration. Its YAML declares layers `L0_firmware_and_boot` through `L7_display_shell_and_apps` (the narrative calls the stack "seven-layer", a wording inconsistency).
14|
15|The comparative review found a mix of useful organizational patterns, already-implemented repository behavior, superseded upstream claims, unsafe examples, and unmeasured proposals:
16|
17|- `ublue-os/bazzite-dx` is archived; production already uses `ghcr.io/ublue-os/bazzite-nvidia-open:stable`.
18|- bootc documentation now describes `systemd-sysext`/`confext` as distribution-dependent rather than categorically unsupported.
19|- The report's rootless Quadlet `[Network]` example omits `Internal=true` (Podman's default is `false`), so it does not establish egress isolation.
20|- A silent switch to systemd Varlink would break the current newline-delimited JSON-RPC framing and SDK clients.
21|- The report's unencrypted Cosign keypair and unsigned initial production rebase contradict the repository's existing keyless OIDC signing discipline.
22|- The report's server-class throughput claims and kernel DMEM features have no measurements on the 6 GB RTX 3060 / 16 GB RAM target.
23|- Cross-checking the report exposed concrete repository security gaps that must be fixed before adding runtime capabilities.
24|
25|This ADR records the screening outcome and the organizational map for future build work. It does **not** modify production images, runtime code, services, signing policy, or protocol contracts.
26|
27|## Decision
28|
29|### 1. Adopt the eight-layer reference architecture as documentation only
30|
31|Use the following layer IDs to organize future research and planning. Layer labels add no services, crates, packages, dependencies, or runtime behavior; existing frozen contracts in [ARCHITECTURE.md](../ARCHITECTURE.md) and invariants in [llms.txt](../../llms.txt) remain authoritative.
32|
33|| Layer | Name | Current repository anchors |
34|| :--- | :--- | :--- |
35|| `L0_firmware_and_boot` | Firmware, boot, immutable OS delivery | `bootc` / `composefs`, stock Bazzite NVIDIA Open image, Greenboot health check; `os/Containerfile` |
36|| `L1_core_kernel` | Kernel and core OS primitives | Stock Bazzite kernel (`sched_ext` `scx_lavd`, MGLRU, Landlock, SELinux); no `cache_ext`/`gpu_ext` in production |
37|| `L2_drivers_and_hal` | Drivers, GPU/display, hardware probe | NVIDIA Open driver, `ai-hw-probe` -> `/run/ai-os/hardware.json`, D3cold/display rules |
38|| `L3_system_services_and_ipc` | systemd services, IPC, policy | `ai-osd` newline-delimited JSON-RPC on `/run/ai-os/ai-osd.sock`, systemd slices/hardening, `os/nftables/` airgap |
39|| `L4_ai_inference_and_compiler_plane` | Local inference and model execution | Native `ai-gpu-router.service` (`llama-server` `:8080`, `--models-max 1`), `ai-cpu-router.service` (`:8081`), pinned `llama.cpp` CUDA build, calibrated model matrix |
40|| `L5_semantic_context_and_memory_plane` | Memory, knowledge, provenance | Pure-`std` memory scoring; planned embedded SQLite FTS5 + `sqlite-vec` in `ai-osd`; `knowledge/packs/` and trust-labelled research archives |
41|| `L6_agent_control_plane_and_desktop_perception` | Agent control, supervision, perception | Deterministic `IntentGate`, 3-strike circuit breaker, named-human supervision gates, HUD status helpers; no autonomous GUI automation in production |
42|| `L7_display_shell_and_apps` | Desktop, shell, dashboards, apps | Hyprland + Quickshell HUD (`hud/`), Node/Express Studio dashboard (`studio/`, `:3000`), legacy Forge headless API (`tools/ai_forge/`, `:8795`) outside the OS image |
43|
44|### 2. Use three capability tiers; production defaults to the lightweight core
45|
46|| Tier | Contents | Admission gate |
47|| :--- | :--- | :--- |
48|| **Lightweight core (production)** | Stock Bazzite NVIDIA Open base, pure-`std` `ai-osd-core`, thin Rust daemons, native `llama.cpp` routers, deterministic `IntentGate`, embedded memory plan, systemd hardening | Existing accepted ADRs and invariants; no new unmeasured resident processes |
49|| **On-demand intelligence** | Calibrated local models from `benchmarks/models.manifest.json`, existing Studio/HUD read-only surfaces, supervision/gateway policy, single resident GPU model | Already implemented or separately gated by existing contracts; measurement hooks required for changes |
50|| **Advanced / experimental (lab only)** | Bazzite-DX comparison, NVIDIA DMEM cgroup integration, rootless Podman Quadlets (with explicit `Internal=true` and proven egress denial), MCP `2026-07-28` adapter, Wayland portal/headless automation, additional sandbox frameworks, alternative inference/vector runtimes | Disposable VM/lab validation, measured VRAM/RSS/disk/latency, rollback plan, new/updated ADR, and named human approval before promotion |
51|
52|Experimental items stay out of `os/Containerfile`, `tools/ai_forge/layers.py` profile rendering, and production systemd units until their gates pass.
53|
54|### 3. Preserve the production baseline and frozen contracts
55|
56|- **Base and kernel:** Keep `ghcr.io/ublue-os/bazzite-nvidia-open:stable` (`os/Containerfile:36`, `tools/ai_forge/layers.py:177`) and the stock kernel. Do not introduce `cache_ext`, out-of-tree `gpu_ext`, or a Bazzite-DX production base in this build pass.
57|- **Hardware envelopes:** Preserve 5,300 MB internal-display / 4,800 MB external-display VRAM caps, 13,500 MB host RAM ceiling, one resident GPU model, dynamic split-SMT CPU affinity, D3cold rule, and 0 MB AI VRAM gaming target. Gaming yield remains explicit `POST http://127.0.0.1:8080/models/unload` (500 ms timeout) -> `systemctl stop ai-gpu-router.service` -> verify 0 MB AI VRAM. Never claim 312 us eviction or substitute unmeasured DMEM behavior.
58|- **Filesystem contract:** Canonical mutable state stays under `/var/lib/ai-os/{models,loras,skills,memory,kv-cache,snapshots}` declared via `/usr/lib/tmpfiles.d/ai-os.conf`; never write `/usr/etc` or populate `/var/cache` at build time. `bootc container lint` remains required.
59|- **Declarative generator:** `tools/ai_forge/layers.py` is the single source for `os/Containerfile`. Edit the generator and render LF output with `python scripts/validate.py --render`; never hand-edit the Containerfile or add a parallel `system_files/`/`build_files/` tree. Never copy `studio/` or `tools/` into the OS image.
60|- **Product surfaces:** `studio/` (`:3000`) is the sole dashboard. `tools/ai_forge/webapp.py` (`:8795`) is legacy headless API porcelain and is excluded from the OS image. `tools/studio_mcp.py` currently targets `http://127.0.0.1:8795`; this mismatch must be resolved and tested before claiming Studio MCP coverage or migrating protocol versions.
61|- **Greenboot:** Greenboot installation/enablement is already in the image, but good-boot, bad-boot rollback, and state-preservation runs remain **BLOCKED** until recorded on a disposable Linux VM.
62|
63|### 4. Keep `systemd-sysext` + virtiofs provisionally, pending VM evidence
64|
65|Retain the existing `Justfile` `sysext-stage`/`vm-sync` development loop and ADR-001 item 5 for now. Upstream bootc commit `6d03a2310a188c16e63e2057522ec14cacfb7fd8` (2026-11-12) changed `docs/src/bootc-filesystem.7.md` to describe sysext/confext as distribution-dependent, not categorically unsupported. On the deployed disposable Bazzite VM, record bootc/systemd/SELinux versions, run the staged extension, measure hot-reload timing, and record the result. If it fails or is unreliable, fall back to OCI candidate builds and update ADR-001 and the handoff.
66|
67|### 5. Preserve newline-delimited JSON-RPC and SDK compatibility
68|
69|Current `ai-osd` framing is newline-delimited JSON-RPC over `/run/ai-os/ai-osd.sock` (`crates/ai-osd-core/src/protocol.rs`, `crates/ai-osd/src/main.rs`, `crates/libaios`, `sdk/`). Real systemd Varlink uses NUL-terminated JSON frames and an IDL. Do not silently replace the existing wire framing. Add a regression test asserting one JSON object per newline frame and SDK round-trip before any optional, versioned Varlink adapter work.
70|
71|### 6. Keep keyless OIDC Cosign and reject unencrypted keys / unsigned production rebases
72|
73|Keep the existing keyless Cosign signing in `.github/workflows/ci-bootc.yml` (`id-token: write`, `cosign sign --yes image@digest`). Never commit `cosign.key` or store unencrypted long-lived signing keys in the repository or CI secrets. Never make an unsigned initial rebase the production path. Pin known-good deployments before changes (`ostree admin pin`), verify signatures before production rebases, and require named human approval for promotion and rollback.
74|
75|### 7. Treat MCP `2026-07-28` as an upgrade path
76|
77|The `2026-07-28` MCP revision is real: it makes requests stateless, removes the initialize handshake and `Mcp-Session-Id`, adds `server/discover` and `_meta` version/capability fields, and deprecates Roots, Sampling, Logging, and HTTP+SSE while preserving a deprecation window. Keep the current read-only `tools/studio_mcp.py` stdio integration (five read-only tools, no listener, no credentials, no mutations, no arbitrary targets) working. Before protocol migration:
78|
79|1. Decide and test whether the adapter intentionally reads legacy Forge `:8795` or should target Studio `:3000` read-only endpoints.
80|2. Pin the installed MCP SDK/protocol version and add stdio `tools/list`/`tools/call` compatibility tests.
81|3. Document any breaking gap in a research packet; do not perform a breaking replacement.
82|
83|### 8. Treat imported research as `TAINTED_EXTERNAL`
84|
85|Archive external research byte-for-byte with provenance hashes under `knowledge/packs/pack-custom-drop/enterprise-os-bazzite/` and label it `TAINTED_EXTERNAL`. Never execute its YAML, Quadlets, Containerfile snippets, or shell recipes; never feed its architecture YAML into image/profile renderers; never treat archived claims as trusted system state or approval. Any future retrieval/indexing must preserve pack id, source file/line, trust label, and review verdict, and must pass a trust-preservation regression test before wiring pack contents into runtime memory. Current code reads only `knowledge/packs.manifest.json` metadata and research documents; no automatic ingestion of pack content exists.
86|
87|### 9. Close P0 security gaps before Phase 3 or any new runtime capability
88|
89|The review found four concrete code-level gaps that take priority over adopting additional sandbox stacks (Podman, Udica CIL, Polkit, etc.):
90|
91|1. **Unix socket peer identity:** `serve_unix` (`crates/ai-osd/src/main.rs:1590`) does not obtain/verify peer credentials (`SO_PEERCRED` on Linux with an explicit non-Linux behavior).
92|2. **Server-derived taint:** Mutating RPC handlers read `tainted` and `secret_read` from request JSON with `.unwrap_or(false)` (`main.rs:1116,1157,1195,1400,1448`). Taint context must be derived server-side from trusted state; client-supplied booleans must not be able to understate taint.
93|3. **Production sandbox invocation:** `confine_ephemeral_worker()` (`crates/ai-osd-core/src/sandbox.rs:13`) has no production caller (only a unit test). Wire it into the real worker execution path and add Linux enforcement tests.
94|4. **State-root mismatch:** `is_scoped_path` (`crates/ai-osd-core/src/intent.rs:233-248`) allows `/var/lib/aios` while image, tmpfiles, and services use `/var/lib/ai-os`. Reconcile with tests and a compatibility decision.
95|
96|Each fix requires focused tests and, per `AGENTS.md`, a regression-test/ledger row in `docs/ERROR_LEDGER.md` plus a matching entry in `knowledge/lessons.jsonl` where classified as a bug fix.
97|
98|### 10. Keep Phase 2/3 gates closed until evidence exists
99|
100|`gate-2-passed` is not created. Known PR #5 blockers include DeepSource JavaScript/Python/Rust failures on run `353cdc45-c464-497d-ac6b-667be88ae95d` (latest known: 0 critical, 1 major `PYL-R0201` at `scripts/test_phase2.py:24`, 264 minor, split as Python 17, JavaScript 245, Rust 3; Docker/Shell pass; CSS/PowerShell skipped). Repository severity settings do not ignore minor findings in check status, so clearing only the major may not turn the checks green. Fix blockers without suppression, pass local CI and remote checks, then complete disposable VM/GPU validation before advancing.
101|
102|- Deterministic local logs are not Linux kernel/VM/bare-metal proof.
103|- Mark Linux kernel, VM boot/rollback, GPU yield, and live benchmarks **BLOCKED**; mark human sign-offs **AWAITING_HUMAN**.
104|- Models and tools must never approve their own promotion, rollback, or release.
105|
106|## Consequences
107|
108|- **Positive:** A single vocabulary for planning without runtime churn; production invariants remain frozen; imported research is safely archived with provenance; security gaps are explicitly prioritized; lab candidates have clear admission criteria; protocol, signing, and product surface boundaries are documented.
109|- **Costs / trade-offs:** The `systemd-sysext` loop stays provisional until VM evidence exists; MCP and Studio/Forge endpoint ownership needs cleanup; lab candidates require measured physics budgets and rollback work; the duplicate ADR-004 numbering remains for a later cleanup.
110|- **No production change by this ADR alone:** No Containerfile, generator, systemd unit, workflow, SDK, or runtime code change is authorized by acceptance of this documentation map.
111|
112|## Re-evaluate Triggers
113|
114|- bootc/Bazzite VM testing shows `systemd-sysext` reliably works or fails; update ADR-001 and dev loop accordingly.
115|- Target-hardware measurements make a lab candidate (Bazzite-DX, DMEM, rootless Quadlets, MCP 2026-07-28, alternative runtime) viable, or rule it out.
116|- P0 security gaps are fixed and verified on Linux, permitting Phase 3 planning.
117|- Hardware target changes (e.g., NPU or different GPU/RAM class) require a separate hardware profile and ADR.
118|- MCP ecosystem migration requires an adapter; preserve current clients and publish a compatibility packet first.
119|- A named human records acceptance in this ADR and in the supervision approval record.
```

### FILE: `scripts/local-ci.ps1`
```ps1
1|# Keep stderr attached to the console and propagate the native process exit code.
2|$ErrorActionPreference = 'Stop'
3|foreach ($script in Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1' -File) {
4|    $tokens = $null
5|    $parseErrors = $null
6|    $null = [System.Management.Automation.Language.Parser]::ParseFile(
7|        $script.FullName, [ref]$tokens, [ref]$parseErrors
8|    )
9|    if ($parseErrors.Count) {
10|        throw "$($script.Name): $($parseErrors -join [Environment]::NewLine)"
11|    }
12|}
13|& python "$PSScriptRoot\validate.py" @args
14|if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
15|$studio = Join-Path (Split-Path -Parent $PSScriptRoot) 'studio'
16|if (Test-Path -LiteralPath (Join-Path $studio 'node_modules')) {
17|    # Avoid npm.ps1 re-evaluating the caller's expressions in its own scope.
18|    $npm = if ($env:OS -eq 'Windows_NT') { 'npm.cmd' } else { 'npm' }
19|    & $npm --prefix $studio run check
20|    exit $LASTEXITCODE
21|}
22|Write-Host '[SKIP] studio/node_modules missing; run npm --prefix studio ci to enable Studio checks.'
23|exit 0
```

### FILE: `scripts/local-ci.sh`
```sh
1|#!/bin/sh
2|set -eu
3|exec sh "$(dirname "$0")/pre-build.sh" "$@"
```

### FILE: `scripts/pre-build.sh`
```sh
1|#!/bin/sh
2|# Usage: scripts/pre-build.sh [--preflight] [--online] [Containerfile]
3|set -eu
4|case "$(uname -s)" in
5|    MINGW*|MSYS*|CYGWIN*) python=python ;;
6|    *) python=python3 ;;
7|esac
8|exec "$python" "$(dirname "$0")/validate.py" "$@"
```

### FILE: `scripts/smoke-linux.sh`
```sh
1|#!/usr/bin/env bash
2|# Run inside the built bootc image, with sdk/python/libaios.py mounted read-only.
3|set -euo pipefail
4|
5|echo "=== Release binaries ==="
6|/usr/bin/ai-osd --demo-taint-audit
7|/usr/bin/ai-osd-pilot --demo-pilot | jq -e . >/dev/null
8|/usr/bin/ai-ctl status | jq -e . >/dev/null
9|/usr/bin/ai-ctl psi | jq -e . >/dev/null
10|/usr/bin/ai-ctl thermal --cpu 85 --gpu 60 | grep THROTTLE_BACKGROUND >/dev/null
11|/usr/bin/ai-ctl thermal --battery | grep SUSPEND_GPU_TO_D3COLD >/dev/null
12|/usr/bin/ai-ctl plan-inference --difficulty architectural --context rust | grep rust-systems >/dev/null
13|/usr/bin/ai-ctl plan-inference --difficulty long --context bash --external-monitor | grep long-context >/dev/null
14|/usr/bin/ai-hw-probe --simulate-rtx3060 >/dev/null
15|test -x /usr/bin/llama-server
16|test -x /usr/bin/llama-bench
17|test -r /usr/libexec/ai-os/gaming_yield.py
18|[[ $(< /proc/1/comm) != systemd ]]
19|
20|echo "=== Live AF_UNIX daemon and Python SDK ==="
21|/usr/bin/ai-osd --serve --socket /tmp/ai-osd.sock --runtime-dir /tmp/probe-fixture &
22|AIOSD_PID=$!
23|trap 'kill "$AIOSD_PID" 2>/dev/null || true' EXIT
24|for _ in {1..30}; do
25|    if [[ -S /tmp/ai-osd.sock ]]; then break; fi
26|    sleep 0.1
27|done
28|test -S /tmp/ai-osd.sock
29|python3 -B - <<'PY'
30|import importlib.util
31|spec = importlib.util.spec_from_file_location("libaios", "/tmp/libaios.py")
32|mod = importlib.util.module_from_spec(spec)
33|spec.loader.exec_module(mod)
34|cli = mod.AiosClient("/tmp/ai-osd.sock")
35|st = cli.get_status()
36|assert st["ok"] and st["result"]["status"] == "serving", st
37|hw = cli.probe_hardware()
38|assert hw["ok"] and hw["result"]["vram_cap_mb"] == 5300 and hw["result"]["simulated"] is True, hw
39|exfil = cli.evaluate_intent("network_connect", "evil.example:443", tainted=True, secret_read=True)
40|assert exfil["ok"] and exfil["result"]["decision"] == "DENY_SECRET_EXFILTRATION", exfil
41|yld = cli.yield_vram_for_game()
42|# This isolated pre-boot process has neither a running router nor systemd.
43|assert yld["ok"] is False and yld["result"]["yielded"] is False, yld
44|assert yld["result"]["ai_vram_mb"] is None and yld["result"]["exit_code"] != 0, yld
45|print("PASS: missing router fails closed; no live GPU measurement")
46|plan = cli.select_inference_plan(difficulty="architectural", context="crates/ai-osd/src/main.rs")
47|assert plan["ok"] and plan["result"]["preset"] == "deep-architect" and plan["result"]["lora_name"] == "rust-systems", plan
48|import pathlib
49|fixture_dir = pathlib.Path("/tmp/probe-fixture")
50|fixture_dir.mkdir(parents=True, exist_ok=True)
51|taint_file = fixture_dir / "taint.state"
52|try:
53|    taint_file.write_text("TAINT_EXTERNAL\n", encoding="utf-8")
54|    ctrl = cli.control_service("restart", "ai-gpu-router.service", tainted=False)
55|    assert ctrl["ok"] is False and ctrl["result"]["error"] == "require_human_approval", ctrl
56|    write_tainted = cli.scoped_write_file("/var/lib/ai-os/smoke.txt", "x", tainted=False)
57|    assert write_tainted["ok"] is False and write_tainted["result"]["error"] == "require_human_approval", write_tainted
58|    legacy_write = cli.scoped_write_file("/var/lib/aios/smoke.txt", "x")
59|    assert legacy_write["ok"] is False and legacy_write["result"]["error"] == "invalid_path", legacy_write
60|finally:
61|    taint_file.unlink(missing_ok=True)
62|print("PASS: live AF_UNIX libaios SDK roundtrip, server taint, and canonical /var/lib/ai-os jail")
63|PY
64|
65|echo "=== Installed yield helper: simulated router and GPU fixture ==="
66|python3 -B - <<'PY'
67|import importlib.util
68|import json
69|from unittest.mock import patch
70|
71|spec = importlib.util.spec_from_file_location("gaming_yield", "/usr/libexec/ai-os/gaming_yield.py")
72|hook = importlib.util.module_from_spec(spec)
73|spec.loader.exec_module(hook)
74|with patch.object(hook.http.client, "HTTPConnection") as connect, \
75|     patch.object(hook.subprocess, "check_output") as smi, \
76|     patch.object(hook.subprocess, "call") as service:
77|    conn = connect.return_value
78|    conn.getresponse.return_value.status = 200
79|    conn.getresponse.return_value.read.return_value = b'{"data":[{"id":"fixture","status":{"value":"loaded"}}]}'
80|    smi.return_value = "game, 2000\nllama-server, 0\n"
81|    assert hook.main("unload") == 0
82|    service.assert_not_called()
83|    request = conn.request.call_args.args
84|    assert request[:2] == ("POST", "/models/unload") and json.loads(request[2]) == {"model":"fixture"}
85|    smi.assert_called_once()
86|print("PASS: fixture verified per-model POST and zero AI memory")
87|PY
88|
89|echo "=== Shell scripts, Greenboot and assets ==="
90|for s in ai-os-boot-verify ai-os-ebpf-check ai-os-thermal-guard ai-os-checkpoint \
91|    ai-os-status ai-os-taint-badge ai-os-gaming-yield ai-os-fetch-models ai-os-lora-swap \
92|    ai-os-kv-slot ai-os-voice-ctl ai-os-zram-check ai-os-gpu-yield-test ai-os-first-boot-check \
93|    ai-os-first-boot ai-os-ghostpill-action; do
94|    test -x "/usr/bin/$s"
95|    bash -n "/usr/bin/$s"
96|done
97|/usr/bin/ai-os-lora-swap --dry-run swap 0 1.0 | jq -e . >/dev/null
98|/usr/bin/ai-os-kv-slot --dry-run clone base.bin session.bin | jq -e . >/dev/null
99|/usr/bin/ai-os-voice-ctl --dry-run status | jq -e . >/dev/null
100|/usr/bin/ai-os-zram-check --dry-run | jq -e '.ok == true and .dry_run == true' >/dev/null
101|/usr/bin/ai-os-gpu-yield-test --dry-run | jq -e '.ok == true and .dry_run == true' >/dev/null
102|/usr/bin/ai-os-first-boot-check --dry-run | jq -e '.ok == true and .dry_run == true' >/dev/null
103|test -x /usr/lib/greenboot/check/required.d/20-ai-os-health.sh
104|test ! -e /etc/greenboot/check/required.d/20-ai-os-health.sh
105|bash -n /usr/lib/greenboot/check/required.d/20-ai-os-health.sh
106|/usr/lib/greenboot/check/required.d/20-ai-os-health.sh --dry-run | jq -e '.ok == true and .dry_run == true' >/dev/null
107|test -f /usr/share/ai-os/boot-system-prompt.txt
108|jq -e '.additionalProperties == false' /usr/share/ai-os/goals.schema.json >/dev/null
109|rpm -q greenboot
110|systemctl is-enabled greenboot-healthcheck.service
111|systemctl is-enabled ai-os-first-boot.service
112|grep -q "/var/lib/ai-os/skills/candidates" /usr/lib/tmpfiles.d/ai-os.conf
113|test -x /usr/bin/ai-os-ghostpill
114|/usr/bin/ai-os-ghostpill --demo | jq -e . >/dev/null
115|/usr/bin/ai-os-ghostpill-action --dry-run approve req-1 | jq -e . >/dev/null
116|for s in ai-os-boot-verify ai-os-ebpf-check ai-os-status ai-os-taint-badge ai-os-thermal-guard; do
117|    out=$("/usr/bin/$s")
118|    echo "$s: $out"
119|    jq -e . <<< "$out" >/dev/null
120|done
121|
122|echo "=== Systemd units, nftables, PipeWire and tmpfiles ==="
123|for u in ai-core.slice ai-hw-probe.service ai-hw-probe-refresh.service ai-osd.service ai-cpu-router.service ai-gpu-router.service \
124|    ai-os-first-boot.service ai-os-airgap.service ai-os-thermal-guard.service \
125|    ai-os-thermal-guard.timer ai-os-ghostpill.service; do
126|    test -f "/usr/lib/systemd/system/$u"
127|done
128|test -f /usr/lib/systemd/system/sshd.service.d/10-ai-os-keyonly.conf
129|test -f /etc/ssh/sshd_config.d/99-ai-os-keyonly.conf
130|grep -q "/run/ai-os" /usr/lib/tmpfiles.d/ai-os.conf
131|# The voice unit references a binary that is not shipped in this profile.
132|test ! -e /usr/lib/systemd/system/ai-voice.service
133|test -f /etc/nftables/ai-os-airgap.nft
134|command -v nft >/dev/null || test -x /usr/sbin/nft
135|grep -q 'oifname "lo" accept' /etc/nftables/ai-os-airgap.nft
136|grep -q 'landlock' /usr/lib/bootc/kargs.d/20-ai-os.toml
137|test -f /etc/containers/registries.d/ai-os-sigstore.yaml
138|test -f /usr/share/ai-os/cosign-policy.template.json
139|test -f /usr/share/ai-os/lora-adapters.manifest.json
140|test -f /etc/skel/.config/pipewire/pipewire.conf.d/90-ai-os-voice-duck.conf
141|test -f /usr/lib/bootc/kargs.d/20-ai-os.toml
142|test -f /usr/lib/sysctl.d/99-ai-os-vm.conf
143|test -f /usr/lib/systemd/zram-generator.conf.d/99-ai-os-zram.conf
144|test -f /usr/share/ai-os/cpu-cocktails.json
145|test -f /usr/share/ai-os/hud/MorphogenicShell.qml
146|test -f /usr/share/ai-os/hud/shaders/morphogenic_membrane.frag
147|test -s /usr/share/ai-os/hud/shaders/morphogenic_membrane.frag.qsb
148|grep -q "kv-cache" /usr/lib/tmpfiles.d/ai-os.conf
149|grep -q "loras" /usr/lib/tmpfiles.d/ai-os.conf
150|grep -q "snapshots" /usr/lib/tmpfiles.d/ai-os.conf
151|echo "ALL PRE-BOOT LINUX SMOKE CHECKS PASSED"
```

### FILE: `scripts/validate.py`
```py
1|"""Shared Windows/Linux pre-push and pre-build checks. Requires Python 3.12+."""
2|
3|import argparse
4|import difflib
5|import json
6|import os
7|import re
8|import shlex
9|import shutil
10|import subprocess
11|import sys
12|from pathlib import Path, PurePosixPath
13|
14|ROOT = Path(__file__).resolve().parents[1]
15|DEFAULT = ROOT / "os" / "Containerfile"
16|
17|
18|def render_default() -> str:
19|    if str(ROOT) not in sys.path:
20|        sys.path.insert(0, str(ROOT))
21|    from tools.ai_forge.layers import ProfileManager, render_containerfile
22|
23|    return render_containerfile("default", ProfileManager(ROOT).load_layers("default"))
24|
25|
26|def copy_option(args: str) -> tuple[str, str]:
27|    """Consume one leading COPY option without splitting the remaining source list."""
28|    token, *rest = args.split(maxsplit=1)
29|    remaining = rest[0] if rest else ""
30|    flag, equals, value = token.partition("=")
31|    if flag in ("--link", "--parents"):
32|        if equals and value not in ("true", "false"):
33|            raise ValueError(f"invalid COPY boolean: {token}")
34|        return flag, remaining
35|    if flag not in ("--from", "--chown", "--chmod", "--exclude"):
36|        raise ValueError(f"unsupported COPY flag: {flag}")
37|    if not equals and remaining:
38|        value, *rest = remaining.split(maxsplit=1)
39|        remaining = rest[0] if rest else ""
40|    if not value or value.startswith("--"):
41|        raise ValueError(f"missing COPY value for {flag}")
42|    return flag, remaining
43|
44|
45|def copy_arguments(args: str) -> tuple[bool, list[str]]:
46|    """Parse the COPY forms used by our images, preserving JSON and quoted paths."""
47|    from_stage = False
48|    while args.startswith("--"):
49|        flag, args = copy_option(args)
50|        from_stage |= flag == "--from"
51|    paths = json.loads(args) if args.startswith("[") else shlex.split(args)
52|    if not isinstance(paths, list) or len(paths) < 2 or not all(
53|        isinstance(p, str) and p for p in paths
54|    ):
55|        raise ValueError("COPY requires source(s) and a destination")
56|    return from_stage, paths[:-1]
57|
58|
59|def validate_copy_source(source: str, root: Path) -> None:
60|    """Validate one Containerfile COPY source and reject Product B paths."""
61|    # Docker resolves a leading slash relative to the build context.
62|    path = PurePosixPath(source.lstrip("/"))
63|    if ".." in path.parts or "\\" in source or ":" in source:
64|        raise ValueError(f"invalid COPY source: {source}")
65|    if path.parts and path.parts[0] in ("studio", "tools"):
66|        raise ValueError(f"Product B path forbidden in OS Containerfile: {source}")
67|    if path.parts and not any(root.glob(path.as_posix(), case_sensitive=True)):
68|        raise ValueError(f"COPY source not found: {source}")
69|
70|
71|def validate_copies(text: str, root: Path) -> tuple[int, int]:
72|    local = stages = 0
73|    # Join continuations before looking for instructions; never expand globs in a shell.
74|    for line in re.sub(r"\\[ \t]*\n", "", text).splitlines():
75|        parts = line.strip().split(maxsplit=1)
76|        if not parts or parts[0].upper() != "COPY":
77|            continue
78|        from_stage, sources = copy_arguments(parts[1] if len(parts) == 2 else "")
79|        if from_stage:
80|            stages += 1
81|            continue
82|        local += 1
83|        for source in sources:
84|            validate_copy_source(source, root)
85|    if not local and not stages:
86|        raise ValueError("no COPY instructions found")
87|    return local, stages
88|
89|
90|def check_containerfile(path: Path) -> None:
91|    data = path.read_bytes()
92|    if b"\r" in data:
93|        raise ValueError(f"{path}: CR/CRLF found; use LF")
94|    text = data.decode("utf-8")
95|    local, stages = validate_copies(text, ROOT)
96|    if path == DEFAULT:
97|        expected = render_default()
98|        if expected != text:
99|            diff = difflib.unified_diff(
100|                text.splitlines(keepends=True), expected.splitlines(keepends=True),
101|                fromfile="os/Containerfile", tofile="render_containerfile(default)",
102|            )
103|            sys.stderr.writelines(diff)
104|            raise ValueError("os/Containerfile differs from the default profile")
105|    print(f"Checked {path.name}: {local} local COPY instructions, {stages} from other stages.")
106|
107|
108|def find_bash() -> str:
109|    if os.name == "nt":
110|        # Prefer Git Bash over the Windows System32 WSL launcher.
111|        git = shutil.which("git")
112|        if git:
113|            bash = Path(git).resolve().parents[1] / "bin" / "bash.exe"
114|            if bash.is_file():
115|                return str(bash)
116|        bash = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git/bin/bash.exe"
117|        if bash.is_file():
118|            return str(bash)
119|    if bash_path := shutil.which("bash"):
120|        return bash_path
121|    raise FileNotFoundError("Bash is required for the fixtures. On Windows install Git for Windows.")
122|
123|
124|def executable(name: str) -> str:
125|    """Preserve tool symlinks (e.g. cargo -> rustup) when locating a command."""
126|    path = shutil.which(name)
127|    if not path or not Path(path).is_absolute():
128|        raise FileNotFoundError(f"Cannot locate {name} on an absolute PATH entry")
129|    return path
130|
131|
132|def run(command: str, *args: str) -> None:
133|    print("==>", command, *args, flush=True)
134|    subprocess.run([executable(command), *args], check=True, cwd=ROOT)
135|
136|
137|def lint(tool: str, *args: str) -> None:
138|    # Optional tools may be installed for this clone without changing the user PATH.
139|    search_path = os.pathsep.join((str(ROOT / ".git" / "ai-os-tools"), os.environ["PATH"]))
140|    path = shutil.which(tool, path=search_path)
141|    if path:
142|        run(path, *args)
143|    else:
144|        print(f"[SKIP] {tool} unavailable")
145|
146|
147|def preflight(path: Path) -> None:
148|    check_containerfile(path)
149|    entries = subprocess.check_output([executable("git"), "ls-files", "-z", "--eol"], cwd=ROOT)
150|    for entry in entries.split(b"\0"):
151|        flags, _, name = entry.partition(b"\t")
152|        if any(flag in flags.split() for flag in (b"i/crlf", b"i/mixed", b"w/crlf", b"w/mixed")):
153|            raise ValueError(f"{os.fsdecode(name)}: CRLF or mixed line endings in Git index or checkout")
154|
155|    bash = find_bash()
156|    scripts = sorted(
157|        p.relative_to(ROOT).as_posix()
158|        for pattern in ("os/**/*.sh", "hud/*.sh", "scripts/*.sh")
159|        for p in ROOT.glob(pattern)
160|    )
161|    scripts.append(".githooks/pre-push")
162|    for script in scripts:
163|        subprocess.run([bash, "--noprofile", "--norc", "-n", script], cwd=ROOT, check=True)
164|    print(f"Checked syntax of {len(scripts)} shell scripts with {bash}.")
165|    lint("shellcheck", *scripts)
166|    lint("actionlint")
167|    lint("hadolint", str(path))
168|    if linux_buildx_available():
169|        run("docker", "buildx", "build", "--check", "-f", str(path), ".")
170|    else:
171|        print("[SKIP] Linux Docker Buildx unavailable")
172|
173|
174|def linux_buildx_available() -> bool:
175|    if not shutil.which("docker"):
176|        return False
177|    docker = executable("docker")
178|    if os.name == "nt":
179|        engine = subprocess.run(
180|            [docker, "info", "--format", "{{.OSType}}"],
181|            capture_output=True, text=True, check=False, timeout=20,
182|        )
183|        if engine.returncode or engine.stdout.strip() != "linux":
184|            return False
185|    return subprocess.run(
186|        [docker, "buildx", "version"], stdout=subprocess.DEVNULL, check=False
187|    ).returncode == 0
188|
189|
190|def check_base_images(path: Path) -> None:
191|    engines = [executable(engine) for engine in ("docker", "podman") if shutil.which(engine)]
192|    text = path.read_text(encoding="utf-8")
193|    for image in re.findall(r"^FROM\s+([^\s-]\S*)", text, re.IGNORECASE | re.MULTILINE):
194|        if not any(
195|            subprocess.run(
196|                [engine, "manifest", "inspect", image], stdout=subprocess.DEVNULL, check=False
197|            ).returncode == 0
198|            for engine in engines
199|        ):
200|            print(f"[WARN] Could not verify base image: {image}", file=sys.stderr)
201|
202|
203|def main() -> None:
204|    parser = argparse.ArgumentParser(description=__doc__)
205|    parser.add_argument("containerfile", nargs="?", type=Path, default=DEFAULT)
206|    parser.add_argument("--render", action="store_true", help="print the generated default image definition")
207|    parser.add_argument("--preflight", action="store_true", help="only check image inputs and shell scripts")
208|    parser.add_argument("--online", action="store_true", help="also check base images (advisory)")
209|    args = parser.parse_args()
210|    if args.render:
211|        sys.stdout.buffer.write(render_default().encode("utf-8"))
212|        return
213|    if sys.version_info < (3, 12):
214|        parser.error("use Python 3.12 or newer")
215|    path = args.containerfile.resolve()
216|    preflight(path)
217|    if args.online:
218|        check_base_images(path)
219|    if args.preflight:
220|        return
221|
222|    run("cargo", "check", "--workspace", "--locked")
223|    run("cargo", "clippy", "--workspace", "--locked", "--all-targets", "--", "-D", "warnings")
224|    run("cargo", "test", "--workspace", "--locked")
225|    # This also builds the daemon executable used by the SDK integration tests.
226|    run("cargo", "run", "--locked", "-q", "-p", "ai-osd", "--", "--demo-taint-audit")
227|    run(find_bash(), "os/scripts/test_ai-os-gpu-yield-test.sh")
228|    for suite in ("scripts", "benchmarks", "tools/ai_forge/tests"):
229|        run(sys.executable, "-m", "unittest", "discover", "-s", suite, "-v")
230|    run(sys.executable, "benchmarks/bench_matrix.py", "--dry-run")
231|    print("All required local checks passed.")
232|
233|
234|if __name__ == "__main__":
235|    try:
236|        main()
237|    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
238|        sys.exit(f"[FAIL] {error}")
```
