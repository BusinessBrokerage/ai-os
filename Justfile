# AI-OS v2.4 Justfile — Cross-Platform Dev, Test, sysext & bootc Recipes

set shell := ["sh", "-cu"]

# Default: run fast checks
default: local-ci

# Run zero-token local CI suite (Linux/sh)
local-ci:
	sh ./scripts/local-ci.sh

# Type-check pure-Rust workspace (works on Windows/macOS/Linux without C deps)
check:
	cargo check --workspace

# Fast check: only check binaries (faster than full workspace check)
check-bins:
	cargo check --bins

# Run clippy for performance and correctness linting
clippy:
	cargo clippy --workspace -- -D warnings

# Run Rust unit tests (requires host linker)
test:
	cargo test --workspace

# Run Stage 0 benchmark gate unit tests
test-bench:
	python -m unittest discover -s benchmarks -v

# Run ai-forge orchestration engine unit tests
test-forge:
	python -m unittest discover -s tools/ai_forge/tests -v

# List queued local AI build tickets
forge-list:
	python tools/ai-forge.py list

# Run up to 4 pending tickets against leased local gateway (:12349)
forge-batch LIMIT="4":
	python tools/ai-forge.py batch --limit {{LIMIT}} --backend local

# Dry-run Stage 0 model matrix Go/No-Go evaluator
bench-dry:
	python benchmarks/bench_matrix.py --dry-run

# Live Stage 0 benchmark on target Linux RTX 3060 laptop
bench:
	python benchmarks/bench_matrix.py --manifest benchmarks/models.manifest.json --live

# Simulate RTX 3060 hardware probe (internal display, AC power)
probe-sim:
	cargo run -p ai-hw-probe -- --simulate-rtx3060 --out-dir target/sim-run-ai-os

# Stage compiled Linux binaries into a systemd-sysext tree for ~20-30s hot-reload
sysext-stage:
	cargo build --release --workspace --locked --features ai-osd/linux-baremetal
	mkdir -p target/sysext/ai-os/usr/bin target/sysext/ai-os/usr/lib/extension-release.d
	cp target/release/ai-osd target/release/ai-osd-pilot target/release/ai-hw-probe target/release/ai-ctl target/sysext/ai-os/usr/bin/
	printf "ID=_any\nEXTENSION_RELOAD_MANAGER=1\n" > target/sysext/ai-os/usr/lib/extension-release.d/extension-release.ai-os

# Sync staged sysext to a running dev VM via virtiofs (override VM_HOST as needed)
vm-sync VM_HOST="ai-os-dev":
	ssh {{VM_HOST}} "sudo ln -sfn /run/virtiofs-sysext/ai-os /run/extensions/ai-os && sudo systemd-sysext refresh"

# Run pre-build validation before container builds
pre-build:
	sh ./scripts/pre-build.sh

# Build immutable bootc OCI image locally
bootc-build TAG="localhost/ai-os:dev":
	podman build --target os-final -f os/Containerfile -t {{TAG}} .

# Generate bootable ISO via bootc-image-builder (Linux host with privileged podman)
iso-build TAG="localhost/ai-os:dev":
	mkdir -p target/iso
	sudo podman run --rm -it --privileged --pull=newer \
		--security-opt label=type:unconfined_t \
		-v ./target/iso:/output \
		-v /var/lib/containers/storage:/var/lib/containers/storage \
		quay.io/centos-bootc/bootc-image-builder:latest \
		--type iso --local {{TAG}}
