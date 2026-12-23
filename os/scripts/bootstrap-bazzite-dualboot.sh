#!/usr/bin/env bash
# AI-OS v2.4 — Dual-Boot Bazzite (nvidia-open) Stage 0 -> Stage 1 Bootstrap
# Run on a freshly installed Bazzite / Fedora Atomic dual-boot partition (RTX 3060 / i7-11800H).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

echo "=== 1. Hardware & Filesystem Checks ==="
if command -v nvidia-smi >/dev/null 2>&1; then
  nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader
else
  echo "[WARN] nvidia-smi not found — ensure Bazzite nvidia-open image is booted."
fi

df -T /var | tail -n 1
echo "Physical SMT core map (first 8 CPUs):"
head -n 1 /sys/devices/system/cpu/cpu[0-7]/topology/core_cpus_list 2>/dev/null || true

echo "=== 1b. Kernel Args & BPF_LSM Check ==="
if command -v rpm-ostree >/dev/null 2>&1; then
  sudo rpm-ostree kargs --append-if-missing=intel_pstate=passive
  sudo rpm-ostree kargs --append-if-missing=psi=1
  echo "[OK] Ensured intel_pstate=passive and psi=1 (scx_lavd + PSI eviction)."
else
  echo "[INFO] rpm-ostree not found — ensure intel_pstate=passive and psi=1 are set in bootloader kargs."
fi
if [[ -r /proc/cmdline ]]; then
  CMDLINE="$(cat /proc/cmdline)"
  if [[ "$CMDLINE" =~ lsm=[^[:space:]]*bpf ]]; then
    echo "[OK] BPF_LSM is active in /proc/cmdline."
  else
    echo "[WARN] 'bpf' not detected in /proc/cmdline lsm=. Enable lsm=...,bpf via rpm-ostree kargs for Stage 1 BPF_PROG_TYPE_LSM."
  fi
fi

echo "=== 2. Verify Mutable Directories ==="
sudo mkdir -p /var/lib/ai-os/{models,skills,memory}
sudo mkdir -p /run/ai-os

echo "=== 3. Build llama.cpp (CUDA sm_86 + AVX-512 VNNI + Flash Attention) if missing ==="
if ! command -v llama-server >/dev/null 2>&1; then
  LLAMA_DIR="${HOME}/src/llama.cpp"
  if [[ ! -d "$LLAMA_DIR" ]]; then
    mkdir -p "$(dirname "$LLAMA_DIR")"
    git clone --depth 1 https://github.com/ggml-org/llama.cpp.git "$LLAMA_DIR"
  fi
  cmake -S "$LLAMA_DIR" -B "$LLAMA_DIR/build" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DGGML_CUDA=ON \
    -DCMAKE_CUDA_ARCHITECTURES=86 \
    -DGGML_AVX512=ON \
    -DGGML_AVX512_VNNI=ON \
    -DGGML_FLASH_ATTN=ON \
    -DBUILD_SHARED_LIBS=OFF
  cmake --build "$LLAMA_DIR/build" --target llama-server llama-bench -j"$(nproc)"
  echo "[OK] Built llama-server & llama-bench in ${LLAMA_DIR}/build/bin/"
else
  echo "[OK] llama-server already installed: $(command -v llama-server)"
fi

echo "=== 4. Build AI-OS Rust Engine & Run Hardware Probe ==="
cargo build --release --workspace
sudo ./target/release/ai-hw-probe --out-dir /run/ai-os
cat /run/ai-os/hardware.json

echo "=== Next Steps ==="
echo "  1. Download & SHA256-verify models:  bash os/scripts/fetch_models.sh"
echo "  2. Run Stage 0 live benchmark:       python3 benchmarks/bench_matrix.py --live"
echo "  3. Launch AI-OS Studio (:8795):      python3 tools/ai-forge.py serve --port 8795 --open"
