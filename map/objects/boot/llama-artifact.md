# Decoupled `llama.cpp` Artifact (`os/Containerfile.llama`)

- **Identity:** Prebuilt, Cosign-signed static CUDA `llama-server`/`llama-bench` OCI artifact pinned to exact commit SHA `1d113fe07aaf9ab8cd2348b386df10c6df711374`.
- **Why this shape:** Avoids ~25-35 min NVCC rebuilds on every OS/Rust PR. Keeps `GGML_STATIC=ON -DBUILD_SHARED_LIBS=OFF` (because `GGML_BACKEND_DL=ON` breaks static cuBLAS and `libcublas.so.12` is absent on Bazzite) while using portable `AVX2/FMA/F16C` instead of `AVX-512` to prevent `SIGILL`.
- **Shape:**
  - `os/Containerfile.llama` & `tools/ai_forge/layers.py:170`: `CMAKE_CUDA_ARCHITECTURES=86`, `GGML_AVX2=ON`, `GGML_FMA=ON`, `GGML_F16C=ON`, `GGML_CUDA_FA_QUANTS="q4_0-q4_0;q8_0-q8_0;q8_0-q4_0;q8_0-q5_0;f16-f16;bf16-bf16"`, `GGML_CUDA_NCCL=OFF`.
  - `.github/workflows/build-llama-artifact.yml` guards pushes/signs strictly to `main`/`master`/`refs/tags/v*` so feature branches cannot poison Cosign OIDC verification.
- **Connected to:** `bootc-image.md` (`--build-context llama-builder=docker-image://...`), `ci-workflows.md`.
- **If you change this:**
  - **Hits:** `tools/ai_forge/layers.py`, `os/Containerfile`, `projects/default/layers.manifest.json`, `test_layers.py`, `test_preboot_gates.py`, `test_bench_matrix.py`.
  - **Does not hit:** `studio/`, `crates/`.
- **Surfaces:** Published to `ghcr.io/businessbrokerage/ai-os-llama:<sha12>-sm86`.
- **See:** `os/Containerfile.llama`, `.github/workflows/build-llama-artifact.yml`.
