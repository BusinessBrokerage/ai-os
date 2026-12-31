FROM docker.io/library/rust:1.100.1-slim-trixie AS rust-toolchain
FROM docker.io/library/debian:trixie-slim AS builder-base
ENV CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup PATH=/usr/local/cargo/bin:$PATH
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential ca-certificates clang-19 git libclang-19-dev libelf-dev \
    pkg-config python3 shellcheck systemd zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*
COPY --from=rust-toolchain /usr/local/cargo/ /usr/local/cargo/
COPY --from=rust-toolchain /usr/local/rustup/ /usr/local/rustup/
RUN rustc --version | grep -F 'rustc 1.100.1 ' && cargo --version \
    && python3 -c 'import sys; assert sys.version_info >= (3, 12)' \
    && clang-19 --version && shellcheck --version && systemd-analyze --version
WORKDIR /workspace
