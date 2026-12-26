# Google AI Mode → Studio handoff — 24 Dec 2026

Google AI Mode in the existing AI-OS notebook returned a five-task candidate plan. It is advisory, not a test result. No API billing, browser cookies, private source files, or credentials were transmitted; one user-authorized browser prompt asked for public technical guidance.

| Google review | Studio tracking | Current evidence |
|---|---|---|
| Mandatory Qt shader baker | L-100, L-101 | local Qwen generated script; supervisor fixed path fallback and stale output; fixture tests |
| Linux Rust feature paths | L-101, L-102 | config uses explicit feature; Linux compiler gate before image build |
| Pinned llama.cpp | L-101, L-102 | git ls-remote verified upstream SHA 1d113fe07aaf9ab8cd2348b386df10c6df711374; actual ABI/CLI compatibility remains candidate build evidence |
| Greenboot path/day-one no-model behavior | L-97 | fixture matrix; dry-run deliberately simulated, not live model-free proof |
| Real kernel/VM security and rollback | L-98, L-99 | open release blockers |

Candidate-only CI builds on sprint branches and uses no image publication, no physical disk installation, and no stable tag. Source references: https://doc.qt.io/qt-6/qtshadertools-qsb.html ; https://doc.rust-lang.org/cargo/reference/features.html ; https://github.com/ggml-org/llama.cpp/blob/1d113fe07aaf9ab8cd2348b386df10c6df711374/ggml/src/ggml-cuda/CMakeLists.txt ; https://github.com/fedora-iot/greenboot-rs ; https://docs.fedoraproject.org/en-US/bootc/getting-started/

Roundtrip policy: Google proposes; Dot checks sources and scope, creates app tickets; Qwen writes bounded candidates; deterministic tests decide; Google receives factual build and task status, never self-approval. Browser UI is a supervised exchange, not a continuous authenticated API.
