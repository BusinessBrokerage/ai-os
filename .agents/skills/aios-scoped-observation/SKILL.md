---
name: aios-scoped-observation
description: >-
  Use this skill when editing, reviewing, compiling, or verifying files under
  tools/ai_forge/fixtures/scoped_observation/, including WebAuthn issuer/enrollment,
  exit observer, lease liveness, owner window, protected deployment config, or
  staging scripts.
---

# AI-OS Scoped Observation Contracts & Verification

## Hard Security Invariants
- **Returned clientDataJSON check:** Both `issuer.cpp` and `enrollment.cpp` must compare WebAuthn-returned `pbClientDataJSON` bytes against the locally constructed `clientDataJSON` before hashing or verifying signatures (`issuer_policy::returned_client_data_valid`). Fail closed if the SDK header lacks v6/v8 fields when the runtime reports them.
- **Split exit liveness:** Never hardcode `controller_live = true` across exit phases. `after_actor_exit` runs in-controller (`controller_live = true`); `after_controller_exit` (`controller_live = false`) is valid only via the out-of-process `ControllerExitObserver`.
- **Enrollment & SID binding:** WebAuthn registration (`enroll.exe`) must verify RP and challenge, enforce strict CBOR/COSE/packed/TPM 2.0 attestation and ES256 key parsing, and bind stored credentials to the Windows user SID.
- **Acyclic build hash DAG:** Build `observer.exe` first so the controller pins the observer's hash without circular dependencies.
- **Visible owner window & Unicode:** Use `MAKEINTRESOURCEW(32512)` (not `IDC_ARROW` under mixed charset) and compile with `/DUNICODE /D_UNICODE` in MSVC tests.
- **SDK version guards:** Guard `WEBAUTHN_ASSERTION_VERSION_6` and `WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_8` with `#if defined(...)` and fail closed on newer `dwVersion`.
- **Include order:** `windows_service_w3b_native_sampling_parent_candidate.cpp` lacks an include guard and defines `WIN32_LEAN_AND_MEAN`/`NOMINMAX`; include it before `<windows.h>`.

## Verification
- **Linux pure C++ strict compile/run:** Compile pure unit tests with `g++ -std=c++17 -Wall -Wextra -Wconversion -Wsign-conversion -Werror` to catch MSVC `/W4 /WX` issues (such as C4244 narrowing conversions).
- **Windows MSVC x64:** Rely on GitHub Actions `test-windows` (`test_scoped_observation_compile_and_link_only` compiles and links all native targets without executing them; pure tests and PowerShell AST checks run).

## Separate Native Execution Gate
- **NEVER** auto-execute native `enroll.exe`, non-`-DryRun` `stage_scoped_observation.ps1`, `controller.exe`, or `observer.exe` from CI or agent sessions.
- **NEVER** fabricate credentials, enrollment records, deployment configs, or live receipts.
- Owner's manual Windows 11 sequence remains separately gated: (1) offline `enroll.exe <path>`, (2) elevated `stage_scoped_observation.ps1 -RunId <32-hex> -EnrollmentRecordPath <path>` (`-DryRun` first), (3) independent review of staged hashes/manifest/closure and explicit authorization before launching `C:\Program Files\AIOSObservationHost\observer.exe`.
