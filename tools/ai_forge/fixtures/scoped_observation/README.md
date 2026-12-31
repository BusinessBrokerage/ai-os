# Observation approval and exit verification

The fixture covers one ordinary controller, one protected actor, one inert child artifact, and the independent parent host (`observer.exe`) that launches and retains the original controller process handle. Exit 46 records an intentional stop. No receipt authorizes dispatch.

## Trust boundary

The parent (`observer_host.cpp`) creates a real visible foreground Win32 `OwnerWindow` (`owner_window.hpp`), verifies its own protected binary at `Program Files/AIOSObservationHost/observer.exe`, loads the protected `ProgramData/AIOSObservationDeployment/deployment-config.txt` and `ProgramData/AIOSObservationEnrollment/owner-enrollment.txt`, verifies loaded System32 modules against `dependency-closure.txt`, launches the pinned controller, retains its original non-inheritable process handle, and calls `approve_and_observe` on the owner window's thread.

A prior offline enrollment (`enroll_main.cpp` / `enrollment.cpp`) binds the live Windows account SID to the platform ES256 credential ID and 64-byte X/Y NIST P-256 public key for `aios-observation.localhost` (`AIOS_OBSERVATION_ENROLLMENT_V1`). Registration enforces `WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM`, user verification required, ES256 only, direct attestation, CBOR parsing rejecting non-minimal/indefinite encodings and duplicate/unknown keys, `"packed"` or `"tpm"` attestation format (rejecting `"none"`), TPM 2.0 `certInfo`/`pubArea` consistency, exact returned `clientDataJSON` verification before hashing (when exposed by the API version), and CNG signature verification. Manufacturer X.509 CA root chain pinning, X.509 certificate metadata/validity/EKU checks, and TPM `pubArea.objectAttributes` flag validation are not performed here; `"packed"` self-attestation is also accepted. Those checks must be added or reviewed offline if hardware manufacturer provenance is required beyond OS-protected enrollment.

At assertion time, `issuer.cpp` validates the assertion structure version/flags/extensions/transport, compares returned `pbClientDataJSON` bytes against the exact canonical JSON built locally via `issuer_policy::returned_client_data_valid` before hashing or checking the ECDSA signature, enforces strict DER round-trip with non-zero `r`/`s`, and verifies `STATUS_SUCCESS` (`== 0`) from CNG. The transaction display depends on the trusted parent UI; WebAuthn verifies credential control and does not attest the screen.

## Phase and liveness semantics

`ObservationPhase` distinguishes `before_elevation`, `active_actor`, `after_actor_exit`, and `after_controller_exit`:

- On the in-process controller lease (`BoundLease::verify`), `lease_phase_valid` derives `controller_live` (`true` for `before_elevation`, `active_actor`, and `after_actor_exit`) and rejects `after_controller_exit`.
- Post-controller-exit absence (`controller_live == false`) is verified solely by the independent parent's `ControllerExitObserver::observe_once()` after the retained controller process handle signals exit code 46.

## Deployment and verification

- Ordinary closed build: `controller.cpp` + `closed_host.cpp`.
- Unprovisioned review build: `approved_controller.cpp` + `unprovisioned.cpp` (empty pins, always denies).
- Provisioned review build: `approved_controller.cpp` + `provisioned_deployment.cpp` (compile-time `AIOS_REVIEWED_*` pins checked via `static_assert`).
- Observer stub link harness: `test_parent.cpp` + `issuer.cpp` (empty enrollment, always exits 47).
- Protected observer host: `observer_host.cpp` + `issuer.cpp` + `enrollment.cpp` + `provisioned_enrollment.cpp`.
- Offline enrollment tool: `enroll_main.cpp` + `enrollment.cpp`.
- Two-phase build and staging script: `stage_scoped_observation.ps1` (supports `-DryRun`; builds Phase A artifacts and `dependency-closure.txt`, builds Phase B controller pinned to Phase A hashes, stages protected `Program Files` and `ProgramData` files atomically with exact SDDL `O:BAD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;;0x1200a9;;;BU)`, verifies hashes, and never launches any binary).

The `dependency-closure.txt` file lists allowed System32 DLLs, one lowercase basename, one space, and its lowercase SHA-256 per LF-terminated line. Each participant checks loaded modules against the reviewed closure at checkpoints. Snapshots cannot prove continuous loader integrity. Virtual API-set forwarders are resolved by Windows to real System32 DLLs, so the generated closure must be reviewed offline against actual Windows load behavior before launch.

## CI vs live native gate

CI compiles and links all native images without executing them, executes only pure in-memory C++17 contract tests (`test_enrollment.cpp`, `test_deployment.cpp`), runs static review guard checks, and parses `stage_scoped_observation.ps1` AST syntax. Live Windows enrollment, elevated protected staging, review of staged hashes, and launching `observer.exe` remain separately gated on Windows 11 and are NOT executed by CI.
