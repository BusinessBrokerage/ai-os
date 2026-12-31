# Observation approval and exit verification

The fixture covers one ordinary controller, one protected actor and the independent parent that already holds the original controller process handle. Exit 46 records an intentional stop. No receipt authorizes dispatch. The fixture never starts the controller itself.

## Trust boundary

The parent calls approve_and_observe on its visible UI thread with the original handle and an independently reviewed ObservationScope. The scope includes the run, all artifact digests, SID, session, PID and creation time. The parent sets its own 240 second deadline, retains the controller object and checks the ordinary role, protected artifacts and census. Its protected executable must be the sole file at Program Files/AIOSObservationHost/observer.exe.

A prior trusted enrollment must bind the Windows account SID to the platform ES256 credential ID and 64 byte X and Y public key for aios-observation.localhost. The owner sees the exact operation, hashes, identities and deadline. The [Windows WebAuthn API](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/nf-webauthn-webauthnauthenticatorgetassertion) must return a fresh assertion with user presence and verification. The issuer verifies the RP hash, credential, flags and signature over the challenge bound to that scope using CNG. The supported [WebAuthn profile](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion) rejects backup and extension flags. The transaction display depends on the trusted parent UI. WebAuthn verifies credential control and does not attest the screen.

The parent sends one exact approval on a local pipe after rechecking the connected controller against its original process object. The controller measures its own hashes, checks the server process against the independently pinned observer image and compares the complete frame. It checks the live pipe, identities, loaded modules and conflict census at each phase. The authenticated channel carries the decision. Copying a frame or exit receipt grants no authority.

The parent keeps the channel open through the controller exit. It requires the retained process to signal, stable PID and creation and exit times, code 46 and absence of matching controller, actor, child and pipe. An uncertain wait or census stays unresolved. Neither side retries approval.

## Deployment and verification

The ordinary build links closed_host.cpp. The alternative controller links approved_controller.cpp and a deployment definition. CI links unprovisioned.cpp with empty pins. The observer link harness test_parent.cpp has empty enrollment and always exits 47. A separately reviewed deployment must provide enrolled_owner in the trusted parent, reviewed_deployment in the controller, protected staging and the original controller handle. Build the observer first so the controller can pin its digest. Supply the fresh controller and manifest digests to the parent from the reviewed build inventory. No credential, command line switch or environment override is shipped.

The closure file contains allowed System32 DLLs, one lowercase basename, one space and its lowercase SHA-256 per LF-terminated line. Each participant checks loaded modules against the reviewed closure at checkpoints. Snapshots cannot prove continuous loader integrity. Live Windows compatibility, enrollment, protected staging and launch remain separate from compilation.

Run python -B -m unittest tools.ai_forge.tests.test_governor_windows_w3b_normal_sampling.W3BNormalSamplingNativeTests.test_scoped_observation_compile_and_link_only for the MSVC checks. CI compiles the contract vectors and links four images in a temporary directory. It never executes these images. PIR verify.command covers compilation and linking. No runtime measurements are claimed.
