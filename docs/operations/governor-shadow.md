# Resource governor: initial shadow library

`tools/ai_forge/governor.py` provides a deterministic Python API for
recording workload outcomes and computing advisory estimates. It is not a
service, is not wired to dispatch, and does not reserve resources. `WOULD_FIT`
is not permission to start a workload. No applications are closed.

Workload grouping includes model, quantization, runtime, context, agent, job
type and cold/warm state. Inputs must be incremental peaks in MiB, not total
host memory. Estimates use a static floor, historical peaks after ten complete
runs, P95 after thirty, a 20% margin, and all observed OOM lower bounds.
These thresholds are provisional, not validated production calibration.
The caller supplies snapshots and must independently measure all required
fields; unknown active jobs, stale readings and unknown display topology yield
`HOLD`. Physical RAM, commit and the hard RAM/VRAM ceilings are separate checks.

Shadow recommendations now persist `budget_observation`, a reusable numeric
preflight (`observed_resource_shortfalls`). It reports independent whole-MiB
shortfalls for hard RAM policy, physical availability, commit headroom and
external/internal VRAM policy, rounded upward. Stale or invalid readings
remain null; a numerically fitting observation does not establish a trusted
reservation or complete inventory. Do not sum the deficits, treat them as
reclaimable memory, or use this report to authorize a workload. The exact
historical held-out pilot calculation (11,028.47265625 + 2,816 MiB) requires
at least 345 MiB reduction against the 13,500 MiB hard ceiling; this is a
fixture check, not a current headroom estimate. PIR: host.ram, host.vram,
task.route, verify.command. No live dispatch or automatic recovery.

The SQLite database path is explicitly selected by the caller. It stores
outcomes and predictions, but is not a host-wide reservation store. Inputs
are not authenticated and the API is intended only for local evaluation.

`governor_reservations.py` is a separate **fixture-only** transaction candidate.
An immediate SQLite transaction samples after taking the write lock and counts
all outstanding reservations conservatively, including memory already visible
in the sample. It has no timeout or PID-based reclamation; committed entries
survive process restart until explicitly released in the fixture. A missing
database is not recreated by the open path. It returns
`authorizes_dispatch: false` even after a simulated reservation.
There is no authenticated broker, protected host-wide database path, trusted
sensor binding, client integration, or safe real-world reconciliation yet.
Never use this candidate to authorize real workloads or release real leases.

`governor_jobs.py` adds a separate **fixture-only** durable job journal.
Jobs start `PENDING`, may bind to an `OBSERVED` process identity after two
matching probes, and become permanently `UNCERTAIN` when restarted pending
or when the identity cannot be re-established. No journal transition releases
a reservation, verifies job completion, or permits dispatch. Reservation tokens
in this journal are fixture strings, not authenticated links to the separate
reservation database; the two stores are not transactionally integrated.

`governor_managed.py` is a newer, separate **fixture-only** combined store.
One SQLite row contains both the job state and its reservation, and its
creation and initial event commit under one immediate transaction. Before any
fixture preview, reservation, identity bind or reconciliation, the store checks
journal semantics within that operation's transaction: integer budgets and hard
caps, one GPU slot, creation event, permitted state/reason transitions, matching
final state and timestamps, identity field shape and absence of orphan events.
An inconsistent journal raises a database error before sampling, probing or
changing rows. Startup reconciliation therefore cannot start listening on an
inconsistent store; preview IPC fails closed. This is not tamper-proof history:
complete deletion of a job and its events, coherent privileged rewrites and
external workload ownership are not detected. All states,
including `UNCERTAIN`, retain their budgets; no completion or release API is
provided. Competing-client and crash fixtures exercise rollback and durable
commit. The staged shadow listener uses this store and reconciles prior jobs
before accepting connections. It is not wired into the standalone journal
or the old reservation store. Test callers can supply
telemetry; the listener always uses its server-owned sampler, which currently
holds because job completeness is unknown. The old stores are not migrated
or consolidated. The combined fixture preview and reservation now use the same
observational budget arithmetic as the shadow preflight, with all retained
reservations counted. Unknown inventory or telemetry still holds, and one GPU
slot remains a separate requirement. No live authority is added.

Linux identity uses PID, kernel boot UUID and `/proc/<pid>/stat` start ticks;
the Ubuntu guest fixture below exercised a real child identity and its exit.
Bazzite and actual workload ownership remain unverified. Windows uses a process
handle, PID and creation FILETIME and checks the handle is still running.
Windows FILETIME is not a verified boot identifier and PID/time observations
are not proof of process ownership. The live Windows check covers only the
current process. All observations can become stale immediately; inaccessible
or exited processes remain uncertain, never automatically reclaimed.

`governor_ipc.py` adds a shadow handler. On Linux it obtains
`SO_PEERCRED` before reading requests and checks
an explicit UID allowlist. It rejects client-provided telemetry, release
requests, duplicate JSON fields and oversized frames. The sampling callback is
server-supplied. Its Windows tests use mocked credentials; the real Linux
`SO_PEERCRED` test is skipped on Windows and passed in the guest below.
The handler enforces a one-second monotonic total frame-read deadline (not a
renewable per-read timeout), rejects malformed/overflowing JSON without
sampling or changing the store, and defaults to preview-only. The `shadow_reserve`
request returns `HOLD` without sampling or writing, even if a future sampler
reports complete inventory. Only direct fixture tests explicitly opt into
reservation writes; the staged listener never enables that option.
`governor_broker.py` stages a root-only Linux listener with private root-owned
directory and existing-database checks, SQLite integrity and relationship
checks, startup reconciliation, mode-0600 socket, server-owned telemetry
and no automatic stale socket removal. A nonblocking Linux advisory `flock`
on the existing database inode is held by the broker until close. Competing
brokers using the same inode cannot reconcile even with different socket paths.
The descriptor is opened without following symlinks, with close-on-exec and
root/private/regular-file checks; the path inode is checked after locking.
The broker binds and restricts the endpoint before reconciling, and only starts
listening after reconciliation succeeds. Failed bind or chmod never reconciles;
failed startup closes its descriptors and deliberately retains any bound socket
for operator investigation. The lock is not a host-wide authority: it does not
exclude direct fixture writers, different database files, or privileged inode
replacement. It is intended for a trusted local Linux filesystem only; actual
kernel locking and crash behavior passed the isolated Ubuntu fixtures below;
independent review and target-host validation remain required. It is not
installed, started on the host, or wired for automatic execution. Its sampler
reports unknown job inventory, so previews hold.
The socket does not accept reservations even with complete mocked telemetry.
The listener tests on Windows
mock filesystem security and socket creation; the privileged Linux tests are
explicitly opt-in and passed once in the isolated guest described below.
In a separately verified disposable Linux environment only, as root with a
local filesystem, run from the checkout:

```sh
AIOS_GOVERNOR_LINUX_FIXTURE=1 python -B -m unittest -v tools.ai_forge.tests.test_governor_broker tools.ai_forge.tests.test_governor_ipc
```

The flag is an operator assertion, not proof of isolation. Tests use private
temporary directories and a disposable abstract socket; they check mode 0600,
a separate UID's filesystem denial and kernel credential rejection, competing
broker exclusion, abrupt child exit, stale endpoint retention and conservative
budget reconciliation. Never run privileged fixtures against production state.
A skip, a Windows mock or a successful syntax check is not Linux evidence. Its security properties and restart behavior require independent Linux
review and testing. It is not a host-wide authority or a production broker.
There is no authenticated release, daemon integration, canonical shared state
location, or installed Windows named-pipe equivalent.
UID authentication is not proof of human approval or authority to mutate.

### Observed isolated Linux fixture run (2026-12-28 UTC)

**Scope: observed local guest test, not independent review or release evidence.**
The tested source was `a8313283203cdd0231cfbf036088a131b21180b9`.
The Debian cloud image previously staged had a matching checksum but no verified
publisher signature and was not used. Instead the Ubuntu Minimal 24.04 LTS
`release-20261211` amd64 cloud image was downloaded from
[Canonical's release directory](https://cloud-images.ubuntu.com/minimal/releases/noble/release-20261211/).
The detached SHA256SUMS signature returned GnuPG `VALIDSIG` for the published
Ubuntu cloud image signing key `D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81`
(the fingerprint was checked against [Canonical documentation](https://documentation.ubuntu.com/_/downloads/public-images/en/latest/pdf/#page=18)).
The downloaded image SHA256 matched that signed manifest:
`998917f30f02a11770923b651ee0b8526b54096b375981b4b3d1fbf232e59b60`.

QEMU ran with 1,024 MiB guest RAM, two vCPUs, a disposable qcow2 overlay,
read-only FAT12 NoCloud metadata disk, no NIC, no GPU passthrough, no host
filesystem mount and no interactive login credentials. Only the six named
Python package/modules and three test files from the exact Git commit were
copied into the guest; the guest printed the matching archive digest. Kernel
`6.8.0-155-generic`, Python `3.12.3`. The test command was the command above
with `tools.ai_forge.tests.test_governor_managed` appended. Observed result:
**39/39 passed, zero skips**, 1.822 seconds for unittest, guest marker
`GOVERNOR_FIXTURE_EXIT=0` and QEMU exit 0. Real Linux cases passed:

- `test_linux_abrupt_broker_exit_preserves_uncertain_budget`
- `test_linux_distinct_uid_denied_by_socket_permissions_and_peer_auth`
- `test_linux_real_socket_peer_and_restart`
- `test_real_linux_peer_credentials`

Host preflight RAM 10,537.79 MiB; peak sampled host RAM 10,971.25 MiB and
VRAM 918 MiB, below the fixed ceilings. No host applications or models were
closed or changed by this run. Guest boot and network-free startup took longer than the
unit tests; this is not a production performance benchmark.

Local untracked run artifacts are retained under
`tools/ai_forge/state/governor-linux-fixture/`:
`fixture-input.json`, `vm-run.json`, `fixture-serial.log`, `SHA256SUMS`,
`SHA256SUMS.gpg` and the guest input artifacts. The guest archive SHA256
was `82cdcc8941e03c62b12b666058a04ba7e573701faea2867b2f7838b586bac60f`;
serial log SHA256 was
`ead00c767fb2dfa85492a5f47c1d99a6e87e0ce29b4b7709759cbb855659ef5c`.
These are local observations, not signed attestations. No claim is made about
Bazzite/bootc, real active-job completeness, trusted host-wide telemetry,
production IPC setup, rollback, resource reclamation or independent approval.
Dispatch remains forbidden; readiness remains 38/100, release `HOLD`, approval
`AWAITING_HUMAN`.

### Observed isolated Linux client-to-broker run (2026-12-28 UTC)

The exact tested source was `760c20b24199e0c5dc0bf1f2fc485c674b7a9af6`.
The same signed Ubuntu Minimal base image hash was verified before and after;
a fresh disposable overlay and read-only NoCloud FAT12 seed carried only the
nine package/modules and four test files from this commit. No NIC, GPU
passthrough, host mount, or interactive credentials. QEMU WHPX used 1,024 MiB
and two vCPUs. Kernel `6.8.0-155-generic`, Python `3.12.3`.

```sh
AIOS_GOVERNOR_LINUX_FIXTURE=1 python3 -B -m unittest -v tools.ai_forge.tests.test_governor_broker tools.ai_forge.tests.test_governor_ipc tools.ai_forge.tests.test_governor_managed tools.ai_forge.tests.test_governor_client
```

**51/51 passed, zero skips**, 1.929 seconds for unittest; guest marker
`GOVERNOR_FIXTURE_EXIT=0`, QEMU exit 0. In particular
`test_linux_real_client_and_broker_hold_without_authoritative_inventory`
used the actual kernel credentials, endpoint metadata, broker live sampler
and SQLite read-only access. Only the socket location was substituted with a
private fixture path. It returned the precise telemetry-unavailable HOLD
with no dispatch or resource-release authority and unchanged database bytes.
The four previously observed Linux-only fixtures also passed in this run.

Host preflight RAM 11,374.44 MiB and VRAM 919 MiB; peak sampled host RAM
12,342.79 MiB and VRAM 924 MiB. No ceiling breach or host application/model
closure occurred. Retained local artifacts:
`tools/ai_forge/state/governor-linux-fixture/client-e2e-760c20b/`
(`fixture-input.json`, `fixture-serial.log`, `vm-run.json`, seed and overlay).
Guest archive SHA256
`cc7fc5c78a00c765eff54f6ca8303991625620a8400596b949ca673360c8aa95`;
serial log SHA256
`7b8b950e778e3896b8784e22bf660068835aea961cd2717d282b694585e0b194`.

This is observed local guest-specific evidence, not an independent review,
production host telemetry proof, installed client, authorization, Bazzite
boot/rollback or a release gate. Readiness remains 38/100, release HOLD,
approval AWAITING_HUMAN.

An explicit opt-in read-only client is available for the staged Linux listener:

```sh
python tools/ai-forge.py governor-preview --opt-in --ram-mib 512 --vram-mib 0
```

Without `--opt-in` it opens no socket. It uses only the fixed
`/run/ai-os/governor-shadow/broker.sock` path, requires a root-owned private
endpoint and a root kernel peer, and fails closed on errors or invalid replies.
A one-second monotonic total deadline bounds connect, send and response reads;
fragmented or late replies cannot renew it. Deeply nested malformed JSON and
numeric overflow return advisory HOLD rather than escaping the preview.
It sends only the resource estimate and does not create, bind, or release a job
or reservation. The broker reads its store in SQLite read-only mode for this
request. `WOULD_FIT` is a non-binding, immediately stale advisory observation,
not an authorization or reservation. The listener remains uninstalled. The
preview client itself has not been independently verified on the target Linux
system, and Windows has no named-pipe client;
the command returns `HOLD` on this Windows host even with opt-in.
An opt-in isolated root Linux end-to-end fixture uses a private temporary
socket path with actual credentials, metadata, live sampling, and broker
SQLite reads. It requires the exact telemetry HOLD response and unchanged
database bytes. This fixture passed in the isolated Ubuntu guest described above;
it is skipped on Windows and does not exercise production client deployment.

The existing Forge `plan_ticket` method and legacy headless
`POST /api/learning/plan` endpoint can opt into the same read-only preview:

```json
{
  "ticket_id": "T1",
  "resource_preview": {"enabled": true, "ram_mib": 1480, "vram_mib": 0}
}
```

Omit `resource_preview` for existing behavior and no broker query. The RAM and
VRAM values are caller-supplied incremental MiB estimates, not measured peaks;
the GPU flag is derived from the planned route. Ineligible routes, invalid
estimates, unavailable telemetry, untrusted responses, and preview errors
return an advisory `HOLD`. The plan labels these values
`USER_SUPPLIED_UNVERIFIED`, `reservation_acquired: false`, and
`execution_guarded: false`. `WOULD_FIT` is not dispatch authority, and
**neither preview outcome gates a later execution**. Existing planning still
records a plan episode in its ledger; the preview itself is read-only. This
does not add the legacy Forge API to Studio or ship it in the OS image.

On Windows, a read-only pilot collects physical RAM and commit with
`GetPerformanceInfo` and GPU usage through the existing NVIDIA sampler:

```powershell
python tools/ai-forge.py governor --model lfm3 --quantization q4 --runtime lm-studio --context 4096 --agent cline --job-type coding --residency cold --ram-mib 1480 --vram-mib 0
```

On Linux, the same command reads `/proc/meminfo` and NVIDIA usage where
available. Linux parsing is fixture-tested but not yet verified on a real
Bazzite host.

The CLI also reports a filtered, read-only process snapshot from Windows
Toolhelp or Linux `/proc`. It does not read command lines or close processes.
Windows now compares two candidate sets by PID, name and creation FILETIME
within a five-second monotonic evidence window, including Ollama aliases.
Unknown identities, duplicate PIDs, changed sets or births, scan failure or
expired evidence return no results and `scan_ok: false`. Synchronous OS calls
are not interrupted by the deadline; late observations are discarded. Names
are still a heuristic, not verified executable identity or job ownership.
`jobs_complete` is always false, including on a stable match. This provides
neither a complete workload inventory nor a reservation.

On Linux, the shadow snapshot additionally reads DRM card vendor IDs and
connector states twice. Any recognized connected external connector selects
the stricter external cap, even if it is attached to an integrated GPU. Missing
NVIDIA connectors, unknown connector types or statuses, read failures, or
changed scans return unknown. This is a conservative advisory snapshot, not
atomic hotplug protection; it has only been fixture-tested. Windows display
probing reads active Windows display paths twice, including HMD paths, and
classifies known external active outputs conservatively as external regardless
of adapter. Unknown, unavailable, forced, or changing paths return unknown.
Active paths cannot prove a connected-but-disabled output is absent, so an
internal-only active snapshot also remains unknown rather than choosing the
higher cap. A read-only live Windows probe has been exercised; hotplug and
disabled-output behavior still require independent real-device testing.
Neither process enumeration nor display probing authorizes dispatch.

The estimates are caller-supplied incremental MiB, not measured guarantees.
Results are saved to `governor-shadow.sqlite3` under `AIOS_STATE_DIR`, or the
existing Forge state directory by default. Windows display topology and a
complete host-wide job inventory are not yet established, so this pilot
intentionally returns `HOLD` even if individual budgets appear sufficient.
It does not issue inference calls or modify processes.

PSI, process/job attribution, protected host IPC, authoritative host-wide reservations,
real crash reconciliation, resource attribution, recovery approvals and client
integration remain unimplemented. Forge and Studio continue to have separate
resource accounting. Do not rely on the legacy GPU lock as host-wide
serialization across worktrees; its stale-file removal still has races.

Linux/VM enforcement and release approval remain unverified. Automated
recovery and production activation require replay evidence and independent
human review.


### Expanded isolated Linux verification (8b14e38)

A fresh disposable QEMU WHPX overlay booted the same signed Ubuntu Minimal
24.04 image, verified against the signed SHA256SUMS with fingerprint
`D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81` and base SHA256
`998917f30f02a11770923b651ee0b8526b54096b375981b4b3d1fbf232e59b60` before
and after. Exact source from `8b14e3896117a822e9d1b83466da2a07f57abcdc`,
17 selected files, read-only FAT12 seed, no NIC, host mounts or GPU passthrough,
1,024 MiB RAM, 2 vCPUs. The first launch was rejected by QEMU because the
read-only IDE block node was unsupported; it did not boot. The second launch
used a read-only virtio seed and reached guest shutdown normally. Offline
network-wait timed out as expected; this is not a network or bootc test.

```sh
AIOS_GOVERNOR_LINUX_FIXTURE=1 python3 -B -m unittest -v tools.ai_forge.tests.test_governor_broker tools.ai_forge.tests.test_governor_ipc tools.ai_forge.tests.test_governor_managed tools.ai_forge.tests.test_governor_client tools.ai_forge.tests.test_governor_telemetry tools.ai_forge.tests.test_governor
```

**72 passed, 2 Windows-only skips, 74 tests total, 2.315 seconds**, no
failures; guest exit marker and QEMU exit both zero. Linux 6.8.0-155-generic,
Python 3.12.3. All five opt-in Linux-only peer, protected socket, competing
broker/crash and end-to-end HOLD tests passed; the expanded run included the
malformed/duplicate `/proc/meminfo` parser regressions. Real guest observation:
289.52 MiB used physical RAM, 671.59 MiB available, 269.45 MiB commit headroom,
VRAM and display unknown, active-job completeness `false`. The live client
correctly held without mutation; no simulated or actual worker was dispatched.

Host preflight 11,042.20 MiB RAM and 785 MiB VRAM; peak sampled 12,013.11 MiB
RAM and 785 MiB VRAM. Full guest wall 194.437 seconds including offline boot
and shutdown, not the unit-test duration. First and second run receipts are
under `tools/ai_forge/state/governor-linux-fixture/current-8b14e38/` and
`current-8b14e38-v2/`. Archive SHA256
`1824c1c283a15593e4885c9b5ad10c61001aee805021ddd020bb463f71436d4b`,
serial SHA256 `6a2d66dffbb4ae8df2f08876ff80b426c86fd377b745e10d8eb14b1ad0c517ac`.
The successful run uses the first attempt's immutable seed; retained receipt
lists exact command and host observations.

This expands observed local Linux fixtures only; it is not independent
security review, installed Windows protected IPC, authoritative client
inventory, production resource reservations, Bazzite validation, or boot
rollback evidence. Local assignments PIR-02A/PIR-05A/PIR-06A remain HOLD,
with zero model calls. The next missing hardware-side admission proof is a
protected Windows broker/client fixture with kernel-authenticated peer
identity and restart behavior; then authoritative inventory and atomic
ownership/reservation reconciliation must be tested before real dispatch.
Release remains HOLD, readiness 38/100 and approval AWAITING_HUMAN.

### Windows protected pipe observation fixture (checkpoint 40)

`governor_windows_fixture.py` is a native Windows test-only step, not a
broker implementation, live preview endpoint, or worker admission authority.
It creates only a random local fixture name, with one first-instance pipe,
remote clients rejected, a protected DACL restricted to the creating user SID,
and a non-inheritable handle. It reads back the operating system's DACL and
inheritance flag before yielding the handle. Clients request explicit data and
attribute rights rather than generic write; they cannot supply a peer PID in
a request. At checkpoint 40 there was no payload reader or writer; the bounded fixture-only status protocol below adds no reservation or dispatch API.

The fixture obtains client and server PIDs from the actual pipe handles and
compares two live creation FILETIME observations to the expected identity
of a known fixture process. That identity is pinned by the test controller,
not learned from the connected peer. A wrong PID or creation time is rejected.
This does not authenticate arbitrary clients of the same user, prove a
Windows boot identity, establish a service-account boundary, or resist a
privileged or same-user adversary. DACL readback is not a distinct-user or
remote-client access-denial test. Restart tests concern the pipe only, not
durable shared-resource reconciliation.

Run the native fixture:
```powershell
python -B -m unittest -v tools.ai_forge.tests.test_governor_windows_fixture
```

Observed on the Windows development host: five tests passed, including
cross-process kernel IDs both directions, wrong identities, competing
instance rejection, normal reopen and abrupt disposable-server exit/reopen.
No model inference, application closure, or live worker activation occurred.
On non-Windows the four native tests skip; the invalid-name guard is portable.

References: [CreateNamedPipeW](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew),
[Named Pipe Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights),
[client PID](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeclientprocessid),
[server PID](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeserverprocessid),
[GetSecurityInfo](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-getsecurityinfo).

Still required: isolated distinct-principal and remote access denial,
protected service identity, production message transport and authenticated
ownership, canonical shared store, trusted telemetry and complete active-job
inventory, atomic reservations and fail-closed crash reconciliation, and
independent review. The live Windows preview still returns HOLD.
PIR operations: verify.command (native local fixture, not a sandbox),
host.ram, host.vram; no model measurements or speed claims.
Release HOLD, readiness 38/100, approval AWAITING_HUMAN.

The initial full Windows CI run intentionally detected both new Python files
missing from the explicit Forge structural inventory (L055). The repair adds
only those two paths to the inventory, retaining its exact equality check.
The failed log is retained separately from the rerun.

### Windows bounded fixture status exchange

The existing isolated native pipe now accepts only one exact fixed status
request, and the only valid response is HOLD with both dispatch authorization
and resource release false. Message mode preserves framing; each side uses a
one-second monotonic exchange deadline, 256-byte maximum message and bounded
nonblocking polling. Peer identities are rechecked before a response and before
accepting a result. Empty, oversized, malformed, incomplete or unexpected
messages and invalid or missing responses fail closed. No payload is treated
as a peer identity, telemetry, reservation or command. The polling is a
fixture mechanism, not production asynchronous I/O or a hard cancellation
guarantee under arbitrary host stalls.

Nine native Windows tests passed, including a real cross-process exchange,
invalid and oversized messages, silent-peer timeouts, wrong pinned peers and
a forged authorization response. These tests do not establish deployment
security, access denial across distinct user accounts or remote machines,
durable shared ownership, complete active-job inventory or safety of real
dispatch. The Windows planning preview remains unconnected to this protocol
and continues to be advisory HOLD. No worker/model calls occurred.

References: [Named pipe type, read, and wait modes](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-type-read-and-wait-modes),
[SetNamedPipeHandleState](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-setnamedpipehandlestate),
[Named pipe open modes](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-open-modes).
PIR operations: verify.command, host.ram, host.vram; spot readings only, no
inference or speed claims. Release HOLD, readiness 38/100, approval
AWAITING_HUMAN.

### Windows restricted-token denial fixture

A disposable child process uses the native Windows API to create a restricted
version of **its own** process token, disables maximum privileges and adds the
NULL SID as a restricting SID. The child verifies that the effective thread
token is restricted, attempts the exact existing fixture-pipe open and requires
the kernel to return ERROR_ACCESS_DENIED (not a missing or busy endpoint).
It reverts the thread token, verifies there is no remaining impersonation
token, and opens the same still-listening pipe with the same access flags as a
positive control. Failure to revert terminates only the disposable child.
No credentials, account changes, service configuration, network access or
production pipe are involved.

The observed denial tests a reduced-rights **same-account** security context
and kernel DACL enforcement. It is not proof of distinct-user or remote
denial, a protected service identity, or a boundary against arbitrary
same-account or privileged code. The live preview and local worker queue
remain unconnected; no reservations, dispatch or resource release occur.

References: [Restricted Tokens](https://learn.microsoft.com/en-us/windows/win32/SecAuthZ/restricted-tokens),
[CreateRestrictedToken](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken),
[IsTokenRestricted](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-istokenrestricted).
PIR operations: verify.command, host.ram, host.vram; no model measurements.
Release HOLD, readiness 38/100, approval AWAITING_HUMAN.

### Managed fixture identity continuity

Reproduced a false advisory WOULD_FIT when the original database retained a
1,500 MiB reservation but its path was replaced with another valid empty
fixture database. The fixture store now pins its regular single-link file
identity and schema-v2 UUID, verifies both before operations, and rechecks
inside the SQLite transaction before sampling and before committing or
returning a preview. Replacement or UUID mismatch fails closed with a database
error. Optional controller-pinned reopen accepts the expected unique store ID;
old schema versions are rejected and never silently recreated or migrated.

A path-only constructor remains a fixture convenience, **not** a trusted
restart or an authorized source of canonical identity. A copied database
with the same UUID, malicious history deletion, privileged swaps between
checks, and durable externally pinned service ownership are not established
by this mechanism. The broker still needs an independently protected
controller pin and binding to its held inode lock before real coordination.
No actual client dispatch or release is enabled. PIR verify.command, host.ram,
host.vram. Release HOLD, readiness 38/100, approval AWAITING_HUMAN.

### Broker controller pin and lock continuity

The staged Linux broker now requires an explicit controller-provided schema-v2
store UUID before path access. It refuses to open a different store and checks
that the retained lock handle names the same regular single-link file as the
pinned store before integrity inspection, listening, and request handling.
The regression tests exercise wrong UUIDs and mismatched real file handles,
including closing the rejected lock without opening a socket. Windows tests
mock Linux platform and permission checks; native Linux verification of this
revision is still required. The fixture controller is not a trusted service
identity, and the UUID is not proof against an authorized copy or rollback.
No workload dispatch, reservation release, automatic recovery or installed
host authority is introduced. Release HOLD; readiness 38/100; AWAITING_HUMAN.

### Windows pinned-store preview fixture

The native random local pipe now supports a bounded read-only preview request
with RAM, VRAM and GPU requirement fields. The server requires the controller's
store UUID and pinned peer identity, reads the shared fixture store, verifies
identity again before returning, and never accepts client-supplied telemetry or
reservation operations. Both ends reject malformed or authority-bearing output;
WOULD_FIT remains advisory. Tests use actual Windows IPC across disposable
processes, a retained reservation, missing inventory, wrong store identity,
a real passive host sample and a synthetic positive control. The database bytes
remain unchanged. The real sample still has active_jobs_known=false and returns
HOLD. No installed broker, distinct principal, production trust, dispatch or
resource release. PIR verify.command, host.ram, host.vram; no model measurements.
Release HOLD, readiness 38/100, approval AWAITING_HUMAN.

### Native Linux checkpoint 44 retest

Exact source `c7944620d4ca7f3f42de969412984f08666373c1` was retested in the
previously signature-verified Ubuntu Minimal 24.04 image, read-only seed,
separate overlay, QEMU WHPX 1 GiB/2 vCPU, no NIC, host mounts or GPU. Archive
SHA-256 `90630a30684f894eb18590a10b5b16e0592f494816231a3ccb4fc8d1069e48a3`
matched the guest. The full selected suite ran 79 tests in 2.136 s: 77 passed,
2 Windows-only skips, all five native Linux socket/UID/restart/client checks
passed. Guest and QEMU exit 0; sampled host peaks 9,424.26 MiB RAM and 670 MiB
VRAM, 166.875 s total, signed base hash unchanged. The live guest sample had
unknown GPU/display and active-job completeness false. This is local guest
verification, not distinct independent review or Bazzite production evidence.
The following schema-v3 change requires a new native retest.

### Atomic fixture owner binding (schema v3)

Owned shadow reservations persist the controller-pinned process identity
separately from the observed worker identity in the same transaction as the
job, budget and creation event. An owner fingerprint in the journal detects
inconsistent owner-field edits, not coordinated malicious rewriting or rollback.
The owner callback is rechecked before sampling and before commit; a lost or
changed owner aborts the transaction. Owned worker binding requires the same
owner before and after the observation. Restart reconciliation never releases
budget, including if either the observed worker or owner identity changes.
Older schemas are refused, not migrated. Unowned fixture paths remain for
existing test callers only and are not an execution admission mechanism.

The native Windows disposable pipe has an explicit, default-off fixture
reserve operation. The server obtains the owner from the existing pinned
kernel peer check and rechecks it, including the IPC deadline, within the
reservation transaction. Synthetic known-inventory data allows the test to
create a reservation. The actual host observation cannot: inventory remains
unknown. Cross-process tests prove owner persistence, denial with default-off
or missing inventory, and UNCERTAIN budget retention after the disposable
client exits. This is not a real service or worker dispatch, a protected
principal, independent review, host-wide inventory or actual resource release.
PIR verify.command, verify.sandbox, host.ram, host.vram; no model measurements.
Release HOLD, readiness 38/100, approval AWAITING_HUMAN.

### Windows disposable Job Object inventory fixture

Use an unnamed noninheritable Windows Job Object, a fixed disposable Python
child blocked on stdin, and the actual retained child process handle for
assignment. Only after verifying membership does the test let that child spawn
one disposable grandchild. The bounded kernel process-ID list must have equal
assigned/listed counts, complete response size, unique valid PIDs and matching
repeat observations of creation FILETIME; incomplete or changing observations
return unknown, not an empty inventory. Native tests observe both members,
reject a too-small list bound, observe the empty job after graceful test exit,
and bind the actual contained child observation to a synthetic owner-bound
reservation without releasing its budget on exit. No arbitrary PID assignment,
application closure, model launch, job termination policy or installed service.

This verifies only the fixture's own process tree. It cannot prove the absence
of independent LM Studio, Cline, OpenCode or other host workloads, and a live
host sample continues to report active_jobs_known=false. The fixture does not
establish a protected service principal or authorize resource dispatch.
References: [Job Objects](https://learn.microsoft.com/windows/win32/procthread/job-objects),
[AssignProcessToJobObject](https://learn.microsoft.com/windows/win32/api/jobapi2/nf-jobapi2-assignprocesstojobobject),
[JOBOBJECT_BASIC_PROCESS_ID_LIST](https://learn.microsoft.com/windows/win32/api/winnt/ns-winnt-jobobject_basic_process_id_list).
PIR verify.command, host.ram, host.vram; no model measurements. Release HOLD,
readiness 38/100, approval AWAITING_HUMAN.

### Native Linux checkpoint 46 retest

Exact source `cd9980fa4460c7750dcf2c66508f0a6b385d56b8` was retested in the
signature-verified isolated Ubuntu Minimal 24.04 guest (WHPX, 1 GiB, 2 vCPU,
no NIC, host mount or GPU; read-only seed and separate overlay). Archive
SHA-256 `f2ed87c91fc172151f0b150c65a979dc00244e068109188752d7e8779dd730be`
matched the guest, 81 tests ran in 1.937 s (79 passed, 2 Windows-only skips),
guest and QEMU exit 0, sampled host peaks 9,488.11 MiB RAM and 670 MiB VRAM,
166.532 s overall. Base hash unchanged. Live guest inventory remains unknown;
no Bazzite production, release, independent review or dispatch evidence.

### Distinct Windows principal test (explicitly approved, disposable)

On 2026-12-29, source `145abdd2c306303391260262f941d733042ab9a3` was tested
against a separate, kernel-verified LocalService SID (`S-1-5-19`, non-admin).
The controller held the actual native governor fixture pipe under the normal
user account. The one-shot, no-trigger LocalService scheduled task attempted
exact existing client access rights and received kernel ERROR_ACCESS_DENIED
(5); the normal-user positive control opened the same pipe. It wrote and read
a marker in a fresh protected ProgramData subdirectory with explicit
LocalService/Admin/SYSTEM ACLs. The non-elevated controller was denied both
read and write. The elevated setup verified protected ACL inheritance, owner
and allowed entries, and removed the exact disposable task and files. After
cleanup the folder was absent, task not visible and worker PID absent. No
new account, permanent service, model load, application closure or execution
route changes. RAM spot preflight 8,538.54 MiB; sampled peak 9,191.07 MiB;
VRAM 670 MiB. Receipt hash SHA-256
`518783a7bc050146b746e65177e7c7416abc5f1faf9888b24556032d8ca5d82b`.
The local evidence scripts and receipt are retained under ignored state, not
an automatic setup path. LocalService access is not a dedicated service SID
and the marker is not a production reservation store. This proves native
cross-principal denial and protected file access, not an installed broker,
remote-client verification, a broker-authorized positive client, host-wide
active-job completeness, or dispatch/release authorization.

Next critical path: a dedicated broker principal and protected service-owned
store with explicitly allowed authenticated clients, atomic reservation and
crash/restart reconciliation under that principal; then exclusive gateway
coverage and re-measured headroom for every dispatch path. Existing direct
LM Studio, Cline, OpenCode, Ollama or other paths cannot be presumed governed.
Do not enable inference routing from this test. Release HOLD, readiness
38/100, approval AWAITING_HUMAN, no model measurement.
References: [LocalService Account](https://learn.microsoft.com/windows/win32/services/localservice-account),
[New-ScheduledTaskPrincipal](https://learn.microsoft.com/powershell/module/scheduledtasks/new-scheduledtaskprincipal).

### Windows service-SID observation prerequisite

`governor_windows_principal.py` is an unconnected, read-only diagnostic for
the current process token. It observes whether one exact service-shaped SID is
present and enabled, rejecting disabled or deny-only matches and reporting
unknown on token errors or thread impersonation. It never outputs the token
group list and does not install an account, service, pipe or protected store.
Every result explicitly sets `trusted_principal: false` and
`authorizes_dispatch: false`, including an observed match. A SID supplied to
this diagnostic is not independently pinned or trusted; token group membership
alone does not establish a service identity, protected ownership, a permitted
client, complete job inventory or real admission. The diagnostic is not wired
into the broker or dispatcher.

The current-process token and a disposable same-account restricted-thread
fixture are tested on Windows; no actual dedicated service SID, protected
production store or cross-principal positive broker request was verified.
PIR operations: `verify.command`; per-operation timing and host peak telemetry
are **unmeasured**, and no model was invoked. Independent security review and
separately approved isolation are still required before installation or
dispatch. Release HOLD; readiness 38/100; approval AWAITING_HUMAN.
References: [TOKEN_GROUPS](https://learn.microsoft.com/windows/win32/api/winnt/ns-winnt-token_groups),
[SID_AND_ATTRIBUTES](https://learn.microsoft.com/windows/win32/api/winnt/ns-winnt-sid_and_attributes).

### Studio local assistance

Studio listens on `127.0.0.1:3000` by default. Overview submits a single
question to `POST /api/local-assistance`. The shipped handler has no broker
adapter and returns HTTP 503 HOLD for valid requests. It does not queue
questions, read project files, or call any model. The successful reply path
uses an injected simulation exclusively in the Studio test suite.

Before connecting an adapter, independently verify protected IPC and storage,
client and model identity, complete inventory, fresh telemetry, atomic
reservation and restart reconciliation. The broker must own admission and
execution together. Browser origin checks cannot authenticate a broker client.
Do not treat a preview or a reachable gateway as a grant.

Verification: Studio tests cover HOLD, invalid requests, simulated completion
and broker errors. A local browser submission returned HOLD. PIR `api.request`
and `model.generation` latency remain unmeasured; zero live inference calls.

### Windows SQLite owner crash fixture

`create_private_fixture_store` creates a disposable directory with a protected,
inheritable current-user DACL at creation. A restricted same-account thread
received access denied for database read, write and delete and directory
child creation and deletion. The same opens succeeded after reverting.
The child committed a shadow reservation with its native process identity,
then exited abruptly. Reopening with the retained store UUID and reconciling
marked the job UNCERTAIN. Even a 1 MiB request now returns HOLD after another
reopen. Any UNCERTAIN row blocks managed preview and reservation before
sampling, with no automatic release or reset.

PIR `verify.command`: 128 governor tests in 7.161 s on Windows, 5 skipped.
`host.ram` and `host.vram` peaks unmeasured. Synthetic resource samples only.
This fixture does not isolate unrestricted same-user processes, verify a
service-owned database or SQLite sidecars under a dedicated SID, or establish
complete workload coverage. Native Linux retest and independent review remain
outstanding. No model invocation or change to Studio admission.

### Non-elevated Windows broker rehearsal

Run `python -B -m tools.ai_forge.governor_windows_harness` from the repository
root as a regular Windows user. No service setup, scheduler, elevation request,
model or gateway is involved. The harness rejects elevated tokens, unknown
group observations, impersonation and service groups before creating storage.
It reads owner and DACL from native handles to the disposable directory,
database and open DELETE-mode rollback journal before and after the exchange.
The directory requires a protected user-only rule; files require exactly the
inherited user-only rule. The probe transaction is rolled back.

Both processes check the other process's token user and creation FILETIME
against the expected peer and check the pipe's kernel-reported PID. A single
fixed status exchange can only return HOLD. The client is reaped, first-instance
pipe creation is rechecked, and the temporary tree is removed. Rejection tests
cover wrong identity, unexpected ACLs, unknown and simulated elevated tokens,
and interruption before a response. These observations do not authenticate a
service, verify an impersonating client's effective token, defend against a
malicious same-user process, or establish continuous path integrity. A separate
approved service test still needs independent principal pins, a service-owned
store, an explicitly allowed distinct client and a denied control. Never run
this rehearsal as an elevated installer.

PIR `verify.command`: native same-user exchange and interrupted cleanup passed
on Windows. `host.ram`, `host.vram` peaks and IPC latency unmeasured.
Dedicated SID, complete inventory and live admission remain unverified.

### Dedicated virtual-account service plan (offline only)

`python -B -m unittest -v tools.ai_forge.tests.test_governor_windows_service_plan`
exercises a pure comparison of independently constructed controller pins and
synthetic observations. No installation, elevation, service calls or live receipt
ingestion are implemented. The proposed identity is a virtual service account
whose **token user** is the dedicated SID. An enabled service group on a shared
LocalService token does not meet this plan.

1. The controller pins separate run and store IDs plus the broker, permitted
   client and denied control's user SIDs, PIDs and creation FILETIMEs. A future
   controller must obtain these independently from provisioning and retained
   process handles, never from client claims.
2. Require the pinned service owner and exact service-only DACL on the
   protected directory, SQLite file and DELETE-mode journal. Reject additional
   grants, missing objects and links.
3. Bracket the denied control with two distinct HOLD exchanges, checking both
   peers and the effective client SID. Require Windows error 5 on pipe open,
   database read and database write by the separately pinned denied user.
4. Require run-specific absence checks for both clients, broker, pipe,
   service, journal, database and directory even after exchange failure.

The fixture models these observations; it cannot prove their provenance,
freshness, ordering or actual cleanup. PIR `verify.command`: six scenario
tests passed, including denial and cleanup failures together. Native IPC
latency and `host.ram`/`host.vram` peaks unmeasured. Every result remains
HOLD; real elevated testing still requires separate authorization.

### Read-only workload inventory reconciliation

`governor_inventory.reconcile_inventory` compares a controller-pinned SQLite
fixture snapshot with separate job-to-source pins, a candidate process scan,
one GPU owner per resident model, host telemetry and exactly one report each
from Forge, Studio, Cline, OpenCode, LM Studio and Ollama. Idle sources must
explicitly report an empty tuple. Unknown processes, duplicate or missing
workers, mismatched process birth, conflicting GPU residency, missing source
pins, incomplete scans and PENDING or UNCERTAIN jobs fail reconciliation.
The read transaction validates journal history and exposes no reservation
tokens. It changes no state.

The controller must rotate the generation on restart and supply its start
time. Host and source samples must be from this generation, no earlier than
startup and at most five seconds old. A match means only that supplied
fixture evidence agrees. The function always returns HOLD with no dispatch,
release or inventory authority. No live collectors or authenticated channels
are added. In particular, a successful process-name scan cannot establish
complete workload coverage or set `active_jobs_known`.

PIR `verify.command`: Windows inventory fixture tests cover all six sources,
restarts, stale observations, GPU conflicts, and journal inconsistencies.
`host.ram` and `host.vram` spot sample: 10,322.8125 and 603 MiB respectively,
external display, active jobs unknown. Peaks and reconciliation latency
unmeasured. No model invocation.

### Passive gateway coverage

Run `python -B -m tools.ai_forge.governor_gateway` as a regular Windows
user. A fixed local PowerShell query reads process names and the TCP table.
It does not probe endpoints, read command lines or IDE profiles, change
configuration, or load a model. Output omits raw URLs, PIDs and host addresses.
The observer checks listener ports and established destination ports for
12349, 8080, 8081, 1234 and 11434 plus other ports associated with selected
runtime process names. A port match alone cannot identify inference traffic.
An address other than 127.0.0.1 is marked noncanonical, including IPv6 loopback.

Forge hints use the observer's environment, saved endpoints and defaults.
Studio hints mirror the dashboard defaults and environment; its chat handler
remains disconnected. OpenCode hints use the repository template's baseURLs.
Ollama may supply OLLAMA_HOST. Missing Cline, LM Studio or other configuration
is explicit. No hint proves what a running client uses. Multiple routes can
include legitimate CPU and fallback settings. An alternate listener is distinct
from an established connection. Process names are unauthenticated, and a
snapshot misses transient traffic, custom endpoints and non-TCP transports.
No finding or absence of findings establishes exclusive gateway ownership.

PIR `verify.command`: six gateway tests passed. A non-elevated Windows sample
found a 12349 listener, an LM Studio 1234 listener and two unclassified LM Studio
listeners. No matching established connections were observed at that instant.
All six sources remain unverified. `host.ram`, `host.vram` peaks and scan latency
unmeasured. No dispatch, release, or endpoint changes; decision HOLD.

### Authenticated collector rounds (read-only fixtures)

`governor_collectors.CollectorBroker` requires distinct process and 32-byte
key pins for Forge, Studio, Cline, OpenCode, LM Studio and Ollama. A trusted
controller must supply pins independently of the reports. Each broker instance
creates a fresh generation. A single round issues a random 128-bit challenge
per source, checks the connected peer before and after each exchange and again
at completion, and rejects concurrent rounds. Transport adapters must derive
the identity from OS handles and enforce the shared five-second monotonic
deadline; the broker rejects late returns but cannot interrupt a blocked adapter.

The frame is a 32-byte HMAC-SHA256 tag followed by ASCII JSON, 4096 bytes
maximum including the tag. The MAC covers the versioned source, generation,
challenge and process identity context plus the exact payload. It provides
integrity, not confidentiality. Only complete observations captured after
challenge issuance and still fresh at completion reach a consistent result.
The inventory comparison independently checks job-to-source assignments,
host observations and the pinned read-only SQLite journal. Missing, invalid
or replayed reports discard the entire round. No result authorizes dispatch,
releases resources or marks live inventory verified.

PIR `verify.command`: Windows tests exercise an ephemeral key delivered over
child stdin and a pinned named pipe for a synthetic Studio-role idle report
(256-byte fixture transport); five other channels are in-memory fixtures.
Tests also exercise six simulated sources with a nonempty journal, replay
under fixed wall time, process replacement and payload tampering. No live
application collectors, durable key provisioning, dedicated service isolation
or host-wide coverage are established. IPC latency and `host.ram`/`host.vram`
peaks are unmeasured. No model invocation.

### Running Studio: external Windows observer

`python -B -m tools.ai_forge.governor_studio_collector --pid PID --birth FILETIME`
requires an independently retained Studio process pin from the controller.
For the local rehearsal the operator observed the existing listener and pinned
its Node process creation time before starting the observer. This is weaker
than a broker retaining a handle from launch. Never adopt a replacement PID.

The ordinary-user controller pins the child adapter separately and provisions
a fresh 32-byte key over inherited stdin. It verifies the named-pipe peer
around a one-use challenge. The adapter checks the loopback listener and
server side of the exact established TCP connection against the Studio pin
before and after each GET of `/api/jobs` and `/api/sprint/live`. Responses
are bounded, with no redirects. Only aggregate job and sprint state is
returned. No credentials, job details or key material are persisted.

The adapter authenticates its own summary under `studio.http-observation.v1`.
Studio itself has no key and its two HTTP responses are neither signed nor
atomic. No job owner, worker or GPU attribution can be established. The
summary is always incomplete, rejected by the normal collector decoder,
and never fills the Studio slot. Unknown states, changed peers or invalid
frames suppress the counts. No broker installation, restart or live admission.

PIR `verify.command`: Windows live sample for PID 21060 authenticated the
adapter and observed zero running jobs and an idle sprint. An intentionally
different creation FILETIME returned no counts. Both returned HOLD. Five
adapter tests passed. `host.ram`, `host.vram` peaks and IPC latency unmeasured.

### Native Studio reporting on Windows

`python -B -m tools.ai_forge.governor_studio_native` starts a separate
`studio/server.js --collector-stdio` instance on an ephemeral loopback port.
It requires a non-elevated controller, Node and installed Studio dependencies.
Only GET `/api/jobs` and `/api/sprint/live` are available over HTTP. The
controller pins the child user, PID, creation FILETIME and listener and
provisions a one-use key, challenge and generation through inherited stdin.
The Node process signs the snapshot in memory using `aios.collector.v1`.
No authentication material is placed in arguments, environment or a file.
Closing stdin ends this instance; no existing dashboard is restarted.

Completeness covers this instance's job map only. Running jobs require a
broker binding and matching internal worker PID, birth and GPU attribution;
Studio is the owner. The controller checks worker identities before and
after the exchange. Unknown activity, missing or surplus bindings and
replay fail closed. Hosted job entries currently lack those worker fields;
they cannot be accepted as running managed jobs. A successful idle report
does not attest port 3000, host inventory, other applications or admission.

PIR `verify.command`: five consecutive isolated native idle reports accepted
on Windows. One native Studio channel and five simulated channels reconciled
under HOLD. A fabricated binding was rejected. Positive active attribution
was tested with synthetic Node state only. The existing dashboard remained
on its original PID. `host.ram`, `host.vram` peaks and IPC latency unmeasured.

### Broker-managed dashboard lifecycle (isolated Windows test)

`launch_studio(dashboard=True)` starts the normal dashboard routes and assets
on an ephemeral IPv4 loopback port. The controller supplies temporary bridge
and RAG storage and does not forward credentials. This is a separate process,
not a sandbox for the shared repository. The primary dashboard is untouched.
The controller retains the process handle, pins the listener and checks PID
and FILETIME. The inherited channel accepts at most 128 challenges under
one generation and key. Restart requires fresh provisioning.

After an authenticated idle round, only the private channel can start one
fixed disposable Node child. It reads no work, uses no model and exits on
stdin closure or a 30-second timeout. Studio retains the child handle and
checks the PID; the broker supplies and rechecks the Windows birth time.
The probe is separate from HTTP jobs so a browser cannot cancel or relabel
it. Additional untracked children or missing attribution invalidate a report.
The broker's shadow reservation remains UNCERTAIN after exit and cannot be
released automatically. Normal inference requests remain HOLD.

PIR `verify.command`, `verify.sandbox`: run
`python -B -m unittest -v tools.ai_forge.tests.test_governor_collectors`.
Windows checks cover the dashboard HTML, JS, state, dry run and blocked
chat, real worker binding, signed active inventory, broker and Node replay
rejection, exit and retained budget. Five other sources, resource samples
and the host scan are fixtures. No production service, exclusive gateway
or live admission is verified. `host.ram`, `host.vram` peaks and IPC latency
unmeasured.

### Collector receipt clock synchronization (isolated Windows test)

Node and Python wall clocks in separate processes can differ by a few
milliseconds even on one host: `Date.now()` has whole-millisecond resolution
and was observed both ahead of and behind Python `time.time()`. Waiting for
one Node clock tick alone was insufficient, so a fresh signed report could be
rejected as pre-issuance or sub-millisecond future-dated. The native Studio
channel now carries the broker's `not_before` issuance timestamp in the
private request. Before sampling, Node waits until its own `Date.now()` is
strictly beyond both receipt and that issuance bound. The payload still
records the child's own capture time.

`CLOCK_SKEW_SECONDS = 0.05` allows only a bounded future-side offset in
`_decode`, `CollectorBroker.observe` and inventory freshness checks. The
post-issuance lower bound and five-second staleness window remain enforced.
Deterministic tests accept +10 ms and reject +100 ms, +1 s, +60 s and -1 ms;
80 consecutive isolated managed-dashboard idle, active-worker and
stop rounds plus 10 repeated targeted suites passed on Windows. Existing
Studio port 3000 was untouched. This is clock reconciliation for the fixture
protocol, not a durable service clock or admission authority. PIR
`verify.command`, `verify.sandbox`; `host.ram`, `host.vram` peaks and IPC
latency unmeasured; no inference calls. Release HOLD, readiness 38/100,
approval AWAITING_HUMAN.

### Native Forge reporting on Windows

`python -B -m tools.ai_forge.governor_forge_native` starts a separate Forge
web server on a temporary root and ephemeral IPv4 loopback port. It requires
a non-elevated controller, Python and the repository's Forge dependencies.
The controller pins the child user, PID, creation FILETIME and listener and
provisions a fresh 32-byte key over inherited stdin. The child signs its
observations in memory using `aios.collector.v1`; no key is placed in
arguments, environment or a file. Closing stdin ends the isolated instance;
the running Forge dashboard/service is not restarted or attested.

Completeness covers only this isolated Forge instance: active executions
must be zero, the scheduler disabled and no sprint running. Any running job
must have exactly one broker-supplied worker binding whose PID and creation
FILETIME match the real `JobManager` subprocess and differ from the owner.
Missing or surplus bindings, unknown statuses, changed worker or channel
identities, generation changes and replayed challenges fail closed.
`JobManager.start_job` accepts an optional strict `job_id` so a fixture
reservation can deterministically bind that job; invalid or duplicate IDs
are rejected and this does not authorize dispatch.

After an authenticated idle report, only the private channel can start one
fixed disposable Python subprocess. It performs no model or file work, has
a bounded lifetime, and is checked for ordinary-user token and Windows
identity. Stopping waits for job exit and verifies the worker process is
gone. Replay rejection or channel exit cancels and reaps the probe. Its
shadow reservation remains UNCERTAIN after exit and blocks later requests;
there is no automatic release. `observe_native()` always returns
`decision: "HOLD"`, `inventory_verified: false`, `authorizes_dispatch: false`
and `releases_resources: false`, with only source-authentication,
completeness and report-acceptance booleans plus job count. Hosted Forge
jobs, other applications, Cline, OpenCode, LM Studio and Ollama remain
uncovered by this collector.

PIR `verify.command`, `verify.sandbox`: run
`python -B -m unittest -v tools.ai_forge.tests.test_governor_collectors tools.ai_forge.tests.test_build_runner`.
Windows checks cover isolated idle and active signed reports, a real
disposable worker binding, broker and child replay rejection, exit reaping
and retained UNCERTAIN budget. Five other sources, resource samples and the
host scan are fixtures. No production service, protected key provisioning,
exclusive gateway or live admission is verified. `host.ram`, `host.vram`
peaks and IPC latency unmeasured; zero model calls.

### Native LM Studio CPU runtime reporting on Windows

`python -B -m tools.ai_forge.governor_lmstudio_native` starts an isolated
controller-pinned Python supervisor child serving a private stdio channel.
The supervisor discovers the locally installed LM Studio CPU backend
`llama-server.exe` under
`~/.lmstudio/extensions/backends/llama.cpp-win-x86_64-avx2-*/` (regular,
non-reparse file; the binary is not signature-attested) and signs observations
in memory using `aios.collector.v1`. The controller pins the supervisor user,
PID and creation FILETIME and provisions a fresh 32-byte key over inherited
stdin; no key is placed in arguments, environment or a file. No listener is
opened by the supervisor.

After an authenticated idle report, only the private channel can start one
fixed disposable CPU runtime worker. `llama-server.exe` is launched with
`--host 127.0.0.1 --port 0 --models-dir <empty temporary directory> --no-ui
--no-models-autoload --device none`. It runs in router mode with zero models
and performs no inference. The supervisor reads its ephemeral loopback port,
requires `/v1/models` to return an empty list, and checks the worker PID and
listener. The controller independently pins the worker PID and creation
FILETIME, ordinary-user token, and exact loopback LISTEN socket ownership on a
port other than 1234 or 3000 before and after exchanges. The resulting job is
`lmstudio-probe`, owned by the supervisor, with `gpu: false`.

LM Studio's `llama-server.exe` cannot sign HMAC itself; the pinned supervisor
signs observations about the pinned worker it launched. Completeness covers
only this isolated supervisor/runtime pair. The running LM Studio application
and service, its internal server on port 1234, user model files and any direct
model load are neither contacted nor attested. Missing models, non-empty model
inventory, changed worker identity or listener, missing or surplus bindings,
generation changes and replayed challenges fail closed. `stop-probe`
terminates only the disposable worker, waits for exit and removes its temporary
directory; replay rejection and channel exit reap it too. Its shadow
reservation remains `UNCERTAIN` after exit and blocks later requests; there is
no automatic release. `observe_native()` always returns `decision: "HOLD"`,
`inventory_verified: false`, `authorizes_dispatch: false` and
`releases_resources: false`, with only source-authentication, completeness and
report-acceptance booleans plus job count.

PIR `verify.command`, `verify.sandbox`: run
`python -B -m unittest -v tools.ai_forge.tests.test_governor_collectors`.
Windows checks cover isolated idle and active signed reports, a real
disposable `llama-server.exe` worker binding, empty-model routing, listener
ownership, broker and child replay rejection, unattributed binding rejection,
exit reaping and retained `UNCERTAIN` budget. Five other sources, resource
samples and the host scan are fixtures. Existing Studio port 3000, LM Studio
port 1234 and gateway port 12349 were unchanged after the run and no
`llama-server.exe` process remained. No production service, protected key
provisioning, exclusive gateway, real model load or live admission is
verified. `host.ram`, `host.vram` peaks and IPC latency unmeasured; zero model
calls.


### Isolated runtime containment and Ollama blocker

The LM Studio supervisor is now assigned to an unnamed, noninheritable
Windows Job Object before any private request starts its worker. The
controller compares the exact job-member identities with the pinned supervisor
and worker both before and after reports; unknown or surplus members are
rejected. Normal exit is attempted first; on abnormal exit the controller
terminates only that disposable job and waits for the member list to be empty
and observed member identities to exit: the first crash test showed that an
empty Windows job member list can precede process-handle signaling.
Closing the last job handle also requests termination. Reserved live service
ports (1234, 3000, 8080, 8081, 8795, 11434, 12349) are rejected before HTTP.
This containment is not a security sandbox, host inventory or dispatch gate.

A separate Ollama feasibility experiment on the installed Windows runtime
(D:/Ollama/ollama.exe) did not pass. Attempt 1: the restricted supervisor
reported missing VRAM telemetry despite host telemetry being available.
Attempt 2: moving the read-only headroom check to the controller allowed a
disposable CPU-only, cloud-disabled, empty-store process to start, but the
bounded ephemeral loopback listener was not observed within eight seconds.
The start failed closed; a temporary directory was briefly locked during
cleanup. No inference was requested. The owned tree was reaped, its exact
temporary path removed, and the original Studio, LM Studio and gateway
listeners were unchanged. The experimental code was withdrawn rather than
accepting a simulated success. The uncommitted prototype and diff are
retained as non-executable text in ignored local state for future review.
Ollama remains unverified; the timeout cause is unknown. A future scoped
investigation must isolate startup logging and explicitly verify child profile,
empty store, local-only settings, listener ownership, and process-tree
cleanup; do not retry an identical startup or relax memory limits.

OpenCode 2.6.6 and Cline 3.0.77 installed package metadata were inspected.
OpenCode's documented automatic local-provider discovery is incompatible
with contacting no existing LM Studio server on port 1234 unless explicitly
disabled and verified. Cline one-shot defaults can auto-approve, and Zen
uses a background hub; neither is an allowed idle observation path. See
[OpenCode model discovery](https://opencode.ai/docs/models/) and
[Cline config](https://docs.cline.bot/getting-started/config); installed
version behavior must be independently tested. These are prerequisites, not
native collector completion.

PIR `verify.command`, `verify.sandbox`, `host.ram`, `host.vram`: targeted
collector regressions exercise real Windows supervisor termination, contained
worker cleanup and port rejection. No inference or measured speed improvement;
live peaks and IPC latency remain unmeasured. Real dispatch, release and
automatic recovery remain HOLD.

### Collector role binding and parallel native-runtime research

An authenticated report must now identify its exact controller-pinned process
as job owner. A worker cannot be any collector PID, including its own. The
adversarial regression first reproduced both false-consistent outcomes with
matching fixture journal/source pins and synthetic host scan; both now reject
before reconciliation. The journal bytes are unchanged. This improves the
fixture comparator, not live inventory, and does not authorize dispatch.

Three independent read-only reviews provided these next-step candidates:

- OpenCode: [ACP stdio](https://opencode.ai/docs/cli/acp/) is a private
  initialization channel, not a network sandbox. [Automatic discovery](https://opencode.ai/docs/models/)
  can contact local model services; [mandatory plugins](https://opencode.ai/docs/plugins/)
  cannot all be disabled. Desktop metadata 2.6.6 and npm metadata 2.6.7
  differ. No launch, version handshake, or complete inventory evidence.
  Require proven network isolation before native initialization.
- Cline: installed 3.0.77 native binary inspection indicates the ACP branch
  precedes normal data-directory sandbox setup. Explicitly isolated environment
  and credential-free configuration are needed; initialize alone does not
  advertise session enumeration, and new-session initialization can access
  providers. Consider the local-only ClineCore SDK with a denied fetch adapter
  for a disposable fixture only after dependency/egress validation. No launch.
- Ollama: installed binary metadata v0.40.26, source revision
  `e26e8ad74e547a85e3c723c7410cee2ffe87cedf`. Pinned upstream startup code
  creates an identity key in the process home before binding and emits the
  listener log after server setup. Port zero is accepted by envconfig. A
  separate diagnostic should distinguish process exit, actual PID-owned socket
  bind and HTTP readiness; bound startup logs must be privately retained with
  secrets redacted. See [pinned source](https://github.com/ollama/ollama/tree/e26e8ad74e547a85e3c723c7410cee2ffe87cedf).
  No further runtime attempt in this review; cause of prior timeout unknown.

PIR `verify.command`, `verify.sandbox`: fixture ownership regression only.
No local model calls, no native runtime inference or measured speedup. Host
inventory and protected admission remain unverified; real dispatch HOLD.

### Bounded runtime diagnostic preparation

The controller-owned Windows Job Object now optionally accepts a bounded
1ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“512 MiB committed-memory ceiling, rejects invalid values before any OS
call, and reads back the kernel limit flags and byte ceiling before assigning
its blocked child. A native 64-bit fixture independently read back a 512 MiB
limit and kill-on-close flag, then released and reaped a fixed Python child.
This is committed-memory accounting for that disposable tree, not host-wide
RAM or VRAM control, network isolation, or permission to launch inference.
Existing callers retain their prior cap behavior.

The follow-up read-only Ollama source review found an additional hard blocker:
[`server/routes.go` at the pinned revision](https://github.com/ollama/ollama/blob/e26e8ad74e547a85e3c723c7410cee2ffe87cedf/server/routes.go)
starts GPU discovery unconditionally after the listener log, before HTTP
serving. [The pinned discovery runner](https://github.com/ollama/ollama/blob/e26e8ad74e547a85e3c723c7410cee2ffe87cedf/discover/runner.go)
can run up to 90 seconds on Windows; [its llama-server helper](https://github.com/ollama/ollama/blob/e26e8ad74e547a85e3c723c7410cee2ffe87cedf/discover/llama_server.go)
uses another randomized loopback port. CPU visibility flags and NO_CLOUD
cannot prove that native discovery opens no other ports or GPU devices. HTTP
proxy settings and the Job Object cannot enforce network isolation. Do not
repeat native host startup until independent isolation is proven. This does
not establish the cause of the earlier timeout. No Ollama runtime was launched.

PIR `verify.command`, `verify.sandbox`: bounded native Windows fixture and
regressions; host peak memory and performance not measured. Dispatch HOLD.

### ClineCore isolated SDK feasibility result

The installed Node 26.15.0 [permission model](https://nodejs.org/download/docs/latest-v26.x/api/permissions.html)
provides trusted-code resource restrictions, not a malicious-code or OS-wide
sandbox. A bounded disposable Node process under a 512 MiB kernel job cap
proved that network permission was false, a connection to a controller-owned
ephemeral listener was denied, a read of a synthetic sibling file was denied,
a child-process invocation was denied, and a fixture-local write succeeded.
The owned listener accepted zero connections; no live service was queried.

Two separate ClineCore 0.2.3 import experiments used the same restricted
permissions, a fresh private profile, explicit local backend environment,
no provider credentials, and a denied global fetch adapter. The first failed
at import with ERR_ACCESS_DENIED (4.015 s). The second was a narrower
import-only diagnostic (1.282 s), returning FileSystemRead denied outside
the fixture and installed Cline package. ClineCore.create/listHistory were
never reached; source authentication and native inventory remain unverified.
Only the resource classification was retained, not an external filename or
contents. No session or model calls, no broad filesystem allowance, no native
Cline CLI launch; both owned processes exited, temp profiles removed and
controller-owned listeners accepted no connection. Existing services remain
untouched. Two attempts exhausted: do not widen permissions or retry.

Escalation: require a separately verifiable isolated native environment or
review a narrowly vendored SDK adapter with an explicit dependency boundary;
no assumption that the Node permission model is a production sandbox.
PIR `verify.command`, `verify.sandbox`: measured diagnostic elapsed times above
only; no speedup, resource peak or host-wide inventory claim. HOLD.

### Disposable Windows AppContainer feasibility (synthetic only)

A separately authorized, non-elevated diagnostic used only a self-authored
Rust fixture, unique per-user AppContainer profiles, private temporary
fixture permissions, a controller-owned named event, and a controller-owned
ephemeral loopback listener. No live agent, model, gateway or GPU was
invoked. No existing application or system ACL, capability, firewall or
loopback exemption was modified.

- Attempt 1: profile and fixture compiled and created, but suspended
  CreateProcessW failed with Win32 203 (missing environment option).
  The diagnostic removed its profile and fixture; no child ran.
- Attempt 2: supplied a sorted, explicitly generated credential-free
  environment with the container's own local-app-data and temp paths, as
  described by [Microsoft's AppContainer launch guide](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer).
  Before resuming the suspended child, the controller verified AppContainer
  status, expected package SID, low integrity, zero capabilities, exact
  owned process identity, and a kernel-read-back 512 MiB job commit cap.
- Six of seven synthetic checks passed: allowed file read/write, denied
  sibling read/write, denied access to the controller's named event,
  and creation/open of the child's own named event. Parent independently
  confirmed the write and unchanged sibling canary. The ordinary controller
  could connect to the listener before the isolated attempt.
- Network isolation **not verified**: the child did not report the expected
  explicit WSAEACCES result from the bounded connection attempt. The
  controller accepted zero additional connections. The child did not report
  the actual error, so a timeout or other condition cannot be distinguished
  from an access denial. This remains HOLD, not a network-isolation pass.
- The owned process exited, the job emptied, the unique profiles were
  deleted and their local-data paths absent, and the fixture trees removed.
  Existing Studio/gateway listeners were unchanged. Profile deletion is
  cleanup evidence for this test, not a comprehensive registry forensic
  attestation.

The measured diagnostic elapsed times were 0.656 s and 2.469 s. Pre-launch
physical RAM used was 9704/9715 MiB, available 6318/6307 MiB, commit headroom
16724/16700 MiB; VRAM 566 MiB with external display. The source and raw
receipts are retained locally under ignored state as
appcontainer-child.rs, appcontainer-test.py.txt, appcontainer-test-v2.py.txt and
appcontainer-test-attempt{1,2}.json. No inference, latency improvement,
GPU isolation, or complete authoritative active inventory was established.
No further attempt under this approval: two diagnostic attempts exhausted.
A future independently reviewed network test must preserve exact socket
error evidence and the positive control without touching live services;
even a successful loopback probe would not establish GPU isolation or
native application behavior. See
[AppContainer isolation overview](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation)
and [profile cleanup contract](https://learn.microsoft.com/windows/win32/api/userenv/nf-userenv-deleteappcontainerprofile).

PIR: verify.command, verify.sandbox, host.ram, host.vram. This is native
synthetic fixture evidence only, not production admission. Release HOLD,
approval AWAITING_HUMAN, dispatch disallowed.


Independent review recommends a separately approved follow-up with the
[read-only loopback exemption query](https://learn.microsoft.com/en-us/windows/win32/api/networkisolation/nf-networkisolation-networkisolationgetappcontainerconfig),
positive controller connection before and after the child probe, immediate
[WSAGetLastError](https://learn.microsoft.com/en-us/windows/desktop/api/winsock/nf-winsock-wsagetlasterror),
bounded nonblocking select and SO_ERROR, and explicit classification of
10013 permission denied versus timeout/refused/unavailable. No exemption,
firewall or ACL broadening. This cannot prove GPU/device isolation. Native
agent runs still require a separately authorized enforceable boundary,
such as a disposable offline guest without GPU or host mounts.

The first full-CI attempt rejected diagnostic .py files even in ignored state
(repository structural constraint). Source bytes were retained as .py.txt
and disposable bytecode removed. No verifier or allowlist was changed.

### Exact Windows loopback diagnostic (independently reviewed)

A separate human-approved synthetic diagnostic used the same private
AppContainer fixture and new, capability-free profiles, never an actual
agent or model. The Microsoft read-only
[exemption query](https://learn.microsoft.com/en-us/windows/win32/api/netfw/nf-netfw-networkisolationgetappcontainerconfig)
and bounded [Winsock select/SO_ERROR](https://learn.microsoft.com/en-us/windows/desktop/api/winsock2/nf-winsock2-select)
were independently reviewed before launch. No existing ACL, capabilities,
firewall configuration or exemptions were altered. No live endpoint was
contacted; only an owned ephemeral IPv4 loopback listener was used.

- Attempt 1: the child exited with code 0; a single immediate job-membership
  observation did not establish an empty job and the harness stopped without
  preserving the socket receipt. This is inconclusive, not a denial or escape.
  Profile, child and fixture cleanup were confirmed (4.422 s).
- Attempt 2: the harness retained the socket result before confirming empty
  job membership with a bounded observation loop. The temporary SID was not
  present in the exemption list before or after execution. The child token
  matched the expected package SID, zero capabilities and low integrity, with
  the verified 512 MiB job cap. The controller's nonce-authenticated
  unrestricted connections succeeded before and after the child probe, with
  zero unexpected accepted connections.
- The actual network result was immediate WSAEWOULDBLOCK (10035), then
  select returned 0 after its two-second bound. SO_ERROR was **not queried**
  because readiness was absent; the receipt's zero is an unused field, not
  a successful connection or a verified denial. WSAEACCES (10013) was not
  observed. The exact network-denial gate remains **HOLD**.
- The second diagnostic took 2.532 s and confirmed empty owned job, child
  exit, profile deletion and fixture removal. RAM before resume was
  9766 MiB used / 6255 MiB available, commit headroom 16878 MiB, VRAM
  566 MiB (external display). Existing Studio and model listeners were
  unchanged across both attempts.

Retained ignored-state sources: appcontainer-network-child.rs,
appcontainer-network-test.py.txt and appcontainer-network-test-v2.py.txt;
raw receipts appcontainer-network-result.json and
appcontainer-network-result-v2.json. Two attempts under this narrow approval
are exhausted. Do not retry by weakening the gate, broadening permissions,
altering firewall/exemptions, or testing a live service. The test only
establishes observed non-connection to this exact synthetic TCP endpoint,
not a general egress guarantee; no GPU/device or native agent isolation
has been established. A distinct offline guest with no NIC/GPU/host mounts
remains the preferred next boundary to evaluate after authorized setup;
do not infer host-wide active inventory or dispatch rights from this.

PIR: verify.command, verify.sandbox, host.ram, host.vram. Diagnostic time
and pre-launch samples only, no peak measurement or speed improvement
claim. Release HOLD, approval AWAITING_HUMAN, readiness 38/100.

### Offline Linux synthetic execution lifecycle (checkpoint 68 input)

A separately authorized, independently source-reviewed test used exact
Git source `c28d737176b52d812608ad97e19fe21cbd3a38ff` from the integration
worktree. The previously signature-verified Ubuntu Minimal 24.04 image
had the same published SHA-256 before and after the test. A fresh qcow2
overlay and read-only NoCloud seed contained only 17 selected Git files and
the self-authored fixed fixture. QEMU WHPX ran with 1 GiB RAM, 2 vCPUs,
`-nic none -vga none -display none -monitor none`, no GPU passthrough,
host mounts, or credentials. Guest kernel 6.8.0-155-generic, Python 3.12.3.
The guest saw loopback only and no tested NVIDIA/render device paths.

**Synthetic lifecycle PASS**, guest marker and QEMU exit both zero:

- Actual root-private socket and DB mode 0600; a competing broker could not
  acquire the retained lock. Real IPC `shadow_reserve` returned HOLD
  (preview-only), with no change to the database or dispatch authority.
- Separate direct fixture-store contention used an explicitly synthetic
  100 MiB free budget: two concurrent 64 MiB CPU requests produced exactly
  one SHADOW_RESERVED and one HOLD. One PENDING row; neither authorized
  dispatch. The test workload was explicitly human-authorized, not launched
  by the broker or the reservation API.
- Read-back cgroup v2 limits: 64 MiB memory, 4 tasks, zero swap.
  A blocked disposable unprivileged worker entered the cgroup before
  performing the fixed calculation. Parent and descendant PID/boot UUID/
  start ticks matched kernel observations. Two tasks, current
  12,681,216 bytes, peak 12,836,864 bytes, zero OOM events; deterministic
  SHA-256 matched the controller calculation.
- While the worker remained live, the owned broker was killed and reaped.
  Stale socket prevented startup without altering DB bytes. After removing
  only that fixture socket, restart against the pinned store identity
  changed OBSERVED to UNCERTAIN. History PENDING/OBSERVED/UNCERTAIN,
  original reservation token and 64 MiB retained; both new reservations
  and previews HOLD. No release or dispatch.
- Killing the unique owned cgroup reaped the worker and left
  `cgroup.events populated 0`, no surviving observed worker identity.
  Even after confirmed containment cleanup the UNCERTAIN reservation stayed
  allocated; the temporary fixture was removed inside the guest, and QEMU
  exited normally. Existing Studio and model listeners were unchanged.

Host sampled peak: 10,259.32 MiB RAM, 566 MiB VRAM (external display);
165.063 s total including offline boot/network wait. This is not a
performance improvement claim. The actual live guest sample had unknown
GPU/display, `active_jobs_known=false`; the guest's 1 GiB is below the
production hardware floor. Synthetic numbers cannot establish real client
admission, authoritative inventory or production dispatch. No real model,
agent, gateway or Bazzite production workload executed.

Evidence retained under ignored state
`governor-linux-fixture/lifecycle-c28d737/`: fixture and launch sources,
input manifest, seed/archive/overlay, serial and VM receipts.
Serial SHA-256 `e47caa47ebbfa4151d644c50635e178440a49c100265f5626264a9c7141a63bd`;
VM receipt SHA-256 `528a1b516603bd09af634808361c55efbb4d0e2566500ce0785c0de8ccbf9c7a`.
References: [QEMU invocation](https://www.qemu.org/docs/master/system/qemu-manpage.html)
and [kernel cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html).
PIR: verify.command, verify.sandbox, host.ram, host.vram. This validates
only the isolated synthetic lifecycle, not the integration of a new dispatch
path. Keep native Windows execution HOLD, real client dispatch disabled,
readiness 38/100, release HOLD and approval AWAITING_HUMAN.

### Repeatable lifecycle regression (opt-in)

The tracked test `tools/ai_forge/tests/test_governor_lifecycle.py` preserves
the synthetic lifecycle and adds a read-only guest preflight. Ordinary
discovery runs guard unit tests only; the lifecycle itself is skipped.
Do not enable it on a workstation or a shared Linux host.

For a **separately approved** disposable offline QEMU guest, prepare a pinned
Git archive, fresh overlay and read-only NoCloud CIDATA seed with the fixture
hostname `governor-fixture` and instance ID `governor-lifecycle-<git SHA>`.
Independently verify the host launch arguments, image/seed hashes, 2 vCPUs,
1 GiB RAM, no NIC, GPU, host shares, sockets or credentials, and host resource
headroom. Inside that guest only, as root with assertions enabled, set
`AIOS_GOVERNOR_LIFECYCLE_FIXTURE=DISPOSABLE_QEMU_OFFLINE` and
`AIOS_GOVERNOR_LIFECYCLE_INSTANCE` to the exact seed instance ID, then run
`python -B -m unittest -v tools.ai_forge.tests.test_governor_lifecycle`
from the extracted repository root. Guard mismatches or unavailable
observations are failures, not permission to reconfigure the guest.
The test requires existing memory and pids cgroup controllers and cleans
only its uniquely owned fixture. Host controller must independently capture
guest exit, serial evidence and VM exit; guest observations alone do not
prove the host boundary. The earlier one-off evidence above remains distinct from the
tracked regression attempt documented below.
No live dispatch, automatic release, installation or promotion is enabled.


### Tracked exact regression attempt (checkpoint 70 input)

**HOLD: guest guard incompatibility, no synthetic workload executed.**
One separately human-authorized offline QEMU run used exact Git source
`33acf0ffb8793c4b8e33d0cbf57051d36a870c1a`. Both archive and tracked test
SHA-256 checks passed inside the guest. The previously signature-verified
Ubuntu Minimal 24.04 image and read-only NoCloud CIDATA seed hashes
matched before/after. The fresh overlay ran with 1 GiB RAM, 2 CPUs and
the same reviewed no-NIC/no-GPU/no-sharing launch boundary.

Seven cross-platform guard tests actually passed in Linux; the eighth
test stopped before `live_snapshot`, cgroup creation, broker/worker
launch or reservation mutation. The exact error was
`RuntimeError: lifecycle fixture guard failed: fixture identity`.
Read-only diagnostic observations in that guest:

- QEMU Standard PC, expected hostname and exact pinned instance ID.
- cloud-init 26.2 reported `v1.cloud_name=unknown`, not `nocloud`.
  This does not identify the datasource; do not treat unknown as trusted.
- Only loopback, no observed GPU, 2 CPUs, 984,168 KiB RAM; verified
  read-only CIDATA seed on vdb.
- Disk names included vda, vdb, sr0 and fd0. Presence does not establish
  whether the legacy removable devices are empty. The local-mount
  predicate and root-on-vda string predicate were false. Kernel serial
  independently shows ext4 vda1 mounted as root (253:1), but complete
  mount types and current mount device identity were not captured.

No guard was bypassed, no guest reconfiguration was attempted, and
there was no second VM launch. Guest test exit **1**, QEMU exit **0**,
owned QEMU exited; existing listener PIDs unchanged. Host sampled
maxima 10,581.94 MiB RAM and 567 MiB VRAM (external), wall time 163.844 s.
These are sampled observations, not guaranteed true peaks or speedup.

Evidence in ignored state `governor-linux-fixture/tracked-33acf0f/`:
pinned Git archive, launch source, fresh seed/overlay, serial and VM
receipts. Serial SHA-256
`a910b001bd4fc499f3b05b1c52573e8c3059403ae1907c55ad82af17c32cc97c`;
VM receipt SHA-256
`2d5cc80828765585991ab84067557cd77578f33f9a93d67ba2dc861c0f84ddde`.
PIR: verify.command, verify.sandbox, host.ram, host.vram. This is negative
compatibility evidence, not a Linux lifecycle PASS. Do not waive identity,
disk or mount checks to turn it green. Next separately authorized step:
small read-only guest diagnostic of actual datasource/platform and exact
instance, mount types and root major/minor mapped to sysfs block identity,
legacy removable disk size/identity, explicit host launch arguments and
seed identity; then repair only demonstrated observation mismatch with
deterministic rejection tests. No production dispatch or permission
change. Readiness 38/100, release HOLD, approval AWAITING_HUMAN.


### Read-only guest diagnostic and observation correction (checkpoint 71 input)

One separately authorized offline Ubuntu guest diagnostic completed with
exit 0 in guest and QEMU. Input revision
`4d41bf6b9bbfd867d23b2b320fbf6cd6b851ef55`. The same signature-verified
base, fresh overlay, read-only CIDATA, 1 GiB/2 vCPU and no network,
GPU or host shares were independently reviewed. Only observations ran;
no broker, cgroup mutation or worker. Existing listener identities were
unchanged and the owned process exited. Sampled host maxima 10,884.48 MiB
RAM and 721 MiB VRAM (external), duration 163.046 s.

Actual observations resolve three mismatched predicates and one
configuration issue:

* cloud-init reports cloud_name=unknown, platform=nocloud, and
  subplatform=config-disk (/dev/vdb), with the exact fixture instance.
  The guard now requires exact platform/subplatform as well as pinned
  instance, hostname and read-only CIDATA; unknown alone still fails.
* Root mount is ext4 device 253:1, sysfs vda1 under vda. The guard now
  checks one root mount by resolved kernel device, rather than a source
  string alias. Missing, foreign, malformed and ambiguous roots fail.
* The only additional filesystem type is binfmt_misc, the kernel-local
  pseudo-filesystem. It is included explicitly; shared/unknown types
  remain rejected.
* Legacy sr0 and fd0 report nonzero sizes (2097151 and 8 sectors).
  They are NOT waived. Exact vda/vdb disk inventory remains required.
  For a future separately approved run, request explicit QEMU
  `-nodefaults` with the same explicit virtio drives, serial and
  no-NIC/no-GPU boundary; verify actual disk inventory before workload.
  The new launch configuration was subsequently verified as described below.

Evidence in ignored state `governor-linux-fixture/diagnostic-4d41bf6/`.
Serial SHA-256
`6b38c830c3115f8444f560bb18d72a7b7b59e878b6711e3345b5c54d3e2ba124`;
VM receipt SHA-256
`a8ec83906a5338d09dd16cf193045edb3d91ff74ee5ef1b2bd223d8538227b9e`.
Deterministic tests cover exact metadata, root aliases and rejection
cases, local mount type and rejection of the observed extra disks.
The corrected guard and changed launch were subsequently verified in a newly
authorized guest below. Diagnostic success is NOT tracked lifecycle PASS,
host-wide inventory evidence, admission or release authorization.
PIR: verify.command, verify.sandbox, host.ram, host.vram. Readiness
38/100; release HOLD; approval AWAITING_HUMAN.


### Corrected exact tracked Linux lifecycle PASS (checkpoint 72 input)

One separately human-authorized run used exact Git source
`f0e7dfe59346c8607d4c9a229315f04455c81aa1` and the corrected guard.
The independently reviewed host invocation retained the same verified
Ubuntu 24.04 image and explicit two virtio drives, read-only CIDATA,
serial, 1 GiB RAM/2 vCPU and no network, GPU or host shares, and
added `-nodefaults`. Archive and test SHA-256 checks passed inside the
guest. The strict guest guard passed without changing the exact disk
set, confirming that the corrected observations and launch resolved
the prior compatibility rejection.

**12/12 tracked tests passed on actual Linux 6.8.0-155-generic** (0.288 s
test suite; not inclusive of VM boot). This includes eleven guard tests
and one complete separately authorized synthetic lifecycle:

- Observed live guest snapshot had unknown VRAM/display and
  `active_jobs_known=false`; it was not treated as trusted production
  capacity. Actual broker IPC refused reservation, and competing broker
  ownership was denied.
- With artificial 100 MiB free RAM in the fixture store, two concurrent
  requests produced one HOLD and one 64 MiB SHADOW_RESERVED row. Neither
  authorized dispatch.
- Real Linux cgroup caps read back 64 MiB RAM, four tasks and zero swap.
  Fixed CPU worker and descendant used two tasks, 12,709,888 bytes
  current and 12,845,056 bytes peak; deterministic checksum matched, zero
  OOM/kill events, process identities matched kernel observations.
- Abrupt broker exit, stale socket rejection, restart against pinned
  store and worker still alive changed OBSERVED to UNCERTAIN. Original
  64 MiB reservation retained; no dispatch or release. Owned cgroup
  cleanup reaped both observed identities, populated=0, reservation
  remained UNCERTAIN.

Guest and QEMU exit **0**, owned process exited, base and seed hashes
unchanged; live host listener PIDs unchanged. Host sampled RAM maximum
10,454.03 MiB and VRAM 672 MiB (external), wall time 162.859 s including
the offline network-wait timeout. The expected failed network-wait
service was visible in the boot log; no NIC, no external contact.
This is isolated Linux synthetic lifecycle evidence, not proof of
Bazzite boot/rollback, native Windows agent containment, live GPU
control, authoritative host-wide inventory or actual application
dispatch. The previous one-off and diagnostic runs remain distinct.

Evidence in ignored state `governor-linux-fixture/corrected-f0e7dfe/`.
Exact archive SHA-256
`b363b4fdc599171ca872920daa13616e9f33fce767b85f68e01ccbc8837cdbaf`;
test SHA-256
`24134d3dbd1af35fe23a7cd46d1cc097cddb3a1af3c62cc7850bac9634db7cf2`;
serial SHA-256
`5e193126f94530c44668c381fef75ab87c54efe705a7cdee4d568b64115f46a1`;
VM receipt SHA-256
`5cd9cb0f544168cdbba512b64faade5113f7cc01151eb30e8e5230a326c9f8b8`.
PIR: verify.command, verify.sandbox, host.ram, host.vram. No speedup
claimed. No change to release or dispatch authority; readiness 38/100,
release HOLD, approval AWAITING_HUMAN.

### Fixed disposable Windows fixture cleanup

The prior full CI reported unexpected surplus membership before the fixed
child received its start byte; a subsequent retry passed. Cause unknown.
The fixed fixture now reuses the existing private kill-on-close job context
with exact membership checks, graceful exit within the context and direct
owned-child wait/stream closure even on setup failure. API binding precedes
job allocation. Cleanup errors propagate; no claim of complete descendant
history, peer authentication, network or filesystem isolation, or authoritative
host inventory is made. The detached exploratory OpenCode candidate is retained
without merging its unconditional snapshot-uncertainty tracker or unconnected
handle-transfer prototypes. PIR: verify.command; verify.sandbox, host.ram and
host.vram unmeasured for this change. Dispatch remains HOLD.

### One manually authorized offline local CPU-model feasibility run

At source revision `34f2de1765f730523fb6ba7e541abcd42487f389`, a
separately approved disposable Ubuntu guest ran one actual local model
generation, not a Forge/Studio job, governor reservation, or autonomous
daemon. The exact local LiquidAI LFM3-1.7B Q4_K_M model matched the
publisher's SHA-256 `3793e1e6e2266919d6e015287221b41100175a98eddaba92e111aed3b05c93c4`.
The CPU-only llama.cpp b11960 artifact matched its release digest and
`gh attestation verify --repo ggml-org/llama.cpp` returned success.
The missing libgomp1 dependency was pinned against Canonical's published
digest and extracted only in the guest. The independently reviewed source,
verified image, read-only seed and read-only input payload ran with 2,304 MiB
RAM, two vCPUs, no NIC, GPU, host shares, or real client dispatch.
Guest isolation observations passed before model execution; the transient
unprivileged worker had an observed 1,800 MiB memory cap, zero swap allowance
and 16-task limit. This does not establish a production reservation.

**Runtime success, coding candidate rejected.** One grammar-constrained
synthetic Python expression was generated in 1.9575 s including the runtime
wrapper. Runtime-reported load 276.06 ms, prompt evaluation 23 tokens in
275.79 ms and decode 9 runs in 418.62 ms (21.50 tokens/s); 32 total reported
evaluation tokens, exact generated-token accounting unknown. The candidate
added instead of subtracting the used budget. The independent fixed AST
predicate rejected the output without executing it: first pass 0, recovered
pass 0, verified pass 0. No second attempt; no hosted inference.

Guest exit 1, QEMU exit 0 and owned process exited; verified image, seed and
payload hashes unchanged. Existing host listener PIDs unchanged. Host
sampled maxima: RAM 12,830.68 MiB, VRAM 695 MiB (external), 315 samples over
171.109 s including offline boot/shutdown. Guest cgroup sampled memory.peak
998,756,352 bytes; systemd summary reported 2.0M, so retain distinct
observations rather than call either authoritative total peak. No baseline,
speedup, TTFT, exact output token count or separate verifier/sandbox timing.

Evidence (ignored state): `pir-governor-offline-cpu-34f2de1.json`,
SHA-256 `8667b738f97d6f80629b63fa190f20c19ff5f7363a22f339050a53eea35fbce4`.
Raw pinned scripts, attestation, serial and VM receipts are under
`governor-linux-fixture/cpu-pilot-34f2de1/`. Serial SHA-256
`d81ffb8c86b52d9e6df270a7609f5f2ec532e39912ac2836f8c035c12fbaf3a3`;
VM receipt SHA-256
`08385bd133d4de02c75ee7c74623b9824a116911a7c5d681ef69ac5828b33a56`.
PIR model.load/generation/throughput/tokens/cost and host.ram/host.vram:
historical, no API projection yet. verify.command/verify.sandbox duration
unmeasured. LFM3 remains a scout candidate, not a verified builder.
No endpoint/config/application changes and no promotion. Missing complete
inventory and trusted shared admission still block live routing; readiness
38/100, release HOLD, approval AWAITING_HUMAN. A stronger coding-specific CPU
model or a more task-appropriate scout benchmark would require a separately
bounded and authorized pilot with new provenance and resource checks.


### Matched Qwen Coder offline CPU pilot

A separately authorized single attempt at source revision
`fc94e80bfc286cc6efc6f65714928e95fa2ce76a` used the official Qwen2.5-Coder-1.5B-Instruct
Q4_K_M GGUF at publisher revision `f86cb2c1fa58255f8052cc32aeede1b7482d4361`,
1,117,320,768 bytes; SHA-256 `cc324af070c2ecbfd324a30884d2f951a7ff756aba85cb811a6ec436933bb046`.
Publisher scan notes PAIT-GGUF-100 (Jinja template present), not proof
of safety or malicious code. No host model parsing or template execution;
raw completion only in the independently reviewed offline VM, with identical
prompt, grammar, AST predicate, CPU runtime, 512 context, two threads,
24-token limit, 2,304 MiB guest and 1,800 MiB/16-task/zero-swap worker caps.
No real client dispatch, GPU access, network or host shares.

**Runtime PASS; candidate PASS.** Generated `max(0, limit - used)`;
the unchanged AST-only verifier accepted it without executing model code.
First pass 1, recovered 0, verified 1. Wrapper 1.6560 s, reported
load 197.65 ms, prompt eval 20 tokens in 197.29 ms, decode eight runs
in 324.94 ms (24.62 tok/s), 28 reported evaluation tokens. Exact generated
tokens and TTFT unknown; seed output 4294967295 despite requested 42,
greedy temp 0, no claim of repeatability. No hosted inference.

Matched LFM3 attempt: first pass 0, 1.9575 s wrapper, reported 21.50 tok/s.
This one pair favors Qwen for the synthetic constrained completion, not a
validated general coding ranking, throughput guarantee or routing promotion.

Guest/QEMU exit 0, owned exit confirmed. Base, seed and payload hashes
unchanged, existing listener PIDs unchanged. 315 host samples,
RAM 12,869.34 MiB, VRAM 695 MiB external maxima,
VM elapsed 171.032 s includes offline boot/shutdown. Guest sampled
cgroup memory.peak 903,323,648 bytes vs systemd summary
1.7M; keep separate observations.

Historical PIR receipt `pir-governor-offline-qwen-fc94e80.json` SHA-256
`715801b2fbf5f8a1458e965be5e5f38b657553e81eaae4f92a954e255fa5a74e`. Raw evidence in `governor-linux-fixture/qwen-pilot-fc94e80/`.
Serial SHA-256 `cf81534411af08f13e97b606aa34a5924387e8bafd6495fed62f7dbf1ab79257`; VM receipt SHA-256
`cae6e7360a0226e871d30b8d4083d227d6b370875b26b99ccbe4c514e8f38f16`. Same PIR operations as LFM3 pilot; separate
verification/sandbox timing and actual live dispatch unmeasured.
No projection, routing/admission or release change. Readiness 38/100,
release HOLD, approval AWAITING_HUMAN.


### Interrupted real-helper offline CPU pilot (PIR-06A)

At clean source `ee97ab11d291b50623dab1e8e0df87dee51aa707`, one
human-authorized disposable offline Linux VM was launched to draft a
real paired-latency helper, not a production Studio assignment. Reused the
pinned Qwen Coder CPU model and attested llama.cpp runtime; planned 1,024
context, two CPU threads and at most 384 generated tokens. Node 26.15.1
Linux x64 archive SHA-256 `382e7f8a496c242fcfa2063d23d7904cb5b0629a6cb059e26548f047511e41ae`
matched the official signed SHASUMS256 manifest; GPG VALIDSIG fingerprint
`890C08DB8579162FEE0DF9DB8BEAB4DFCF555EF4` matches the Node project
release key list. Trust relies on publisher keyring identity, not local
web-of-trust certification. No host model/code execution or Node installation.

Independent review cleared the corrected fixture: 21 fixed cooperative tests
including actual NaN and infinities, a known-good reference control, distinct
VM contexts and restricted unprivileged Node verifier. JSON-observable
mutation checks do not prove nonmutation of nonfinite values, and these
cases are not adversarial-proof validation or a basis for patch adoption.
The original prepared fixture was never launched; corrected v2 was the sole
launch. Admission was only a manual test preflight, not a shared reservation.

**INTERRUPTED, no recorded inference or candidate.** Preflight measured
10,469.398 MiB RAM used, 5,552.301 MiB available, 16,705.180 MiB commit
headroom and 695 MiB VRAM (external). The 2,304 MiB/2-vCPU offline QEMU
process was observed, then the command transport disconnected during boot;
recovery reported an executor key change. Serial ends in network-wait/boot
with no guest guard or generation markers. On reconnect the owned PID was
absent, no QEMU process was seen, and all three existing listener PIDs were
unchanged. Base, seed and payload hashes matched after reconnect. The
supervisor did not emit its final receipt; exit codes, actual inference
count, peak resources and post-launch latency are unknown, not zero or model
failure. No second VM or inference was launched, no patch was adopted.

Ignored state receipt `pir-governor-real-helper-interrupted-ee97ab1.json`
SHA-256 `9abe444e796dfec5b6db40f83f278ddceeb06a174f308e68084af2910ef0fcdb`;
raw source, payload, serial, and input receipt under
`governor-linux-fixture/real-helper-ee97ab1-v2/`. This interruption is not
comparable to prior model-quality runs and must not enter their reward or
speed statistics. PIR: verify.sandbox, verify.command, model.generation,
model.tokens, host.ram, host.vram; no completed-run timing or quality metrics.
Next: a separately authorized fresh run with reliable supervision and the
same caps, only after fresh headroom checks. Assignment remains HOLD;
readiness 38/100, release HOLD, approval AWAITING_HUMAN.


### Authorized real-helper retry with durable telemetry (PIR-06A)

At clean source `41040f37cd5701812d1aef01b808dcd4e39ff1e7`, one fresh, independently
reviewed offline VM retried the same Qwen Coder CPU model, runtime, task and
21 planned cooperative verification cases. The new exclusive JSONL journal
fsynced preflight, launch intent, process identity, sampled telemetry,
owned exit and listener snapshots; the final VM receipt was atomically
replaced and its hash journaled. This is measured crash-evidence
persistence for the completed run, not proof of kill-on-supervisor-death
containment. No host model/code execution or production reservation.

**Runtime PASS; candidate verification UNAVAILABLE/HOLD.** Guest
guard passed and actual generation exited 0 after 19.267 s
wrapper, reported load 1219.05 ms, prompt evaluation 136 tokens in
1218.20 ms, decode 383 runs in 16940.38 ms (22.61 tokens/s), 519 total
reported evaluation tokens. Exact generated-token count unknown. The
384-token budget yielded an incomplete placeholder plus unrelated
tests; no candidate was adopted. The fixed known-good Node verifier
control exited 127 because the minimal Ubuntu guest lacks
`libatomic.so.1`; zero of 21 fixed cases executed, candidate was not run.
Do not score this as a verified model pass or failure. Guest exit 1,
QEMU exit 0, owned exit confirmed. Host listener PIDs unchanged and
input hashes unchanged; 347 samples, peak RAM
12626.26 MiB, VRAM 695 MiB external,
VM wall time 193.093 s. Guest sampled cgroup peak
943693824 bytes differs from systemd summary 2.0M;
retain as distinct observations. No hosted inference or new run.

Ignored receipt `pir-governor-real-helper-retry-41040f3.json`, SHA-256 `a74fd13b4d7d0c6d652a1281939c7c9345f24cbbf0ab5834c33cc867e6555c25`.
Raw inputs and journal under `governor-linux-fixture/real-helper-41040f3/`;
journal SHA-256 `bbec9f36906324a4546073129c3cb1fe3036f8423ce5ae168fffa434584243a0`;
VM receipt SHA-256 `e3981ac2ea42c95462179752288dc7aaa9ed511e0286af07181d3b7409346640`.
PIR model.load/generation/throughput/tokens, verify.sandbox/command,
host.ram/host.vram. Verification time and verified quality remain
unmeasured. Next: independently pin required Node dependencies and
validate the control fixture before any new model generation; new
isolated execution requires separate authorization. PIR-06A remains
HOLD; no dispatch or release change, readiness 38/100, approval
AWAITING_HUMAN.


### Verifier-only offline positive control PASS (PIR-06A)

At clean source `8cfb38792b1ef6c6be5d3966e5b71cbdadda2d79`, one separately
authorized fresh 1,024 MiB/2-vCPU offline guest ran only the known-good
control (no model, llama runtime, generated output, or hosted inference).
The prior signed-manifest Node 26.15.1 binary is unchanged. Read-only
ELF inspection found its DT_NEEDED list; the signed base manifest listed
libc6/libgcc-s1/libstdc++6 and matching gcc-14-base, but not libatomic1.
The Ubuntu libatomic1 14.2.0-4ubuntu2~24.04.1 amd64 package, 10,466 bytes,
was fetched from the pinned 2026-10-29 Canonical snapshot and matched
the [publisher download page](https://packages.ubuntu.com/uk/noble/amd64/libatomic1/download)
SHA-256 `fe49cbbc7be753528380c724a8eef5f1e31dffa9221f692c5069048d81c7449d`.
Published HTTPS digest matched; no separate apt archive signature claim.
Only guest-local dpkg-deb extraction and scoped LD_LIBRARY_PATH were used.
No host installation.

**21/21 known-good fixed cases PASS**; guest guard and control exit 0,
QEMU exit 0; reported service runtime 61 ms, CPU time 60 ms,
systemd memory peak 4.5M and zero swap. Exact prior cooperative test
suite unchanged, independently reviewed 256 MiB/16-task/zero-swap
unprivileged service with private network/devices and Node permissions.
This establishes the repaired verifier control works, not adversarial
candidate containment, quality of previous model output, or production
execution authority. The earlier unverified/incomplete candidate is
not retroactively accepted. No second inference.

Owned process exited; listener PID lists matched; base, seed, payload
hashes matched. 302 samples, host peak RAM
10601.36 MiB, VRAM 695 MiB external,
VM wall 167.969 s including offline boot. Durable journal
preserves completed observations, not proof of kill-on-supervisor-death.

Ignored receipt `pir-governor-control-8cfb387.json` SHA-256 `f4165614fd790486d5240d8f696db6a5de3022984aa2e694b8e1ca1fd1db3cbc`;
raw evidence under `governor-linux-fixture/control-8cfb387/`,
journal SHA-256 `379d1cb31c038d981ba418b17f0d6a7667efb09242cd26747fce782fbcb6eb7b`,
VM receipt SHA-256 `525a44179d6750bfb9357dae9502c627ab13ca5fef452011c298009686fda71d`.
PIR verify.sandbox/command, host.ram/host.vram. Next new separately
authorized actual coding trial must run control before generation,
use bounded output and record actual model candidate outcome.
PIR-06A remains HOLD; readiness 38/100, release HOLD,
approval AWAITING_HUMAN.


### Authorized instruction-formatted CPU coding retry rejected (PIR-06A)

At clean source `b9df965a4c312a9afadee4a5286d0d6fdc3974fc`, one independently
reviewed offline VM retried the same helper with pinned Qwen Coder,
llama.cpp, Node and libatomic. The known-good control ran **before**
generation and passed 21/21. Manually composed instruction delimiters
based on the [publisher tokenizer configuration](https://huggingface.co/Qwen/Qwen2.5-Coder-1.5B-Instruct/commit/71754d9e15bcc0c2223ad2854682b4ea58fd6f66),
1,024 context, 512 maximum generated tokens, two CPU threads, no
embedded template evaluation. Compared with prior raw-completion
attempt, both prompt formatting and output cap changed; no isolated
speed/quality improvement attribution. Same isolated 2,304 MiB guest
and unchanged fixed cooperative verifier; no host generated-code
execution, real dispatch, patch adoption or hosted inference.

**Runtime PASS, candidate FAIL (12/21 fixed cases).** Generated a
complete fenced function, but treated zero values as missing, checked
ID-set sizes rather than equality, sorted input arrays in place, used
coercing numeric checks and overflow-prone midpoint arithmetic.
Failed cases: zero, odd/reordered, even, missing, string ms, null row, case sensitive, not boolean, huge finite.
First pass 0, recovered 0, verified 0; no further same-ticket model
attempt authorized. This is a task-specific result, not a general model
ranking. Previously interrupted/unverified runs remain separate.
Cooperative tests and JSON-observable mutation checks do not prove
adversarial containment or universal correctness.

Wrapper 19.267 s, load 1489.41 ms, prompt evaluation 165
tokens in 1488.28 ms, decode 374 runs in 16626.69 ms (22.49 tok/s),
539 reported evaluation tokens; exact generated tokens unknown.
Candidate verification wrapper 0.116 s, exit 1; control
reported 60 ms service, candidate reported 95 ms service. Guest
sampled cgroup peak 943038464 bytes differs
from systemd 1.7M summary; retain separate observations. Guest exit 1,
QEMU exit 0, owned exit confirmed. Host listeners and input hashes
unchanged; 349 samples, RAM peak 12410.13
MiB, VRAM 695 MiB external, VM duration
199.172 s including offline boot. Durable journal and
receipt retained; no supervisor-crash containment claim.

Ignored receipt `pir-governor-coding-retry-b9df965.json` SHA-256 `30db0095f6619279b4767dff5a5cfdfb72cf4d204fd0e30adec2dfeb1dcdb35c`;
raw evidence under `governor-linux-fixture/coding-b9df965/`;
journal SHA-256 `d44f16525da92a7b27641abe920ec3d5219e6acd079c465cb5747d6b0b6e7cb6`, VM receipt
SHA-256 `083f8c222e9781f2442460fd433c2f43c5eb116eaacba73a6d1dcd4c0027796e`.
PIR model.load/generation/throughput/tokens, verify.sandbox/command,
host.ram/host.vram. Next: keep 1.5B CPU as bounded scout/simple
completion candidate; do not promote complex builder route on this
result. Escalate this task for review or split future distinct tasks,
not another same-ticket generation. PIR-06A HOLD; readiness 38/100,
release HOLD, approval AWAITING_HUMAN.

### Distinct offline bounded FIFO pilot (PIR-02A)

Source a59efb2d044786e7bb44c888387adf92edecaf68; exact separately
authorized offline fixture. Qwen2.5-Coder-1.5B-Instruct Q4_K_M,
llama.cpp b11960, CPU two threads, 1024 context, 256 output budget,
manual ChatML. Positive control 10/10 PASS before generation.
Runtime PASS; candidate FAIL 1/10 (only zero capacity passed).
The candidate mutates the input with push/shift and returns the
original array, violating the immutable/fresh-array contract.
First pass 0, recovered 0, verified 0; no adoption or repeat of
this pilot. No general model ranking or adversarial containment claim.

Wrapper 6.324 s; load 1326.08 ms; prompt 140 tokens/1325.06 ms;
87 decode runs/3744.99 ms (23.23 reported tok/s); 227 reported
evaluation tokens, exact generated tokens unknown. Verification wrapper
0.159 s; guest exit 1, QEMU exit 0, owned exit confirmed. Guest
sampled cgroup peak 944062464 bytes; host 323 samples, peak RAM
13003.8125 MiB, peak VRAM 709 MiB external; total VM 179.906 s.
Listeners and base/seed/payload integrity unchanged.
Receipt pir-governor-fifo-a59efb2.json SHA-256
d7381820ce55f433e7ade3341b3cf99f3401f1f9bb424682429ddd1dfdade15e;
raw evidence governor-linux-fixture/fifo-a59efb2/; journal SHA-256
f329be05b7a96616274ac6cd3a1e36071fadf25f6356dc6358e809e28d216686;
VM receipt SHA-256 20e67193260497748bb7a9fc8ea37810355334962183465577a9a5bc98a276d0.
PIR-02A remains HOLD, parent live attempts zero. No host model call,
live dispatch, authorization or release change.

### Shared inventory/reservation transaction rehearsal (Windows development host)

The prior read-only inventory comparison and fixture reservation used distinct
SQLite transactions: a consistent observation could be outdated by a competing
reservation. The explicit `ShadowManagedStore.begin_inventory_fixture` path
compares the bounded journal with controller-pinned store/source/owner evidence
inside the same `BEGIN IMMEDIATE` transaction as conservative budget arithmetic,
owner rechecks and the job/event insertion. It rechecks evidence freshness
before committing. A second request with the old empty inventory must HOLD
even when resource budgets alone could fit it. The original fixture-only API
is unchanged; no IPC, planner or execution path invokes this new method.
No fixture result grants authority, verifies live inventory, or releases
resources. Authentication, live collection and host protection remain separate.

Five read-only calls to the new Windows advisory census at the development
revision (before commit) took 37.064, 13.242, 13.303, 12.761 and 13.146 ms.
Four stable calls saw 19ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“20 candidate processes; one discarded its observation
and returned no rows. Every call returned HOLD and incomplete inventory.
These are local observations, not a paired benchmark or evidence of complete
coverage. PIR: `verify.command`, `task.route`; host peaks and model throughput
are unmeasured, no model invocation. Next: independently verify protected
service/client identities and store access denial, then prove complete live
source coverage with pinned processes and retained containment before any
real CPU workload admission. Keep absent/unknown data at HOLD; no automatic
recovery or live dispatch.

### Protected Windows peer and live-source coverage preparation

`observe_service_peer` is a read-only prerequisite for the dedicated virtual
account fixture. It obtains the pipe peer PID from the kernel, retains one
query-only process handle, compares exact creation FILETIME and liveness,
and reads TokenUser twice from that process. An enabled shared service group
is not the dedicated user principal. Even an exact match is only
OBSERVED_UNVERIFIED; the helper does not prove service assignment, effective
client impersonation identity, store ACLs or dispatch authority. References:
[GetNamedPipeClientProcessId](https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-getnamedpipeclientprocessid),
[GetProcessTimes](https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes),
[GetTokenInformation](https://learn.microsoft.com/windows/win32/api/securitybaseapi/nf-securitybaseapi-gettokeninformation).

The passive gateway diagnostic now brackets its local TCP snapshot with two
stable PID/name/creation-time candidate observations. Each of the six sources
reports explicit evidence gaps, with unknown counts when observations fail
or change. One real read-only observation took 1,392.886 ms: five LM Studio
name candidates, three correlated socket rows; one Cline name candidate, no
correlated socket rows. Forge, Studio, OpenCode and Ollama had zero recognized
name candidates in that sample, not proof of absence. All six remain
INCOMPLETE and HOLD. No endpoint was contacted. The host shell was not elevated;
actual distinct-principal service testing remains separately authorized work.
No protected broker, complete live inventory or dispatch is verified.

A separate disposable Windows Job Object child now observes the effective pipe
client TokenUser only after the fixed request. It requires SecurityIdentification,
reverts before the reply, and verifies ERROR_NO_TOKEN. Uncertain reversion exits
only the child; no SID is disclosed. The same-user native control and four
focused mocked tests passed (5 tests in 0.148 s). This is not a distinct-user or
dedicated-service test, does not alter the previous fixture exchange, and
cannot authorize anything. Reference: [ImpersonateNamedPipeClient](https://learn.microsoft.com/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient),
[RevertToSelf](https://learn.microsoft.com/windows/win32/api/securitybaseapi/nf-securitybaseapi-reverttoself).
PIR `verify.command`, `task.route`: passive scan timing and focused test timing
above; IPC round-trip latency and host high-water usage remain unmeasured.
No model invocation. Next: independently pinned separate-principal service and
store access tests, then authenticated source coverage. Release HOLD, readiness
38/100, approval AWAITING_HUMAN remain unchanged.

### Query-only SCM fixture identity prerequisite (Windows)

`observe_fixture_service` binds a disposable fixture name (only
`AIOSGovernorFixture-<32 lowercase hexadecimal characters>`) to controller-pinned
service TokenUser SID and creation identity. It opens the local SCM and service
with query-only rights, requires an own-process demand-start service, RUNNING
state, non-system process, exact `NT SERVICE\<fixture-name>` account and the
pinned PID. The retained process handle supplies repeated TokenUser and birth
checks, bracketed by repeated SCM status and configuration observations. Any
missing or changed observation cannot grant authority. The config parser bounds
its account pointer and terminator; no binary path or credentials are returned.
The helper cannot provision, start, stop, delete or configure a service.
Even an exact observation stays OBSERVED_UNVERIFIED, HOLD.

Six additional tests passed, including a real unprivileged query for an absent
random fixture name and malformed configuration pointer controls. A running
virtual-account service has not been tested. Windows 11 Home was observed;
Windows Sandbox executable and Hyper-V VM management service were not available,
and the shell was not elevated. This does not establish that no other isolated
Windows environment exists. No service/account creation or elevation attempted.
A separate approved, disposable native service fixture must establish exact
SCM/binary/peer identities, a protected store and positive/negative access
controls, and verified cleanup. It must not be a persistent installation or
live dispatch. References: [QueryServiceStatusEx](https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-queryservicestatusex),
[QUERY_SERVICE_CONFIGW](https://learn.microsoft.com/windows/win32/api/winsvc/ns-winsvc-query_service_configw).
PIR `verify.command`: 14 principal tests in 0.011 s; service IPC latency and
resource peaks unmeasured. No model invocation, inventory trust or release change.

### Disposable Windows service boundary candidate (preparation only)

The operator authorized a single disposable service and distinct standard-user
negative-control account. This is not authorization for a persistent service,
arbitrary elevated commands, real client dispatch, or changes to existing
accounts/services. The current non-elevated shell must not provision either.
`tools/ai_forge/fixtures/windows_service_boundary.cs` is a fixed-purpose
candidate; the read-only `windows_service_preflight.ps1` verifies independent
artifact/run pins and checks unused service, account and directory names. The
candidate has no model or arbitrary-command entry point. Its fixed pipe
responses are HOLD only. Compilation, self-check and preflight are not
evidence that any dedicated account, DACL or live store was exercised.

The fixed C# service candidate uses a real Windows SQLite library and
rollback-journal transaction, rejects remote pipe clients, checks exact
principal/FILETIME and effective identification-only thread token, and intends
service-owned cleanup. The separate `windows_service_staging.ps1` contains
candidate staging/cleanup functions and exact ACL construction; none of those
mutating functions have been invoked. `windows_service_launcher.ps1` is read-only
and verifies the supplied executable pin, current process identity and medium,
non-elevated token while retaining a read handle. It deliberately does not
launch a positive client or trust a controller. Native read-only launcher
preparation observed the expected token and artifact pin in 595.011 ms;
controller provenance and retained client remain unavailable. A pure stage-plan
call obtained the SCM-derived SID, parsed all four candidate ACL descriptors,
and rejected a wrong SID; the fixture root remained absent. These observations
are not live ACL/access evidence. Twenty-two focused tests passed, including C#
compilation, pure self-check, helper source parsing/compilation, real absent
namespace checks and wrong-hash/shared-pin rejection. PIR `verify.command`;
no model invocation, native service latency or resource high-water measurement.

Before a single native run, an independently reviewed controller must:

1. Recheck host RAM/VRAM, verify a normal non-elevated parent, pin the exact
   source and binary, and create a fresh protected local fixture root. Obtain
   real UAC elevation from the operator, not a bypass or borrowed token.
2. Keep the executable/control files administrator-write only, independently
   pin the exact SCM image and virtual account, and require the dedicated
   service to own its private SQLite directory and actual DELETE journal.
3. Hold independent process handles and creation identities for the positive
   and denied clients. The same positive process must remain alive through
   both fixed exchanges around the exact access-denied control. Require
   verified effective client TokenUser and identification-only reversion.
4. Require the exact service/pipe/store identities, denial error 5 on all three
   denied operations, bounded resource observations, and verified cleanup of
   every owned object/process. No service reuse, broad ACLs, ownership
   takeover, or retries to manufacture evidence; absent or ambiguous data
   stays HOLD. Do not start the service until an executable cleanup plan is
   verified. No native run has occurred in this preparation step.

References: [CreateServiceW](https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-createservicew),
[Named Pipe Security and Access Rights](https://learn.microsoft.com/windows/win32/ipc/named-pipe-security-and-access-rights),
[CreateNamedPipeW](https://learn.microsoft.com/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew).

### Native service controller primitives (source-only)

The approved experiment remains **NOT_RUN**. The five bounded C# controller
primitives compile together (`windows_service_scm.cs`, `windows_service_account.cs`,
`windows_service_control.cs`, `windows_service_positive.cs`, and
`windows_service_store_observer.cs`). They are not an installed controller or
service. SCM creation is unique, demand-start, own-process; the retained exact
image and token pin brackets cleanup. Unpinned startup failures require stopped
SCM status and independent image absence, never unknown-PID termination.
The disposable account uses an explicit unique name, exact SID and standard
membership, an in-memory secret and fixed suspended child/job. Account deletion
requires explicit verified process cleanup and profile/SAM absence checks.
Native cross-account receipt inheritance remains unverified.

The stage now records successfully created direct object identities and attempts
reverse nonrecursive rollback by pinned handles, not name-only recursive deletion.
On unknown identity, extra object, unexpected ACL or cleanup failure the test
must HOLD and retain the evidence. The positive parent consumes a protected
one-time handoff, compares the independently supplied artifact hash and keeps
one child and bounded output through before/after/ACK. The controller gates use
exact event ACLs and archive the known artifacts before deletion. The broker and
positive child grant *only* their disposable peer process query/synchronize and
token-query access on their **own** objects; no existing host process is modified,
no generic token access or store ACL grant is added. Runtime DACL compatibility
is unverified. Store reference values are untrusted: the independently pinned
SCM process handle may duplicate only READ_CONTROL | FILE_READ_ATTRIBUTES for
all three objects, checking exact paths, owner, DACL, identity and live journal
size. These handles must close before service stop. The transcript parser rejects
wrong identities, duplicate keys, extra/missing rows, malformed types and replay;
matching content is not independent native evidence or dispatch authorization.

Remaining integration is the authenticated, bounded cross-elevation positive
parent/controller bridge and independent controller lifecycle (including partial
account creation with failed SID lookup, a retained exact recovery record,
receipt-writer completion, bounded observer, and fully ordered cleanup). A failed
SID resolution after successful account creation must not trigger name-only
removal. No actual account/service can be started until the complete executable
controller and cleanup are reviewed, and the operator can complete normal UAC.
No alternate account, ACL weakening, privilege bypass, repeated native run, or
unattended elevation. All native claims remain unverified. PIR `verify.command`;
no model invocation, actual service latency, resource peak or dispatch evidence.

### Authenticated service exchange (source-only integration)

The controller library now compiles the fixed cross-elevation bridge, one-shot
UAC launcher, independently observed positive child, account ownership journal,
exact receipt validators, fixed embedded staging adapter and inner
before/denied/after/ACK exchange. A normal process retains its exact reviewed
controller image and authoritative UAC process handle; the elevated side
requires the same split-token account and independently matching process
identity. The bridge authenticates both peers before any provisioning and
uses bounded local-only messages, fixed HOLD receipts and final disconnect.
Missing cross-integrity access stops before fixture creation. No UAC prompt,
service, account, native bridge, or dispatch has occurred in this step.

Account creation now requires a separate precreated protected admin-only
journal with independently pinned identity. Intent and success are recorded
separately before/after SAM creation. Direct SAM SID and independent account
name resolution must agree before the SID pin is durably recorded. No account
launch or deletion based only on name/comment. Launch, owned process cleanup,
removal intent and absence have distinct receipts; a crash between a SAM call
and its journal record remains ambiguous, not automatically recoverable.
The inner exchange independently checks the retained service store metadata,
both positive exchanges and the denied receipt, then waits for the service's
explicit completed/disconnected marker before ACK. Service stop, cleanup
receipt verification and all owned-resource reconciliation belong to the outer
controller; the inner exchange never asserts native cleanup or admits jobs.

The staging adapter embeds the exact reviewed script and restricts its runspace
to explicit inbox system dependencies; machine-specific system DLL/executable
hash pins must be reviewed again after an OS update. Compilation establishes
neither runspace compatibility nor successful staging. The pure receipt and
journal checks reject malformed/replayed/wrong-identity records and incomplete
state transitions without running a native fixture. The remaining executable
outer controller requires independently pinned admission, recovery-root
creation, archive/cleanup ordering and interactive UAC participation before the
single authorized native experiment. Keep release/inventory HOLD and all
native performance/cleanup claims unverified. PIR `verify.command` only.
References: [USER_INFO_23](https://learn.microsoft.com/windows/win32/api/lmaccess/ns-lmaccess-user_info_23),
[NetUserGetInfo](https://learn.microsoft.com/windows/win32/api/lmaccess/nf-lmaccess-netusergetinfo),
[Named pipe impersonation](https://learn.microsoft.com/windows/win32/ipc/impersonating-a-named-pipe-client).

### Bounded service cleanup and protected evidence (candidate)

The independently observed positive child handle survives exchange exceptions;
closing the owned bridge permits parent-owned Job cleanup and a bounded exact
child exit observation. A missing child pin after a possible launch remains
HOLD. The SCM path sends at most one STOP to a verified retained process;
1061/1062 and unpinned startup failures use bounded status-only reconciliation,
never a second STOP or a guessed PID. Service/account receipts are copied to
exclusive admin-only archive roots and reverified before direct-handle source
cleanup. Absent child paths must report file-not-found, not missing ancestors.
Partial or unknown evidence stays HOLD; no automatic recovery on a crash.

A native host sampling guard uses the fixed lower VRAM ceiling (4800 MiB for
either display state), 13500 MiB RAM ceiling with 768 MiB fixture headroom, and
fresh native physical/commit observations. The bounded watchdog treats missed
or stale samples as sticky HOLD and only requests no further forward work;
owned cleanup is independent. It is not kernel containment or an authoritative
job inventory. The fixed staging declaration-only runspace was loaded and
closed successfully in a normal-user isolated compile probe; no staging function,
account or service operation was invoked. Archive, cross-elevation and cleanup
behavior remain unverified until the single authorized native experiment.
PIR `verify.command` only; no model/dispatch/promotion evidence.

The dual-role controller binds a fixed sibling manifest and compiled fixture
SHA-256, with independently pinned normal/elevated identities and interactive
UAC. The archive retains all three independently observed metadata records;
a write-once final seal binds the manifest hash and observed watchdog counters
only after exact service/account/staging cleanup and healthy watchdog exit.
The final seal does not authorize dispatch. Compilation and pure argument/
manifest checks do not prove native exchange or cleanup.

Review correction: the pre-archive absence probe reads the protected child of
the still-retained stage; after stage removal the final seal reads the exact
stage root itself. Both require error 2 (not error 3). The final record also
binds the account archive manifest hash, and the service archive records the
manifest digest and independently retained parent/controller process pins.
These are candidate source changes, not observed native results.

Before a real run, a trusted administrator must independently stage exactly
controller.exe, fixture.exe and approved-run.txt into a unique protected
Program Files launch directory. All three files and the directory require
Administrator or SYSTEM ownership and exact protected ACL (BA/SYSTEM full,
BU or AU read/execute only); no sidecars, links or reparse ancestors. The
normal parent retains all artifact read leases across genuine interactive UAC.
The final seal rechecks the account archive with the same run, denied SID,
controller and denied PID/birth pins. User-owned staging is not adequate for
pre-Main CLR loader trust. Do not start elevation from a writable build folder.

### First operator-approved native Windows attempt (checkpoint 123)

The operator staged the exact three SHA-256-pinned artifacts in the protected
Program Files launch directory. An independent normal-user check reverified
the owner, DACL, artifact set and hashes. The controller returned exit 1/HOLD.
Exact service/account queries were empty afterwards and all four run-scoped
ProgramData roots were absent. The protected launch package is retained for
review; do not reuse it. No model or workload was dispatched.

A read-only source-derived manifest/path/ACL/lease/hash probe passed. The
source-derived x64 .NET Framework query-only primary-token observation
reproduced SecurityException (Access is denied) at WindowsPrincipal.IsInRole,
with independent medium split-token observations of elevation 0, type 3,
integrity RID 8192. This is a reproduced failure mechanism, not a trace of
the exact controller exception. The corrected candidate must read active
administrator membership via bounded native TokenGroups without asking for
TOKEN_DUPLICATE or widening peer privileges. The authorized native attempt
is spent; do not retry without a separate approved, newly pinned run.
Release, dispatch, service lifecycle and authoritative inventory remain HOLD.

The shared TokenGroups helper is now used by both separately compiled
executables. It checks native layout, returned byte length, count, SID
structure/pointer bounds, duplicate Administrators SID, contradictory
enabled/deny-only attributes and any nonempty or malformed restricting-SID
list. UAC-filtered tokens with an empty restriction list remain eligible for
read-only observation. Query-only x64 and x86 .NET Framework probes
and adversarial buffer tests pass. A separate exact-source normal token
probe changed from SecurityException to PASS. No elevated or service token
lifecycle is proven by those normal-token checks.

### Second operator-approved native Windows attempt (checkpoint 124)

The corrected query-only token candidate was independently staged and its
three protected artifact hashes/DACLs reverified. A fresh run passed the
normal preflight (9,817 MiB host RAM used and 489 MiB VRAM used) and returned
exit 1/HOLD. The operator reported seeing and accepting UAC; this is operator
observation, not a verified elevated process identity. Exact service/account
queries were empty, all four run-scoped ProgramData roots were absent and no
matching process was observed. The read-only corrected token probe passed.
The failure phase remains unknown and neither launch package is reusable.

The source-only diagnostic candidate preserves all identity, manifest, ACL,
resource and authentication checks. It reports a closed phase/category and
bounded numeric Win32 code, never raw exception text, paths or identities.
The elevated process may return a fixed nonzero phase code; any such code
observed through the retained launch handle is diagnostic only. A failed
launch may wait up to 35 seconds on an existing handle, without termination;
wait failures remain explicit and cannot hide the earlier exception. This
is not native runtime evidence or authorization to retry. Any further native
attempt must be separately authorized with fresh pins; release, dispatch,
service lifecycle and authoritative inventory remain HOLD.
### Third operator-approved native Windows diagnostic (checkpoint 125)

The new pinned package passed independent protected staging checks. At setup
host RAM was 9,865.4 MiB and VRAM was 489 MiB. The retained UAC controller
returned the fixed outer failure code; the parent reported exchange,
validation, high-integrity identity, and successful retained-handle wait.
The exact service/account and four run-scoped root queries were empty after
the attempt. No matching process was observed; this is not proof of complete
host inventory. The protected launch folder is retained and cannot be reused.

A separate normal-user read-only probe compiled from the exact host guard
reproduced failure. NVIDIA's pinned executable returned 255 and NVML Unknown
Error with the minimized environment. Adding only OS-derived ProgramFiles
restored the query; the other seven tested single-variable additions failed.
The narrowly corrected exact-source probe returned RAM 9,870 MiB, VRAM
489 MiB, available RAM 6,152 MiB, commit available 16,504 MiB in 77 ms.
The child environment remains fixed and stripped of arbitrary inherited
values. All hash, identity, resource, timeout and cleanup guards remain.
The exact elevated outer step is still unknown; this is a demonstrated
normal-process failure mechanism, not proof of the elevated root cause.
Three native attempts have failed; no further native attempt is authorized.
The service lifecycle, inventory, dispatch and release remain HOLD.

### Component-first Windows retest plan (after checkpoint 126)

Do not repeat the integrated administrator test simply because a normal-user
probe passed. The circuit breaker stays locked. Use the following sequence;
no stage may substitute for evidence at the next stage.

| Gate | Test | Evidence required | Current scope |
| --- | --- | --- | --- |
| W0 | Pure diagnostics and argument rejection | All closed outer failure phases round-trip via retained exit code; first primary failure wins over cleanup; unknown phase maps to incomplete; no raw output | CI, no UAC |
| W1 | Normal-user GPU/RAM and watchdog | Exact pinned NVIDIA binary, four-variable child environment, fresh bounded RAM/VRAM, at least three valid watchdog samples and verified watchdog exit | Explicit observational probe, no provisioning |
| W2 | Elevated telemetry only | Same pinned source and environment, independently verified high-integrity identity, sampled watchdog exit, no account/service/staging changes except separately reviewed protected launch | Not run; separate human authorization needed |
| W3 | Isolated account/stage and SCM component controls | Exact principal, ACL/ownership, verified absence/cleanup; no generic command, no model | Not run; separate human authorization and design review |
| W4 | Integrated native lifecycle | Fresh unique run, manually reset circuit breaker, pinned artifacts, independent identity and original protected IPC/cleanup evidence | HOLD; separate approval |

The normal-user preflight fixture is compiled from only the read-only probe,
host guard and watchdog. It has no reference to UAC, service, account,
exchange or dispatch code. The exact opt-in is --readonly; the probe refuses
other arguments, non-x64, session 0 or elevated identities. On Windows,
compile with the inbox x64 Framework compiler and run explicitly from a
normal shell. Ordinary CI compiles and tests argument rejection only; it
must not depend on the presence of the target GPU or driver.

The controller now translates the first already-recorded outer failure
to a closed vocabulary of exit codes. A later cleanup failure cannot replace
the first recorded error. Unrecognized or missing stages are incomplete,
never successful. This is diagnostic only; the fixed exchange is still a
single outer phase, not proof of its internal operations. The next actual
native attempt, if approved, will distinguish watchdog startup, recovery
root, account, staging, control, SCM, exchange, cleanup and evidence phases.
This change does not add a new elevated entrypoint or alter the protocol,
resource limits, cleanup or authorization. Native service lifecycle remains
HOLD and no local model is authorized by this evidence.

Normal-user observations on the target laptop: single paired sample 69 ms,
RAM 9,870 MiB, VRAM 489 MiB; four watchdog samples in 4,083 ms with sampled
peak RAM 9,905 MiB, peak VRAM 489 MiB, minimum available RAM 6,117 MiB,
minimum commit 16,510 MiB, watchdog exit verified. No elevated test was run.


#### W2/W3 parallel preparation (checkpoint 127)

W2 is prepared as a source-only component, not a launchable administrator
program. `windows_service_elevated_telemetry.cs` contains query-only current
primary token observation: x64 interactive session, no impersonation, exact
same-account high split token (elevation 1, type 2, integrity 12288), enabled
Administrators group with no restricting SID, and an exact local account SID.
The expected SID is a future independently authenticated medium-parent fact,
not an arbitrary caller-supplied authorization. No code launches UAC. The
component reuses the unchanged pinned host guard and watchdog. Its acceptance
requires at least three successful samples, fresh bounded timing, observed
watchdog exit, existing 12732/768/4800 setup thresholds, and no authority or
inventory claim. Synthetic tests exercise identity, malformed integrity
buffers and missing/stale/over-cap evidence; no elevated sample is taken.

Before W2 can run, separately review and authorize a distinct fixed
telemetry-only dual-role executable, unique protected launch package,
exact manifest and hash, owner/DACL/no-reparse/single-link and retained image
handles. Parent must independently verify its live same-account medium token
and exact high child via retained process handle, birth and image; child must
verify live parent before sampling. The parent must observe child exit and
identity rather than trust stdout or the UAC prompt. An exit-only acceptance
can prove only the bounded control, not numeric host observations; a reliable
numeric receipt additionally needs a fixed authenticated evidence channel.
Do not link account, stage, service, exchange, model or dispatch code. Never
launch a mutable build artifact as administrator. No blanket permission to
elevate, change security, retry the service, or reset the circuit breaker.

W3 preparation runs independently of W2 development, but native execution
remains sequential after W2 passes and separate human authorization. Use a
fresh unique run/store per component, verify exact pins, resource headroom,
absence and protected launch before any mutation; preserve partial recovery
journals and fail on the first fault. The minimal proposed controls:

| Gate | Native operations (future only) | Independent acceptance |
| --- | --- | --- |
| W3-A | Recovery root, disposable account create/remove; no account process | Exact SAM SID, Users-only/no profile, process pins zero, six exact journal transitions ending account-removed, account absent (2221), journal/source removed and fixture/SCM absent |
| W3-B | Fresh account and fixed stage, optionally unsignaled control events; no client or service | Four exact staged objects, ACL/hash/root identity journal; events exact and absent after disposal; account/archive/stage cleanup and service absence |
| W3-C | Fresh account, stage, register demand-start own-process fixture only; never start it | Exact SCM command/config/virtual SID, STOPPED and PID 0; delete owned stopped service and observe 1060, no image process, release lease and verify all roots/account absent |
| W4 | Integrated native lifecycle | Separate explicit human reset after preceding controls; original protected IPC and lifecycle evidence, never inferred from W3 |

Component archives with zero denied-process pins are not valid integrated W4
receipts. Current normal-only controls reuse the existing receipt, token,
controller primitive and stage-adapter compilation tests; W3 native evidence
is unmeasured, not PASS. No architecture, dispatch or resource policy changes.

### Windows W2/W3 source candidate (no elevated run)

The separate W2 telemetry-only x64 launcher uses an exact two-file bundle
(`telemetry.exe`, `approved-run.txt`) under a unique protected Program Files
run directory. Both roles independently verify the reviewed manifest digest,
image hash, exact inventory, protected BA-owned BA/SYSTEM full-control and BU
read/execute ACL, and retained file/ancestor identities. The parent requires a
medium split token; the high child must match the same account, session, image
and retained process identity. A kernel-PID-checked local pipe exchanges exact
READY/GO/ACK frames before the read-only telemetry control. Pure tests reject
invalid state transitions and malformed frames; native wire behavior remains
unverified. Connection, frame and process-exit checks are bounded; UAC consent
is a separate human interaction. The single invocation is procedural, not
durable replay prevention. An unresolved exit is HOLD, never forced recovery.
A zero-exit control is not numerical telemetry evidence or dispatch authority.

W3 adds a pure six-state account-only receipt contract with zero process pins;
W4 rejects those pins. No accounts, services or privileged operations were
performed by these tests. Separate reviewed hash-pinned staging and explicit
human authorization are required before any W2 elevated run. W4 remains HOLD;
no service retry, model dispatch, automatic recovery or promotion is enabled.

### W2 native telemetry control (2026-12-30)

One separately operator-authorized telemetry-only native run at commit
`a4dc1e6bd5b7f92164a33272ea593d914c5ea200` completed with exit 0 and
`W2_CONTROL_PASS dispatch=false inventory=false numerical_evidence=false`.
The normal parent independently verified both protected file pins, ACLs,
fixed NTFS ancestry, single links and medium token before the launch.
The elevated bounded handshake, observation acceptance and retained exit
control passed; no matching telemetry process was observed afterward.
The protected two-file launch directory is retained, not reused.

Local run ID `ef7a32d1290c403ca577ade76c11091a`; native control receipt SHA-256
`9398c6fda6b3d7d3eb8088706e2e2ac3ecd2cc396b5059dbea13ec2157fdcb85`.
Independent normal-shell observations before/after were 10,237.4/10,546.6 MiB
RAM and 493/493 MiB VRAM. These are point observations, not elevated samples,
peak measurements, complete inventory, or performance claims. PIR timing is
unmeasured; the control does not export numerical evidence. W2 control PASS
only; W3 native components require fresh design/review and explicit approval.
W4 circuit remains locked; release, dispatch, inventory and automatic recovery
remain HOLD. No local model workload was launched.

### W3-A account-only preparation: strict archive and failure sequence

The W3-A source-only sequence now tests all eleven operation boundaries with
injected failures, including failed cleanup after an earlier error. No native
adapter or elevated entrypoint is wired. The sequence never guesses ownership
if account creation throws, never retries a failed removal, preserves the first
failure, and never archives a failed run. Exact owned cleanup may proceed after
an earlier verification failure; the real adapter must independently recheck
ownership before touching the account. A simulated complete result is not
native evidence or authorization.

The existing protected recovery archive now requires the exact six account-only
receipts whenever process pins are zero, both before copying and before source
deletion. A failed launch with no pinned process is not account-only evidence.
The W4 cross-archive matcher still requires positive process pins. The canonical
receipt-transition predicate is shared rather than duplicated. No W3 native
operations, UAC, services, model dispatch or recovery occurred. PIR `verify.command`,
`host.ram` and `host.vram` native component measurements remain UNMEASURED.

Next: bind the sequence to the existing protected account/recovery primitives
with independent pre/post absence and authenticated parent checks, then prepare
a separately reviewed, hash-pinned launcher. Native account operations require
separate operator authorization; W4 circuit and release remain HOLD.

#### W3-A protected account adapter (source only)

The adapter binds the pure sequence to the existing recovery and disposable
account primitives. Before new work it checks the exact high controller SID,
PID and birth, a future authenticated peer callback, a live watchdog and fresh
host setup headroom. It requires the canonical fixed NTFS ProgramData root
and exact SAM/SCM/pipe/path absence codes for fixed run names; the second and
third preflight require the retained journal instead of expecting its absence.
The independent read-only account verification checks direct SAM and local
SID lookup, exact Users-only membership, no profile/hives, zero launch flags,
handles and process pins, and the three pinned journal receipts. It never uses
the group-mutating helper for verification. After owned removal, the account
lease is released before archive creation. The separate W3 archive verifier
checks the exact six filenames and zero pins against the run/SID/controller
before reopening all retained evidence; W4 verification is unchanged.

The adapter is not wired to Main, UAC, Studio or any dispatcher. Its future
caller must supply independently authenticated protected parent/controller
and manifest pins, retain them across the run, own the watchdog exit proof,
and enforce one operator-authorized invocation. A callback or current token
alone is not authority. The linked account library contains existing process
primitives; the fixed account-only sequence does not invoke launch/resume.
No account, service, stage, elevation or model execution was performed by
the source-only tests. Pure guard tests compile the actual adapter, reject
incorrect/missing PID, birth, SID and high identity and wrong or incomplete
SAM/SCM/path absence facts. PIR verify.command/host.ram/host.vram native W3
component measurements remain UNMEASURED. W3 native acceptance and W4 remain
HOLD; next is a distinct, reviewed W3-A protected launcher, not a W2 replay.

#### W3-A protected launcher (source candidate)

The W3-A launcher is a separate account-only executable candidate, not an
installed controller. The package is exactly `account-control.exe` and
`approved-run.txt` under `AIOSGovernorW3A-<run>` in fixed system Program Files
on NTFS. Both roles require the W3-A manifest and executable hashes, exact
protected ACLs, direct single-link artifacts and retained ancestor/image
handles. W2 manifests, role arguments and pipe frames are rejected. The
normal parent retains a checked high child and the authenticated channel;
the adapter receives a callback that revalidates the live same-account
process identities, pipe and protected package before forward account work.
The child additionally queries the identification-level effective pipe token
with verified reversion and requires a successful empty pipe peek; these
new native mechanisms are unverified, not inherited W2 runtime evidence.
The child gates the account opt-in on authenticated exchange and fresh
watchdog observations. It verifies account-only outcome and handle cleanup,
then verifies watchdog exit and the existing conservative setup limits.
Failure preserves HOLD; there is no forced termination, automatic retry or
recovery. The parent bounds exit observation; synchronous native operations
are not preempted by observation alone.

The source candidate must pass pure negative and compilation tests; native
UAC, account/ACL behavior, pipe behavior and archive readback remain unproven.
No privileged staging or execution is performed in CI. A separately reviewed
package and explicit operator approval are required before one W3-A native
component test. A future exit-only PASS cannot prove numerical telemetry,
complete active-job inventory, service lifecycle or dispatch authority. W3-B,
W3-C and W4 remain separate controls; the integrated circuit stays locked.
PIR `verify.command`, `host.ram` and `host.vram` native component evidence
remains UNMEASURED.


#### W3-A first native attempt and scoped correction (2026-12-30)

The single authorized run `dcab8524cd494b1e981e5c618de34544` at
`230dfef73dd201ab819d25eedb8e14d885538486` exited 1 with
`W3A HOLD phase=exit child_exit=account_AccountCreate`. Native control receipt
SHA-256 `1ceb17e865852aba7ead77c10ae17335de48c8b8243ba9d82244b0053eb63670`.
The protected journal contains intent, added, pinned and process-cleaned
receipts only; matching account/controller identities and zero process pins
were observed by the operator. Read-only NetUserGetInfo level 1 returned
privilege 0 and flags 0x201; the exact account had no local groups, logon,
profile or loaded hives. The privilege-1 precondition was premature and
also prevented owned cleanup. Microsoft documents the privilege categories
in [USER_INFO_1](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/ns-lmaccess-user_info_1)
and group-derived privilege reporting in [USER_INFO_2](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/ns-lmaccess-user_info_2).

The source correction splits identity from privilege/group state: only
privilege 0 with zero groups is accepted before provisioning or for owned
cleanup if never provisioned/launched; privilege 1 with exactly the built-in
Users group remains mandatory for completed provisioning, validation and
launch. Administrative, ambiguous and unrelated memberships remain HOLD.
There is no group repair during launch. Pure compiled negative cases exercise
both state predicates; they do not prove native membership transitions.

Following explicit separate operator approval, one hash-pinned manual
cleanup removed only the exact disposable SID after verifying the journal,
no membership, profile, service or process. The operator reported removal;
independent normal-shell account enumeration and direct SAM status 2221
confirmed absence. The original failed journal and launch package are
retained; no removal receipt or successful archive was manufactured.
The original executable must not be replayed. A corrected native run requires
fresh staging, review and authorization. At that point W3-A and W4 remained HOLD; no service,
model dispatch, inventory, release promotion or automatic recovery authority.
PIR verify.command/host.ram/host.vram native component evidence remains
UNMEASURED; the failed attempt's point observations are not peak measurements.

#### W3-B stage-only sequencing contract (source only)

The new pure contract exercises twenty operation boundaries and three
secondary cleanup faults. Independent stage inventory, identity, ACL/hash
checks and a durable separate receipt must precede owned removal. Account
removal and service absence precede stage removal, root absence, six-state
account archive and separate stage evidence final verification. Failed
creation never guesses ownership; stage state remains unresolved after an
earlier fault, and owned account cleanup is attempted at most once without
replacing the primary fault. No archive or finalization follows a failure.
No native adapter, control event or service registration is wired. The
future adapter must determine and independently verify the three distinct
role SID sources for the existing stage ACL contract, including preserved
SID/ACL interpretation after account removal, and retain four exact object
identities and hashes. The stage evidence namespace must be protected and
separate from the six-state account journal; these are not implemented
native receipts. A pure result never authorizes dispatch or proves complete
inventory. At contract preparation W3-A native corrected test and W4 remained HOLD. PIR
verify.command deterministic test only, native verify.command, host.ram
and host.vram UNMEASURED.

#### W3-C never-started service contract (source only)

The distinct pure contract requires exact manager connect/create access
0x3 and new service QUERY_CONFIG|QUERY_STATUS|DELETE 0x10005; no start,
stop, configuration change, process or model attempt. It compares pinned
SCM command/config, virtual service SID, retained image identity and owned
handle, STOPPED/PID 0 with zero flags, and a separate successful
never-started observation 1077 (Microsoft [MS-SCMR RQueryServiceStatus](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/cf94d915-b4e1-40e5-872b-a9cb3ad09b46)).
It requires complete exact-image census observations and distinct before/
after absence 1060, not inferred zero from inaccessible results. Exactly
one owned delete, closure of the service handle and verified absence
precede lease release. The existing native lifecycle class has start/stop
rights and is unsuitable unchanged; a separate narrow adapter and actual
OS-known path/identity and query proofs are required. Synthetic match
remains HOLD and proves no native service, inventory or dispatch. Native
W3-B, W3-C and W4 remain separately gated. PIR verify.command
deterministic test only; native verify.command, host.ram and host.vram
UNMEASURED.


#### W3-A corrected native account-only control (2026-12-30)

One fresh separately authorized run `cab417647ec444b0967c44cf1018bf84`
used the corrected account-only executable built at `1988d6b` (all ten
source pins unchanged at `0d6fdcd`). The protected two-file stage matched
its pinned hashes, exact ACLs and single-link direct paths. The original
failed run was not replayed. Native parent exit 0 in 12.48 s:
`W3A_CONTROL_PASS account_only=true dispatch=false inventory=false native_service=false numerical_evidence=false`.
The separately elevated read-only inspection matched exact six receipt
names plus archive manifest, protected ACLs, receipt SHA-256 values,
consistent account/controller/journal fields and all zero process pins.
A normal-shell direct SAM observation returned 2221, SCM 1060, original
journal and fixture paths error 2, both pipes error 2; only the protected
account evidence archive and executable stage remain. The original failed
journal is retained separately. The archive inspection did not independently
re-observe native file IDs; do not broaden its evidence beyond its checks.

Local ignored receipts: `native-control-receipt.json` SHA-256
`5bd45a4f0166d4e6c3c8bc902db636196fadd39c466b4b3e2dee8650bd7bffea`,
`independent-archive-readback.json` SHA-256
`9788f4acbbd071edb9b7b2c6342875f4c1b552e73a4008d52fe52f6ad92d6ae7`
under `state/governor-principal-test/w3a-account-cab417647ec444b0967c44cf1018bf84/`.
The before/after host samples (RAM 10816.3/11205.9 MiB, VRAM 494/494 MiB)
are not peaks or trusted inventory; native numerical evidence stays
UNMEASURED. W3-A account-only control PASS; W3-B/C and W4 remain HOLD.
No service was registered or started, no model dispatched, no circuit
reset, release or authority change. W3-B/C native phases require their own
review and explicit authorization; readiness remains 38/100 and release HOLD.

#### W3-B read-only stage verification component (source only)

The embedded staging helper now reopens the four exact creation-pinned
objects before and after ACL/hash/empty-root checks, checks protected-store
absence using Win32 error 2 only, and brackets verification with SCM 1060.
The C# host checks the closed eleven-field receipt against independently
derived ACLs and immutable original object pins; verification and retry are
unavailable after cleanup begins. Cleanup shares the stronger pre-delete
snapshot, with nonrecursive owned deletion and exact root absence. The
snapshot is bounded observation, not a continuous filesystem lease or
atomic lock.
Pure regression tests reject changed identities, paths, ACLs, flags and
malformed receipts and distinguish inaccessible paths from exact absence.
No privileged stage, actual account, SCM registration, model or dispatch
operation was performed. Durable protected evidence, independent native
readback and fresh authorized W3-B staging remain required. W3-C and W4
remain HOLD. PIR verify.command: deterministic regression/CI only; native
verify.command, host.ram and host.vram UNMEASURED.

#### W3-B durable evidence boundary (source only)

The separate W3-B evidence state machine binds exact run, controller
PID/birth, account and service SIDs (including deterministic run-derived
service SID), journal identity, manifest and fixture hashes. It requires
exclusive protected archive creation, retained unique root and file
identities, byte-exact readback and fresh repeated stage verification.
The pre-cleanup check is one-shot. Final evidence requires independent
account/SCM/pipe/path absence and run-scoped process observations plus
verified account archive digest, bound to the initial observation. Failure
leaves evidence for review; no retry or deletion is authorized.
Boundary methods are not native evidence: concrete authenticated controller,
protected handle-based archive I/O, fresh native absence and account archive
verification and separately durable stage ownership/recovery remain needed.
The pure test exercises identity, byte, ACL, root creation, SID, freshness
and absence rejection. No fixture stage, account, SCM, or model launched.
PIR verify.command deterministic test only; native latency, host.ram and
host.vram UNMEASURED. W3-B/C and W4 remain HOLD.

#### Studio bounded local proposal contract (source only)

`scripts/eaa_studio_proposal.py` reconstructs a one-attempt single-file
manifest and exact typed Git-pinned queue row, builds a bounded canonical
public model prompt without the private verify command or full capsule,
and checks route, request, resource-receipt shape, deadline, token accounting,
zero external requests/cost, absence of fallback/application, and output hash.
The exact candidate validator checks a confined function-body edit without
applying it. Synthetic receipts remain HOLD, never proof of authentication,
reservation, release or success. Real tokenizer/template measurement,
independent public-content review, one-shot authenticated protected broker
claim, process/job ownership, fresh telemetry and reconciled release are
mandatory before a real local request. The existing apply-and-fallback
Studio handler is not used. No route, queue, endpoint or model execution
was activated. PIR verify.command deterministic test only; inference,
actual token usage and host resource evidence UNMEASURED.


#### W3-B native boundary and stage-intent journal (compiled source only)

The native adapter now links the reviewed W3-B sequencing contract to the
fixed staging host, protected archive I/O, retained ancestor and object
identities, and exact SAM/SCM/pipe/path absence checks. The separate
four-record stage journal preserves intent, verified stage pins, removal
intent and observed removal, and the final stage evidence cross-binds the
journal identity and digest. Incomplete creation or uncertain ownership
retains evidence for manual inspection; no speculative cleanup, replay,
service registration, service launch or model dispatch follows. The pure
regression harness compiles the complete adapter with warnings as errors
and runs only its isolated receipt tests, never a privileged entry point.
The managed launcher is deliberately not integrated: before native staging,
a protected native startup mechanism must enforce the explicit environment,
trusted CLR/assembly chain and authenticated process relationship before
managed code loads. Exact reviewed package authorization and independent
native evidence remain required. W3-B/C, W4 and real local dispatch are HOLD;
PIR verify.command is deterministic compile/test evidence only, not a native
latency, RAM or VRAM measurement.


#### W3-C never-started service journal (pure contract only)

The seven-record protected ownership journal binds the exact independent
controller/manifest, account, stage, service SID and image pins, and
requires returned-handle ownership, fresh observation, strict hash-linked
record order and final readback. The journal shape, replay/tamper rejection
and never-started service comparator pass a pure harness. No native SCM
adapter is integrated and nothing was registered, started or deleted.
Native W3-B proof and a separately reviewed W3-C test remain prerequisites.


#### Protected atomic claim and terminal release rehearsal (SQLite only)

The fresh v4 shadow store adds one private transactional hook to the existing
managed-store claim. Atomic request pins, suspended-worker binding, fresh
inventory and budget recheck, one-shot request consumption, release only
from observed exit evidence, permanent request replay tombstones and
fail-closed restart reconciliation are exercised by deterministic tests.
It neither migrates existing v3 stores nor exposes these methods by IPC.
All results explicitly deny real dispatch, authoritative inventory and real
resource release. Actual service-owned protected database/sidecar paths,
exclusive broker lock, independent six-source observations, authenticated
process and retained job handles still require native implementation and
verification. W4 and Studio dispatch remain HOLD; no model invoked and
native PIR measurements remain UNMEASURED.


#### W3-C native journal-bound SCM adapter and protected store lease (source only)

The W3-C adapter links the seven-record journal to a private, retained-handle
protected journal boundary and a never-started service adapter. Authentication
and transition failures latch permanently; the native boundary has no accepted
controller/launcher route. Compilation and pure harness testing do not prove
SCM registration, deletion, authorization or cleanup on Windows. The separate
Windows protected-store lease prepares existing-file-only observation of the
run-derived service identity, exact root/DB/lock pins, exclusive lock and sidecar
metadata. Any observation failure permanently poisons the lease; close remains
available. No SQLite recovery, store creation, IPC, or real dispatch is enabled.
Independent provisioning, native ACL/share verification, protected startup,
trusted telemetry and reconciled ownership remain mandatory. PIR verify.command
is compile/pure test evidence only; native latency, host RAM and VRAM remain
UNMEASURED. W3-B/C, W4 and Studio local dispatch remain HOLD.

#### W3-B native startup bootstrap (compiled HOLD-only source)

The x64 bootstrap source rejects absent independent pins, requires a fresh
normal-parent consent handshake and retains the exact parent identity. Its
entrypoint remains HOLD-only. Child ownership journal and atomic Job Object
assignment primitives are compiled, but process creation/resume is unreachable
from this entrypoint. Pure C++ rejection tests and PE direct-import/hardening
checks pass; transitive loader security, parent-side authentication, protected
journal lifecycle, child control, cleanup and native runtime evidence are not
established. No elevated or native bootstrap was invoked. W3-B remains HOLD.

#### W3-B prepare-only parent and protected V2 package (compiled source only)

The parent consent counterpart binds a fresh nonce and exact run/manifest,
retained parent/shim process identity and kernel pipe peer to strict one-shot
frames. The V2 manifest verifier checks exactly four pinned protected artifacts,
retained file identities, ACLs and hashes; it is not pre-CLR loader evidence.
The retained exit observer checks the original caller-owned handle, exact PID
and birth, a bounded wait and intentional exit 46 (HOLD). Exit 46 alone is not
consent, cleanup, child, native evidence or dispatch authorization. Pure parser,
ACL and synthetic exit tests compile and run without a native launch. No normal
parent launcher or protected native execution is enabled; independently verified
loader/environment, consent, retained exit and absence/cleanup observations and
separate scoped human authorization are prerequisites for a native control.

#### Protected empty-store initialization rehearsal (source and disposable SQLite)

An existing empty single-link file may be initialized once in place with SQLite
mode=rw, an explicit transaction, exact stat identity and five ordered lease
observations. Ordinary existing-store lease checks remain positive-size strict;
empty initialization requires a separate private, currently unarmed lease state.
WAL/SHM are rejected throughout; the dirty phase requires a nonempty rollback
journal and the terminal phases require a positive database with no sidecars.
The genuine future provisioner must independently bind held native and stat
identities, and close/poison the lease on any initializer exception. No native
provisioner activation or protected database initialization was exercised. The
47 focused regressions are disposable/pure evidence, not proof of actual native
ACL/share behavior or reservation authority. W3-B/C, W4 and real local dispatch
remain HOLD; native PIR measurements remain UNMEASURED.

#### Protected provisioner-to-initializer binding (source only)

The disabled provisioner candidate provides a separate exclusive-create path,
retained root/DB/lock identities, and duplicate-handle CRT stat verification
against the exact independent path stat and native metadata. Its private
initializer bridge arms the lease only after matching empty, single-link pins;
checks the terminal phase and store identity; and poisons/closes on any failure,
without deletion, retry or recovery. Both native entrypoints remain disabled.
The focused 51-test storage suite uses pure metadata and disposable SQLite only;
actual Windows fstat identity, native ACL/handle sharing and the protected
provisioning lifecycle require separate verification. No dispatch authority.

A Windows-only ordinary disposable-file regression confirms two actual
DuplicateHandle-to-CRT stat handoffs match independent path identity. The
retained original handle remains noninheritable and usable; each duplicate
is closed (ERROR_INVALID_HANDLE). This is native ABI/ownership evidence for an
ordinary file only, not protected-root provisioning, ACL, SQLite-share, broker
or dispatch authority evidence.

#### Normal-sampling / native-consent canary (bounded native evidence below)

The NVIDIA System32 NVML entry is a hard-linked loader. No exemption to the
generic protected file pin is granted; the high branch does not load it,
invoke nvidia-smi, start CLR, or perform a service/account/workload operation.
The separate bounded medium actor uses the existing normal-user observation
recipe, and the native bootstrap's medium branch performs only fixed actor
and same-image consent-shim launches. Both use exact manifest, role, retained
process identity and message pins. PRE, POST-UAC and POST-SHIM samples must
start after their GET; required age includes the full transfer and an explicit
one-use expiry immediately before UAC or consent. Final close and exact exit
46 are intentional observation-only HOLD, never authorization. Setup limits
are 12,732 MiB RAM used, 768 MiB available/commit, 4,800 MiB VRAM, with
missing/stale observations failing closed. No activation or dispatch path.
The native preflight observed an existing ProgramData Users grant 0x116
(overlap 0x110), incompatible with the required ancestor mask. The dedicated
canary therefore pins an empty, separately protected run-specific TEMP sibling
under the verified Program Files ancestor. Its ACL remains Users read/execute;
no system ACL repair or generic startup path change is permitted.

The normal-sampling candidate is compiled (never executed by CI) with hardened
x64 native imports and separate C# actor entrypoint. Four pure harnesses
exercise phase, identity/frame shape, expiry, malformed inputs and close
classification. The initial CI evidence did not measure native IPC behavior or
protected staging. The separately authorized bounded native canary is recorded
below. This is not W3-B stage lifecycle evidence, W3-C or W4 evidence,
performance improvement, or local dispatch authority.

### Native observation canary attempt (2026-12-30)

Run ddc3f6e8d2b84bf08bc9892354037fec at checkpoint 146 was staged
and independently verified (protected ACL, four pinned files, single links,
empty dedicated TEMP). The one authorized parent exited 47 after 0.094 s;
post-run census found no matching processes or pipes; TEMP remained empty.
RAM 10,681.4 MiB before / 10,683.2 MiB after; VRAM 498 MiB before and after.
These are snapshots, not peaks. No completed consent exchange, stage lifecycle
or dispatch evidence. The failed staged package is preserved, not replayed.

An independent read-only native probe confirmed the self process pseudo-handle
is the invalid sentinel rejected by the existing guard. A genuine minimal
query/synchronize self handle returned matching PID, process birth and live
wait status. Retain the genuine handle for all self checks without weakening
the guard. A fresh reviewed package and distinct authorization are required
for any corrected canary. W3-B/C, W4 and real local dispatch remain HOLD.

Run c62336d33b074b7aab751928dce84295 at checkpoint 147 had verified
protected staging, then exited 47 after 0.094 s before a completed consent
exchange. No matching process or pipe remained, and TEMP was empty. RAM
10,660.1 / 10,683.4 MiB and VRAM 491 / 491 MiB before/after are snapshots,
not peaks. Preserve the staged evidence; do not replay this run.

Read-only native checks confirmed system drive, ancestors, four exact pins,
manifest parse/digests, inventory, current filtered-medium self identity and
RAM margin. Separate disposable same-descriptor, single-instance pipe unit
reproduced Win32 error 87 with READ_CONTROL in dwOpenMode; documented duplex
mode already includes read-control access. Removing only that flag preserves
owner/DACL and the first-instance, local-only, bounded message-mode contract.
The tracked native unit verifies the failed old flag, corrected actual helper
including ACL/mode readback, immediate close and exact absence. No client,
UAC, actor or protected directory mutation in the unit. This is native pipe
primitive evidence, not completed startup handshake or dispatch evidence.
Fresh corrected package and separate authorization are still required.

### Corrected native observation canary completed (2026-12-30)

At checkpoint 148 (`af3a687`), fresh run
`c12a42b19da94617bd3ebe71931b05cf` was separately authorized for staging
and for one native execution. Independent checks verified exact owner and
protected DACLs, trusted ancestors, four SHA-256 pins, direct retained file
identities and single links, and an empty dedicated TEMP. The parent ran under
the filtered-medium token and exited with expected observation-only HOLD 46
after 19.734 s. The pinned success path requires PRE, POST-UAC and POST-SHIM
fresh samples, authenticated consent exchange, retained actor/shim identities
and exact exits, pipe absence, and final bundle/memory verification; error
paths cannot return 46. Independent post-run census found zero matching
processes and pipes and zero TEMP entries. No model, account, service or
real workload was dispatched. Before/after RAM 10,428.9 / 10,701.5 MiB,
VRAM 491 / 491 MiB; these are snapshots, not peak or performance evidence.

Ordinary local receipt `NATIVE-CANARY-RESULT.json` in the run's review
directory has SHA-256
`2f190bb666b024d37b7d760af6d7169720ecda652b915ce4eff02618bd8d2e59`.
Parent SHA-256 `b97f173e5c372ff87c0ae933b3f880b1e2ae39ac18729533fb092550425dd045`;
manifest SHA-256 `d9333ab68623fac4c8fcf25f5304f1cc41a00bb431030460b6dce4eff92af91d`.
Preserve the two protected roots and earlier failed runs, do not replay or
clean them without specific authorization. This supports only the bounded
native consent/sampling canary. W3-B protected lifecycle, W3-C SCM lifecycle,
protected shared reservation store, W4 and real local dispatch remain HOLD.
Readiness 38/100, release HOLD, approval AWAITING_HUMAN are unchanged.

### Pure W3-B stage-observation phase gate (candidate)

`windows_service_w3b_stage_observation_gate.cs` is an isolated shape validator,
not wired to any launcher or authenticated transport. It requires the eight
fixed phase requests, including an explicit StageRemove phase, a distinct
nonce for each phase, monotonic actor sample advancement beyond the preceding
receipt, full receiver transfer plus sample age under five seconds, monotonic
aggregate resource bounds and a fresh direct RAM/commit observation at the
same receiver tick. Expiry or any invalid observation permanently poisons the
instance; no renewal of the same sample or automatic recovery. The focused
synthetic harness compiles and tests the accept path and negative cases. A
completed shape is still HOLD and provides no native evidence, authoritative
inventory or dispatch authorization. Existing canary protocol remains intact.
Future transport must independently establish retained identities, nonce
origin, telemetry provenance, and explicit phase scope; account-only error
cleanup remains independent of admission freshness. No IPC, stage mutation,
service, model or workload has been launched by this source-only increment.
PIR: stage-operation latency, host telemetry and transfer overhead remain
UNMEASURED; the pure harness is not native stage throughput evidence.

### Pure W3-B stage-observation bridge (candidate)

The isolated synthetic bridge maps all six existing preflight values plus
explicit StageRemove and FinalVerify to the phase gate. Each phase requests
one synthetic nonce and receipt; subsequent checks consume the existing
window and direct RAM facts, without relabeling or renewing it. Provider or
clock exceptions, missing data and invalid phase mapping permanently poison
the bridge. Native activation is explicitly rejected. The fake Operations
harness exercises the complete shape and provider failures in every phase,
including exact owned-account cleanup independently of admission freshness,
and no uncertain stage removal or retry. This is not a native adapter,
authenticated peer or telemetry proof, launch permission, or release evidence.
The real adapter must independently bracket observations with retained peer
and controller checks, use direct RAM-only capture on a conservative receiver
clock, and verify remaining freshness after identity overhead. If the five-
second window expires, HOLD and preserve exact ownership evidence; do not
silently extend it. PIR transport latency, native stage timing and resource
measurements remain UNMEASURED.

### W3-B stage-frame reference conformance (source-only)

A test-only Python reference (`tests/w3b_stage_frame_reference.py` under
Forge) and shared JSON vectors (`fixtures/windows_service_w3b_stage_frame_vectors.json`)
model the distinct `STAGE-SAMPLE-{CHALLENGE,READY,GET,LIVE,STOP,FINAL}`
protocol. Frames are exact printable ASCII with single-space separation,
final LF, 512-byte cap and fixed run/manifest/three PID-birth binding.
Twenty synthetic ordered frames, 21 malformed frames, three timing/replay
examples and additional state regressions check unique nonces, exact phase
ordering, monotone aggregate extrema, cutoff/age arithmetic, no freshness
renewal, expiry at transition, explicit synthetic final verification and
sticky HOLD on failure. The reference does not open a channel or query
telemetry. Shape success is never authentication, actual high-controller
verification or dispatch authority. Eventual C++ and C# peers must consume
the same vectors and independently verify retained identities, direction,
full transfer deadlines, stage and final close/exit evidence. No native
activation, service/account changes or model calls. PIR verify.command
only; native stage/relay measurements and trust remain UNMEASURED/HOLD.

The C# and C++17 pure fixtures now consume the same tracked JSON vector
source through generated deterministic harnesses, with warnings treated as
errors. Cross-language conformance tests exercise byte-for-byte canonical
frames, bounded decimal parsing, nonces, freshness and explicit synthetic
final verification. These test-only classes expose no native transport,
peer authentication, permission or telemetry interfaces. Successful
conformance does not authorize or certify the future native relay or close
lifecycle. No model calls, no account/service launch. PIR verify.compile
and verify.command are deterministic fixture checks only.

### Protected clean-restart rehearsal (fixture only)

The managed-store transaction now shares its reconciliation body with a private
retained-lease-shaped rehearsal. The rehearsal rejects any pre-existing SQLite
sidecar before opening, checks independently supplied database and lease pins,
brackets dirty journal and clean observations with exact stat identity, prevents
rollback-journal substitution, commits uncertainty without releasing reservations,
and checks a separate read-only reopen. A precommit error rolls back; a failed
postcommit observation preserves durable uncertainty. The callback is synthetic:
no native handle-to-stat provenance, protected recovery, inventory or admission
authority is established. PIR verify.command is fixture verification only; native
recovery latency remains UNMEASURED. No protected service, model or dispatch.

### Pure W3-B composed stage relay (candidate)

The fixture-only relay now composes the prior strict stage-frame codec with
its observation shape gate. Canonical GET/LIVE fields are exported as immutable
parsed values only after acceptance. A separate complete synthetic binding
(run, manifest, three PID/birth/session/SID/image/elevation pins) is required
at each gate call. The original observation deadline is not renewed by STOP
or FINAL, and a separate in-window direct RAM observation is required after
FINAL; mismatches, replay and expiry latch HOLD. Shared vectors cover malformed
frames and exact deadline, binding and final-direct-observation regressions.
Four focused C# suites compiled with warnings as errors and passed. This is
not a native transport, trusted sensor, process identity proof or stage
activation. No dispatch, cleanup, service or account operation is authorized.
PIR verify.command is pure local verification only; native latency, host
telemetry and trusted shared inventory remain UNMEASURED/HOLD.

### W3-B-OBS-8 controlled canary (proposal, HOLD)

The earlier three-round normal-actor consent canary is **not** eight-phase
stage transport evidence. W3-B-OBS-8 is a separate, proposed transport-only
fixture using inert callbacks for `RecoveryRoot`, `AccountCreate`,
`StageCreate`, `StageEvidence`, `StageRemove`, `AccountArchive`,
`StageEvidenceFinalize`, and `FinalVerify`. The names describe the protocol;
no actual account, SCM, stage, GPU model, or network activity is permitted.

GO requires an independently reviewed dedicated transport and manifest,
three independently retained peer handles and exact full identity pins, a
protected fresh artifact set (hash, direct paths, single links, ACL and
loader dependencies), bounded local-only first-instance message pipes,
explicit single-run authorization and fresh conservative headroom. The
controller must use actual RAM-only observations, not the legacy GPU-querying
watchdog; the normal actor supplies separate authenticated VRAM observations.
Nonces are single-use; stage sequence, freshness and monotone aggregate
checks apply to all eight phases, including STOP/FINAL and subsequent direct
RAM at the original final phase window. Used RAM must stay at or below 12732
MiB with available RAM and commit headroom each at least 768 MiB; VRAM at or
below 4800 MiB for this fixture. A missing, stale, malformed or changed field
latches HOLD and never authorizes dispatch.

A successful fixture still reports observation-only HOLD, with an independent
clean exit, exact retained process and pipe census, no account/service/stage
mutations and empty dedicated temporary path. A fault preserves evidence and
closes only owned handles; unresolved cleanup requires a separately reviewed
exact disposition, never a prefix-based kill or delete. A historical receipt
or exit code cannot establish this result. The existing native artifact is
not eligible: dedicated stage IPC/control, actual RAM-only adapter, source
verification, artifact pins and separate test authorization are still missing.

Source-only progress: `ServiceHostGuard.TryProjectRamOnly` validates raw byte
relationships and conservatively rounds used up and headroom down. The pure
projection has no clock/VRAM/native-evidence claim; existing native guard and
watchdog remain unchanged. `FixtureW3BStageActorReceiptDraft` shares canonical
GET parsing and typed LIVE encoding with `StageFrameCodecV2`, retaining full
synthetic pins, phase/order, unique nonces, genuine cutoff pair, monotone
extrema and non-renewing freshness. Eight GET/LIVE pairs matched the shared
vectors in the existing pure harness; replay, timing, malformed input, changed
pins and sticky rejection are covered. This is not authenticated transport
and has no STOP/FINAL/activation. Both pieces require independent native
sampling/peer evidence before any canary preparation can authorize a run.

Terminal and direct-memory source progress: the actor's pure STOP/FINAL
state is one-shot and retains the original phase-8 window; terminal report
fields are validated, and the watchdog-thread exit flag does not imply actual
process exit or cleanup. C++ `stage_frame_v2::Session` clamps the FINAL
freshness budget to the original LIVE residual, rather than silently renewing
it. Focused shared-vector and expiry regressions pass. The separate
`ServiceHostGuard.RamOnlyReceiverClock` privately owns a monotonic Stopwatch
and has an uncalled native capture seam using the existing memory sensor once;
its pure completion function fails if the read spans a receiver tick. No
legacy GPU watchdog, caller timestamp or dispatch authority is introduced.
Actual capture is unmeasured; the future transport must immediately recheck
the retained identities and the same tick, fail closed on expiry and never
retry or restamp. None of these source-only primitives enable a canary.

### OBS8 integrated source sprint (2026-12-31)

The dedicated source paths now share an exact OBS8 V1 purpose envelope. The
old V2 entry and four-file layout are unchanged. OBS8 uses a distinct protected
`AIOSGovernorW3BOBS8-<run>` directory, exact manifest header and independent
artifact pins, plus an empty protected `AIOSGovernorW3BOBS8Temp-<run>` sibling.
The C# actor is the medium `stage-control.exe`; the parent and high controller
are independently retained roles of the same reviewed `startup-bootstrap.exe`.
The C++ bundle verifier uses retained, direct, non-reparse leases and the
existing exact ACL/hash/inventory primitives. No staging invocation exists.

The uncalled actor IPC, medium relay, and high controller source integrate
canonical challenge/READY, eight GET/LIVE phases, STOP/FINAL, actual peer and
retained identity checks, independent direct RAM-only checks, and terminal
close ordering. The high role remains alive until the exact actor exit;
a late or unknown observation stays HOLD. No account, service, stage action,
model request, or dispatch is wired into the OBS8 transport. Source compilation
and pure protocol/arithmetic tests are distinct from actual Windows evidence.
The same-tick direct read may fail on real hardware if identity revalidation
crosses the tick; no retry, restamp, or policy relaxation is allowed.

Remaining activation gates: an exact origin/entry and protected native launch
package for the distinct roles, independent high handle acquisition by the
medium actor, a sequence-neutral pre-UAC resource check and explicit environment
(including the known NVIDIA ProgramFiles dependency), protected loader chain,
resource remeasurement, exact retained exit and independent absence census,
and separately authorized staging and one controlled canary. Do not treat
this source as native readiness or permission to launch. Cloud/model dispatch
continues HOLD pending independent admission and qualification.

### OBS8 dedicated entry and preflight source (2026-12-31)

Dedicated C++ parent/high entry and C# medium actor entry now select only the
OBS8 role arguments. They use one fixed actor creation and an explicit
run-bound opt-in on the parent, one operator elevation call, protected bundle
pins and the explicit actor environment including ProgramFiles. PRE, the
independently observed retained high offer, and POST traverse the same actor
pipe before the eight inert phases. The four unique setup nonces remain
reserved in the stage transcript. Setup sequences do not change the first
stage wire previous=0; the actor and relay separately require new sample
sequence/time and aggregate extrema continuity beyond POST. No native launch
or staging was performed. These sources do not authorize any dispatch.

The independent source review confirmed cross-language shapes and retained
role bindings. The synchronous operator UAC call cannot promise a bounded
parent lifetime: expiration is checked after return, the actor watchdog
latches failure, and late/unknown process exit remains HOLD. The high-server
connection window is tight relative to POST sampling. Medium-to-high query
access, full load chain/direct paths, exact retained exits and independent
process census are still native evidence gates. An optional ordinary
read-only timing candidate is compile-only in CI; even if intentionally run
later, its nine samples and six self-role checks per sample represent an
optimistic lower bound, not a proof of successful high-trio timing. A failed
same-tick sample must not be retried or restamped. Native package review,
resource remeasurement, exact staging approval and one bounded controlled
canary are required separately. Cloud/model dispatch and release stay HOLD.

### Ordinary OBS8 timing preflight (2026-12-31)

One explicitly authorized ordinary lower-bound executable from commit
`12c3a21` compiled successfully and exited 47: all nine samples were taken,
7 stayed in the required ceil-ms tick and 2 crossed (samples 4 and 9).
Raw elapsed range 173.5–198.1 microseconds. The receipt is local state at
`obs8-ordinary-timing-20261231-0200/receipt.json` (source and executable
SHA-256 recorded). This proves arbitrary millisecond phase can fail even
when the measured self-role operations are fast. It does NOT prove native
trio timing; no elevation, model, pipe, protected stage or dispatch occurred.

The corrective source schedules the sole sample after observing one genuine
next fractional ceil-ms bucket. It waits before the sensor, not after a
failed sample; rejects a skipped/regressed clock or exhausted poll bound;
checks original phase, whole, and preflight connection deadlines; and checks
that the aligned tick remains current immediately before the actual read.
All original memory, peer, codec and post-observation same-tick checks remain.
Pure regression cases cover ordinary alignment, exact boundary, skip,
regression, overflow, expiry, and stagnant clock. The ordinary candidate uses
the identical helper and remains explicitly opt-in. Actual high-trio timing
and other native canary gates remain UNMEASURED/HOLD.


The corrected ordinary preflight from `e6be6a2` was run once, exit 0:
nine of nine samples stayed within the required tick (169.5–226.2 us).
Receipt: `obs8-ordinary-timing-aligned-20261231-0205/receipt.json`.
This removes the observed lower-bound phase failure, not the native
high-trio evidence gate.

### OBS8 package compile and inspection controls

The OBS8-specific entry excludes the legacy native entry at compile time.
The dedicated managed actor excludes the legacy actor entry/IPC and service
watchdog/telemetry sources; shared integrity parsing remains read-only. It
retains a direct protected OBS8 TEMP sibling identity and exact TEMP/TMP
environment checks, verifies ACL/emptiness around manifest reads, and never
writes to the directory. The inert fixture has a separate explicit entry.

An independent artifact-only observer checks the exact protected direct
paths, retained identities, ACLs, single file links, manifest/artifact hashes,
root inventory and empty TEMP. The actual runtime bundle separately enforces
its own pinned startup image. An external artifact readback is not transport
or process evidence. A separate exact-run absence census checks the known
candidate basenames and stable process identities, exact SAM/SCM and three scoped pipe
absences, and scoped historical roots; this is not a complete host inventory. Its medium
role uses the existing query-only group and integrity parsers, never token
duplication or WindowsPrincipal.IsInRole.

These are package source/compile checks, not protected staging or native
execution. Static PE audits do not prove managed P/Invoke or dynamic loader
behavior. Native protected readback and controlled canary remain separately
gated. No dispatch, release, or approval follows.

### OBS8 native observation-only receipt (2026-12-31)

The exact `f51451012d256d0ef9399df9d6a4f3913dbcdd42` package for run
`b23240a2a71e7c0a37e859cca69c1271` was compiled, independently reviewed,
protected-staged and separately authorized. Its ordinary parent returned the
expected intentional HOLD (46) after 13.596 s. Source-path review ties that
return to eight GET/LIVE pairs, strict STOP/FINAL and EOF, retained actor and
high role exits, absent pipes, final protected bundle and RAM guard. No raw
sample values were emitted; this is not a continuous peak-resource trace.

Fresh preflight used 10247.3 MiB RAM and 1254 MiB VRAM; independent postrun
RAM was 10200 MiB. Both postrun observers exited zero: no matching run
processes, three scoped pipes absent, exact SAM/SCM absent, historical roots
absent; six retained protected identities and four single links identical,
manifest and executable hashes matched, TEMP empty. The protected artifacts
remain retained. No cleanup is implied. The reviewed state receipts are under
`obs8-package-b23240a2a71e7c0a37e859cca69c1271/review/` (local ignored state):

| Receipt | SHA-256 |
| --- | --- |
| NATIVE-PREFLIGHT-RECEIPT.json | 32daa3977b77033c8a119e2ea522e27c702b780772804110e88ce1e986622435 |
| NATIVE-LAUNCH-INTENT.json | e294c7940c66164c87bec78530b9e96901d9116bdc415960cfb7015dd376a35b |
| NATIVE-LAUNCH-RECEIPT.json | ee5b04a4e497badec4f46cde9b716863595cc4054b53bccc181c369b133aa06f |
| NATIVE-POSTRUN-RECEIPT.json | 1c849b7531e1b0f2bc7be1df5272a3cb6d4dff10ae36b5a5b758966fc547eaa8 |

Evidence is limited to the exact native observation transport. The labels
are observations, not actual account/service/stage actions. No complete
active-job inventory, shared live reservation, dispatch/containment of a real
workload, workload admission, provider entitlement, cleanup or release has
been established. Readiness 38/100; release HOLD; approval AWAITING_HUMAN.

### Follow-up source qualification (no native mutation)

W3-B pure lifecycle scheduling adds a separate observed path: fixed eight
phase boundaries, 20 operation checks, seven non-renewing transition checks
and final check. Expiry before the next phase cannot be renewed by Begin.
An observed failure leaves unresolved ownership, without invoking legacy
unguarded cleanup. Legacy Run retains its original behavior. The native
managed mutation adapter still needs a separate exact purpose, authenticated
phase-aware IPC and high-role binding; OBS8 itself cannot mutate.

W3-C source-only absence observes a separate CONNECT-only manager and exact
query-only service name, with immediate error capture and 1060-only absence.
The original deadline spans successful checked handle close and retained
lease recheck; pre-create probe also requires fresh peer and resource guard.
Actual service lifecycle, independent observer actor and double retained
process census are not proven by this source change. No start/stop added.

Disposable SQLite initialization now pins dirty journal identity and metadata
across observation; rejects reparse or same-file alias and verifies clean
readback. This is path-based metadata detection in a disposable rehearsal,
not an atomic protected native retained-handle guarantee. Provisioning and
actual claims remain disabled. Focused 23-test run passed (structural guard,
W3-B/W3-C pure contracts and disposable store/claim regressions). The next
native lifecycle, service, store, complete inventory and admission remain
separate gates. No model or ISO dispatch.

### 2026-12-31: next native lifecycle source preparation (not runtime evidence)

- W3-B: distinct lifecycle-only fourth-role message shape, original 15 s handoff and 240 s whole deadline, eight non-renewing phase windows and exact 28 outer checks. The private managed bridge leaves the existing legacy caller unchanged; it has no scheduled caller. A concrete authenticated child observer must prove nested checks remain in the original window and do not consume outer ordinals; no activation or new GPU sensing path is approved.
- W3-C: two bounded empty `fixture.exe` basename snapshots with checked handle closure. A nonempty match is HOLD before opening an arbitrary process or filesystem path; no mapped-drive/ancestor traversal, no nonempty disambiguation, no proof of renamed images or complete inventory. Synchronous OS operations can block; elapsed rejection is not a hard wall-clock guarantee.
- W4: private retained-empty handoff returns non-authorizing metadata, never a path-openable SQLite object. Exact store/file pins and clean state bracket the one empty readback; uncertainty poisons/closes the lease, without deleting evidence or retrying mutations. Native provisioning remains disabled; actual protection/denial and transaction lifetime binding remain unverified.

These are source/pure checks only. OBS8 is still narrow native observation evidence, not dispatch authority or a global job census. Readiness 38/100; release HOLD; approval AWAITING_HUMAN.

### 2026-12-31: lifecycle bridge and cloud control source wave

- W3-B: split accepting the original phase request from accepting a genuine
  subsequent observation. The dedicated fourth-child pipe binds exact roles,
  request nonces and deadlines. The uncalled high observer receives an
  authenticated original POST baseline, subtracts full transit time, and
  requires canonical LIVE continuity and direct RAM; the managed mirror
  independently subtracts request/response transit and cannot extend an
  active phase. The actual protected parent/actor POST relay, child startup
  and independent terminal archive proof remain missing. FINISH is rejected
  by the high observer; there is no native lifecycle completion claim.
- The dedicated lifecycle stage host uses an exact precompiled helper instead
  of runtime Add-Type; fixed source extraction and manifest ordering are
  tested. Native protected staging and runspace binding are not established.
- W4: separate uncalled metadata observer checks the retained broker identity,
  exact protected database, exclusive-lock handle and journal metadata. It
  does not establish protected database contents, native contention, complete
  inventory or reservations.
- Cloud: independent inert egress candidate, closed purpose-bound transcript,
  one local synthetic sink count, no provider or network operation. Pure
  transcript rejection tests run; native entry and transport compile only.
  Neither the entry nor UAC is invoked. Account eligibility, privacy, quota,
  real egress, trusted admission and actual controlled native proof remain HOLD.

Focused regression and compilation checks are not a substitute for native
security, runtime or approval evidence. No model dispatch, installation,
service/account mutation, promotion or recovery; readiness 38/100, release
HOLD, approval AWAITING_HUMAN.

### 2026-12-31: parent POST relay and restart conservation source wave

- A dedicated lifecycle actor purpose pins five protected artifacts and exact
  separate TEMP and pipe domains. The parent setup receiver authenticates the
  retained four roles and preserves the actual original POST cutoff, age,
  sequence, extrema and remaining window. One-use handoff preserves exact
  handles and receipt; the actual stage relay, suspended protected child
  launch and independent terminal archive/absence check remain unimplemented
  or unverified. OBS8 execution authority is unchanged.
- Clean retained disposable-store restart now compares exact job, budget,
  identity, request, collector and terminal replay records before and after the
  transaction and clean readback. Only the expected UNCERTAIN transitions and
  corresponding journal events may change; a valid-looking rewrite rolls
  back. No live recovery, native protected store or automatic dispatch.
- Scoped engineering proposal preparation reuses validated immutable Git
  reads within one call; the independent queue read, final HEAD check and
  all verification remain. The actual fixture regression checks read counts,
  not a claimed wall-clock speedup.

All changes are recommendation-only source and disposable fixture checks.
Readiness 38/100; release HOLD; approval AWAITING_HUMAN.

### Next source-only lifecycle and evidence checks

- Fourth-child suspended-startup and ordered parent stage-relay source are compile/pure-test candidates only. Activation remains disabled; no independent terminal archive/absence or native dispatch proof.
- Disposable-store restart binds positive clean metadata to exact store, file and stage pins and rejects a hot journal; no protected native store is provisioned.
- Cloud preflight mixed-evidence and inert receipt checks reject unpaired or stale evidence. No provider request, native execution or dispatch is authorized.
