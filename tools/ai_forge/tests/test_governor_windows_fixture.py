import ctypes
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
import time
import unittest
from dataclasses import replace
from ctypes import wintypes as w
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from unittest.mock import MagicMock, patch

from tools.ai_forge.governor_jobs import windows_identity
from tools.ai_forge.governor_windows_principal import observe_service_sid
from tools.ai_forge.governor_windows_fixture import (
    create_private_fixture_store, fixture_client, fixture_connected, fixture_name, fixture_peer, fixture_server,
    fixture_status_client, fixture_status_server, _Api, _read_message,
    _write_message, _REQUEST, _RESPONSE, _MAX_MESSAGE, _INVALID, _validate_name,
    _observe_effective_sid, disposable_job_tree,
)


def _restricted_token_probe(name, store=None):
    """Disposable child only: reduce its own thread rights, never modify accounts."""
    _validate_name(name)
    api = _Api()
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    pointer = ctypes.c_void_p

    class SidAndAttributes(ctypes.Structure):
        _fields_ = [("sid", pointer), ("attributes", w.DWORD)]

    def bind(name, args):
        func = getattr(advapi, name)
        func.argtypes, func.restype = args, w.BOOL
        return func

    convert = bind("ConvertStringSidToSidW", [w.LPCWSTR, ctypes.POINTER(pointer)])
    restrict = bind("CreateRestrictedToken", [
        w.HANDLE, w.DWORD, w.DWORD, pointer, w.DWORD, pointer,
        w.DWORD, ctypes.POINTER(SidAndAttributes), ctypes.POINTER(w.HANDLE),
    ])
    is_restricted = bind("IsTokenRestricted", [w.HANDLE])
    impersonate = bind("ImpersonateLoggedOnUser", [w.HANDLE])
    revert = bind("RevertToSelf", [])
    open_thread = bind("OpenThreadToken", [w.HANDLE, w.DWORD, w.BOOL,
                                            ctypes.POINTER(w.HANDLE)])
    current_thread = ctypes.WinDLL("kernel32", use_last_error=True).GetCurrentThread
    current_thread.argtypes, current_thread.restype = [], w.HANDLE
    source, reduced = w.HANDLE(), w.HANDLE()
    null_sid = pointer()
    # Only the disposable child's current identity; NULL SID is not a
    # member of the pipe's allowlist and is not another user account.
    api.check(api.OpenProcessToken(api.GetCurrentProcess(), 0x000a,
                                   ctypes.byref(source)))
    try:
        api.check(convert("S-1-0-0", ctypes.byref(null_sid)))
        try:
            restricting = SidAndAttributes(null_sid, 0)
            api.check(restrict(source, 1, 0, None, 0, None, 1,
                               ctypes.byref(restricting), ctypes.byref(reduced)))
            try:
                if not is_restricted(reduced):
                    raise AssertionError("restricted token was not established")
                api.check(impersonate(reduced))
                try:
                    effective = w.HANDLE()
                    api.check(open_thread(current_thread(), 0x0008, True,
                                          ctypes.byref(effective)))
                    try:
                        if not is_restricted(effective):
                            raise AssertionError("effective thread token is unrestricted")
                    finally:
                        api.CloseHandle(effective)
                    observation = observe_service_sid("S-1-5-80-111-222-333-444-555")
                    if observation != {"status": "UNKNOWN", "authorizes_dispatch": False,
                                       "trusted_principal": False}:
                        raise AssertionError("impersonated thread must not report a service identity")
                    denied = api.CreateFileW(name, 0x00100183, 0, None, 3,
                                             0x00110000, None)
                    error = ctypes.get_last_error()
                    if denied != _INVALID:
                        api.CloseHandle(denied)
                        raise AssertionError("restricted token opened protected pipe")
                    if error != 5:  # ERROR_ACCESS_DENIED, not absent/busy pipe.
                        raise ctypes.WinError(error)
                    if store:
                        _probe_store_access(api, store, denied=True)
                finally:
                    if not revert():
                        # Never run further Python code with uncertain impersonation.
                        os._exit(92)
            finally:
                api.CloseHandle(reduced)
        finally:
            api.LocalFree(null_sid)
    finally:
        api.CloseHandle(source)
    # Confirm the temporary impersonation is gone before the positive control.
    effective = w.HANDLE()
    if open_thread(current_thread(), 0x0008, True, ctypes.byref(effective)):
        api.CloseHandle(effective)
        raise AssertionError("thread token remained after reverting")
    if ctypes.get_last_error() != 1008:  # ERROR_NO_TOKEN
        raise ctypes.WinError(ctypes.get_last_error())
    # Positive control: exact same request against the same pipe once reverted.
    allowed = api.CreateFileW(name, 0x00100183, 0, None, 3, 0x00110000, None)
    if allowed == _INVALID:
        raise ctypes.WinError(ctypes.get_last_error())
    api.CloseHandle(allowed)
    if store:
        _probe_store_access(api, store, denied=False)
    print("restricted_access_denied; unrestricted_control_opened")


def _probe_store_access(api, store, *, denied):
    # OPEN_EXISTING only. Check data read, write, delete, and directory
    # child creation/deletion independently; never modify the objects.
    for path, rights, flags in ((store, (1, 2, 0x10000), 0),
                                (os.path.dirname(store), (2, 0x40), 0x02000000)):
        for right in rights:
            handle = api.CreateFileW(path, right, 7, None, 3, flags, None)
            error = ctypes.get_last_error()
            if handle != _INVALID:
                api.CloseHandle(handle)
                if denied:
                    raise AssertionError(f"restricted token obtained access {right}")
            elif not denied or error != 5:
                raise ctypes.WinError(error)


class EffectiveSidFixtureMockTests(unittest.TestCase):
    def fake_api(self, level=1):
        api = MagicMock()
        api.ImpersonateNamedPipeClient.return_value = True
        api.OpenThreadToken.return_value = True
        api.CloseHandle.return_value = True
        api.RevertToSelf.return_value = True
        api.token_user_sid.return_value = "S-1-5-21-1"
        def info(token, kind, value, capacity, needed):
            self.assertEqual(kind, 9)
            value._obj.value = level
            needed._obj.value = ctypes.sizeof(w.DWORD)
            return True
        api.GetTokenInformation.side_effect = info
        return api

    def test_token_user_malformed_buffer_rejected_before_conversion(self):
        class SidAndAttributes(ctypes.Structure):
            _fields_=[("sid",ctypes.c_void_p),("attributes",w.DWORD)]
        header=ctypes.sizeof(SidAndAttributes)
        for fault in ("short", "oversized", "null", "header", "outside", "truncated", "too_many", "invalid"):
            with self.subTest(fault=fault):
                api=_Api.__new__(_Api)
                capacity=header+16
                def info(token,kind,buffer,size,needed):
                    if buffer is None:
                        needed._obj.value=capacity
                        return False
                    needed._obj.value=capacity+1 if fault=="oversized" else header+7 if fault=="short" else capacity
                    base=ctypes.addressof(buffer)
                    sid=base+header
                    if fault=="null": sid=0
                    elif fault=="header": sid=base
                    elif fault=="outside": sid=base+capacity
                    SidAndAttributes.from_buffer(buffer).sid=sid
                    if fault not in ("null","header","outside"):
                        ctypes.c_ubyte.from_address(sid+1).value=16 if fault=="too_many" else 3 if fault=="truncated" else 1
                    return True
                api.GetTokenInformation=MagicMock(side_effect=info)
                api.IsValidSid=MagicMock(return_value=fault!="invalid")
                api.ConvertSidToStringSidW=MagicMock()
                with patch.object(ctypes,"get_last_error",return_value=122,create=True):
                    with self.assertRaises(PermissionError): api.token_user_sid(1)
                api.ConvertSidToStringSidW.assert_not_called()
                if fault!="invalid": api.IsValidSid.assert_not_called()

    def test_identification_only_and_reverted(self):
        api = self.fake_api()
        fatal = MagicMock(side_effect=RuntimeError("unexpected fatal"))
        with patch("tools.ai_forge.governor_windows_fixture._thread_token_absent", side_effect=[True, True]):
            result = _observe_effective_sid(api, 1, "S-1-5-21-1", fatal)
        self.assertTrue(result["effective_sid_matched"])
        self.assertTrue(result["thread_token_reverted"])
        self.assertFalse(result["trusted_principal"])
        self.assertFalse(result["authorizes_dispatch"])
        api.RevertToSelf.assert_called_once_with()
        fatal.assert_not_called()

    def test_wrong_level_reverts_before_rejection(self):
        api = self.fake_api(level=2)
        fatal = MagicMock(side_effect=RuntimeError("unexpected fatal"))
        with patch("tools.ai_forge.governor_windows_fixture._thread_token_absent", side_effect=[True, True]):
            with self.assertRaises(PermissionError):
                _observe_effective_sid(api, 1, "S-1-5-21-1", fatal)
        api.RevertToSelf.assert_called_once_with()
        fatal.assert_not_called()

    def test_revert_failure_or_retained_token_calls_fake_fatal(self):
        for revert, absent in ((False, True), (True, False)):
            api = self.fake_api()
            api.RevertToSelf.return_value = revert
            fatal = MagicMock(side_effect=RuntimeError("disposable fatal observed"))
            with patch("tools.ai_forge.governor_windows_fixture._thread_token_absent", side_effect=[True, absent]):
                with self.assertRaisesRegex(RuntimeError, "disposable fatal observed"):
                    _observe_effective_sid(api, 1, "S-1-5-21-1", fatal)
            fatal.assert_called_once_with(92)


class FixtureTreeCleanupMockTests(unittest.TestCase):
    def test_timeout_and_exception_leave_tree_cleanup_to_job(self):
        from contextlib import contextmanager
        from tools.ai_forge import governor_windows_fixture as fixture

        child = MagicMock()
        child.poll.return_value = None
        child.communicate.side_effect = subprocess.TimeoutExpired("fixture", 5)
        events = []

        @contextmanager
        def owned_tree(actual):
            self.assertIs(actual, child)
            events.append("assigned")
            try:
                yield "job"
            finally:
                events.append("job cleanup")
                child.poll.return_value = 0

        with patch.object(fixture.subprocess, "Popen", return_value=child) as popen, \
                patch.object(fixture, "disposable_job_tree", owned_tree), \
                patch.object(fixture.subprocess, "DETACHED_PROCESS", 0x8, create=True):
            with self.assertRaisesRegex(RuntimeError, "fixture failure"):
                with fixture.fixture_job_tree() as (job, actual):
                    self.assertEqual((job, actual), ("job", child))
                    events.append("body")
                    raise RuntimeError("fixture failure")
        # Detaching the console must not set CREATE_BREAKAWAY_FROM_JOB.
        self.assertEqual(popen.call_args.kwargs["creationflags"], 0x8)
        self.assertIn("creationflags=subprocess.DETACHED_PROCESS", popen.call_args.args[0][-1])
        self.assertEqual(events, ["assigned", "body", "job cleanup"])
        child.communicate.assert_called_once_with(input=b"q", timeout=5)
        child.kill.assert_not_called()
        child.wait.assert_called_once_with(timeout=5)
        child.stdin.close.assert_called_once()
        child.stderr.close.assert_called_once()

    def test_assignment_failure_reaps_only_direct_child(self):
        from contextlib import contextmanager
        from tools.ai_forge import governor_windows_fixture as fixture

        child = MagicMock()
        child.poll.return_value = None

        @contextmanager
        def rejected_tree(actual):
            self.assertIs(actual, child)
            raise PermissionError("assignment rejected")
            yield  # pragma: no cover

        with patch.object(fixture.subprocess, "Popen", return_value=child), \
                patch.object(fixture, "disposable_job_tree", rejected_tree), \
                patch.object(fixture.subprocess, "DETACHED_PROCESS", 0x8, create=True):
            with self.assertRaisesRegex(PermissionError, "assignment rejected"):
                with fixture.fixture_job_tree():
                    self.fail("unassigned child exposed")
        child.kill.assert_called_once_with()
        child.wait.assert_called_once_with(timeout=5)
        child.communicate.assert_not_called()

    def test_unconfirmed_job_cleanup_is_not_suppressed(self):
        from contextlib import contextmanager
        from tools.ai_forge import governor_windows_fixture as fixture

        child = MagicMock()
        child.poll.return_value = 0

        @contextmanager
        def uncertain_tree(actual):
            yield "job"
            raise PermissionError("tree reaping unconfirmed")

        with patch.object(fixture.subprocess, "Popen", return_value=child), \
                patch.object(fixture, "disposable_job_tree", uncertain_tree), \
                patch.object(fixture.subprocess, "DETACHED_PROCESS", 0x8, create=True):
            with self.assertRaisesRegex(PermissionError, "reaping unconfirmed"):
                with fixture.fixture_job_tree():
                    pass
        child.kill.assert_not_called()
        child.wait.assert_called_once_with(timeout=5)

    def test_child_cleanup_failure_closes_streams_and_chains_original(self):
        from contextlib import contextmanager
        from tools.ai_forge import governor_windows_fixture as fixture

        child = MagicMock()
        child.poll.return_value = None
        child.kill.side_effect = OSError("kill failed")

        @contextmanager
        def rejected_tree(actual):
            raise PermissionError("assignment rejected")
            yield  # pragma: no cover

        with patch.object(fixture.subprocess, "Popen", return_value=child), \
                patch.object(fixture, "disposable_job_tree", rejected_tree), \
                patch.object(fixture.subprocess, "DETACHED_PROCESS", 0x8, create=True):
            with self.assertRaisesRegex(OSError, "kill failed") as caught:
                with fixture.fixture_job_tree():
                    self.fail("unassigned child exposed")
        self.assertIsInstance(caught.exception.__context__, PermissionError)
        child.wait.assert_called_once_with(timeout=5)
        child.stdin.close.assert_called_once()
        child.stderr.close.assert_called_once()

    def test_kernel_binding_failure_does_not_create_job(self):
        from tools.ai_forge import governor_windows_fixture as fixture

        api = MagicMock()
        with patch.object(fixture, "_Api", return_value=api), \
                patch.object(fixture.ctypes, "WinDLL", side_effect=OSError("unavailable"),
                             create=True):
            with self.assertRaisesRegex(OSError, "unavailable"):
                with fixture.disposable_job_tree(MagicMock()):
                    self.fail("unavailable job API accepted")
        api.CreateJobObjectW.assert_not_called()


@unittest.skipUnless(os.name == "nt", "requires native Windows")
class WindowsBrokerRehearsalTests(unittest.TestCase):
    def setUp(self):
        from tools.ai_forge import governor_windows_harness as harness
        self.harness = harness
        self.api = _Api()
        if ctypes.windll.shell32.IsUserAnAdmin():
            self.skipTest("non-elevated fixture only")
        self.sid = harness._ordinary_user(self.api)

    def test_native_rehearsal_never_authorizes(self):
        result = self.harness.rehearse()
        self.assertEqual(result["owner_and_dacl"], ["directory", "sqlite", "journal"])
        self.assertTrue(result["cleanup"])
        self.assertEqual(result["decision"], "HOLD")
        for field in ("dedicated_service_verified", "inventory_verified", "authorizes_dispatch"):
            self.assertIs(result[field], False)

    def test_unknown_token_stops_before_storage(self):
        with patch.object(self.harness, "_current_token_groups", return_value=None), \
                patch.object(self.harness, "create_private_fixture_store") as create:
            with self.assertRaises(PermissionError):
                self.harness.rehearse()
            create.assert_not_called()

    def test_simulated_elevated_token_stops_before_storage(self):
        def elevated(token, kind, value, length, size):
            self.assertEqual(kind, 20)
            ctypes.cast(value, ctypes.POINTER(w.DWORD))[0] = 1
            ctypes.cast(size, ctypes.POINTER(w.DWORD))[0] = length
            return True

        with patch.object(self.harness, "_Api", return_value=self.api), \
                patch.object(self.api, "GetTokenInformation", elevated), \
                patch.object(self.harness, "create_private_fixture_store") as create:
            with self.assertRaises(PermissionError):
                self.harness.rehearse()
            create.assert_not_called()

    def test_wrong_identity_and_unprotected_file_rejected(self):
        peer = windows_identity(os.getpid())
        with self.assertRaises(PermissionError):
            self.harness._check_process(self.api, peer, "S-1-5-19")
        with self.assertRaises(PermissionError):
            self.harness._check_process(self.api, replace(peer, birth="0"), self.sid)
        with tempfile.TemporaryDirectory() as root:
            store = create_private_fixture_store(Path(root))
            with self.assertRaises(PermissionError):
                self.harness._check_acl(self.api, store.path, "S-1-5-19")
            ordinary = Path(root) / "ordinary.sqlite"
            ordinary.touch()
            with self.assertRaises(PermissionError):
                self.harness._check_acl(self.api, ordinary, self.sid)

    def test_interrupted_exchange_reaps_child_pipe_and_store(self):
        paths, children = [], []
        name = fixture_name()
        spawn = subprocess.Popen

        def capture_child(*args, **kwargs):
            children.append(spawn(*args, **kwargs))
            return children[-1]

        def capture_store(root):
            paths.append(root)
            return create_private_fixture_store(root)

        with patch.object(self.harness, "create_private_fixture_store", capture_store), \
                patch.object(self.harness, "fixture_name", return_value=name), \
                patch.object(subprocess, "Popen", capture_child), \
                patch.object(self.harness, "fixture_status_server", side_effect=PermissionError("abort")):
            with self.assertRaisesRegex(PermissionError, "abort"):
                self.harness.rehearse()
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].poll())
        self.assertFalse(os.path.lexists(paths[0]))
        with fixture_server(name):
            pass


class WindowsPipeFixtureTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_private_sqlite_denies_restricted_token_and_holds_after_owner_crash(self):
        from tools.ai_forge.governor_managed import ShadowManagedStore
        from tools.ai_forge.tests.test_governor_managed import snapshot
        with tempfile.TemporaryDirectory() as root:
            store = create_private_fixture_store(Path(root).resolve())
            pin = store.store_id
            name = fixture_name()
            script = """
import os, sys
from pathlib import Path
from tools.ai_forge.tests.test_governor_windows_fixture import _restricted_token_probe
from tools.ai_forge.tests.test_governor_managed import snapshot
from tools.ai_forge.governor_managed import ShadowManagedStore
from tools.ai_forge.governor_jobs import windows_identity
name, path, pin = sys.argv[1:]
_restricted_token_probe(name, path)
store = ShadowManagedStore(Path(path), expected_store_id=pin)
def owner():
    return windows_identity(os.getpid())
identity = owner()
if identity is None:
    raise RuntimeError("owner identity unavailable")
result = store.begin_fixture(job_id="owned", ram_mib=1500, vram_mib=0, gpu=False,
                             sample=snapshot, owner=identity, verify_owner=owner)
if result["decision"] != "SHADOW_RESERVED" or result["authorizes_dispatch"]:
    raise RuntimeError("shadow reservation failed")
os._exit(73)
"""
            with fixture_server(name):
                result = subprocess.run([sys.executable, "-B", "-c", script, name,
                                         str(store.path), pin], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 73, result.stderr.decode(errors="replace"))
            reopened = ShadowManagedStore(store.path, expected_store_id=pin)
            self.assertEqual(reopened.reconcile_fixture(), [{
                "job_id": "owned", "state": "UNCERTAIN",
                "authorizes_dispatch": False, "releases_resources": False,
            }])
            again = ShadowManagedStore(store.path, expected_store_id=pin)
            self.assertEqual(again.begin_fixture(job_id="next", ram_mib=1, vram_mib=0,
                                                gpu=False, sample=snapshot)["decision"], "HOLD")

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_restricted_token_denied_and_unrestricted_control(self):
        name = fixture_name()
        script = ("import sys; from tools.ai_forge.tests.test_governor_windows_fixture "
                  "import _restricted_token_probe; _restricted_token_probe(sys.argv[1])")
        with fixture_server(name) as server:
            self.assertFalse(fixture_connected(server))
            result = subprocess.run([sys.executable, "-B", "-c", script, name],
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            self.assertEqual(result.stdout.strip(),
                             b"restricted_access_denied; unrestricted_control_opened")

    def test_reject_arbitrary_pipe_name(self):
        with self.assertRaises(ValueError):
            with fixture_server(r"\\.\pipe\production"):
                self.fail("unexpected production pipe")

    def test_fixture_private_sddl_canonicalization(self):
        from tools.ai_forge import governor_windows_fixture as fixture

        def run_case(sid, actual_dacl, flags_val, roundtrip):
            strings = {}
            counter = [1]

            def alloc(text):
                token = counter[0]
                counter[0] += 1
                strings[token] = text
                return token

            class FakeApi:
                def user_sid(self):
                    return sid

                def check(self, ok):
                    if not ok:
                        raise RuntimeError("fake Win32 error")

                def GetHandleInformation(self, handle, out_flags):
                    ctypes.cast(out_flags, ctypes.POINTER(w.DWORD))[0] = flags_val
                    return True

                def GetSecurityInfo(self, handle, obj_type, info, owner, group, dacl, sacl, out_sd):
                    ctypes.cast(out_sd, ctypes.POINTER(ctypes.c_void_p))[0] = alloc(actual_dacl)
                    return 0

                def ConvertStringSecurityDescriptorToSecurityDescriptorW(self, sddl, rev, out_sd, out_len):
                    mapped = roundtrip(sddl)
                    ctypes.cast(out_sd, ctypes.POINTER(ctypes.c_void_p))[0] = alloc(mapped)
                    return True

                def ConvertSecurityDescriptorToStringSecurityDescriptorW(self, sd, rev, info, out_str, out_len):
                    val = strings[ctypes.cast(sd, ctypes.c_void_p).value]
                    ctypes.cast(out_str, ctypes.POINTER(ctypes.c_void_p))[0] = alloc(val)
                    return True

                def LocalFree(self, ptr):
                    val = ptr.value if hasattr(ptr, "value") else ptr
                    strings.pop(val, None)
                    return None

            def fake_wstring_at(ptr):
                val = ptr.value if hasattr(ptr, "value") else ptr
                return strings[val]

            with patch.object(fixture, "_Api", return_value=FakeApi()), \
                    patch.object(fixture.ctypes, "wstring_at", fake_wstring_at):
                return fixture.fixture_private(ctypes.c_void_p(42))

        admin_sid = "S-1-5-21-1-2-3-500"
        admin_rt = lambda s: s.replace(admin_sid, "LA").replace("GA", "FA")
        self.assertTrue(run_case(admin_sid, "D:P(A;;FA;;;LA)", 0, admin_rt))
        self.assertFalse(run_case(admin_sid, "D:P(A;;FA;;;LA)", 1, admin_rt))

        user_sid = "S-1-5-21-1-2-3-1001"
        user_rt = lambda s: s.replace("GA", "FA")
        self.assertTrue(run_case(user_sid, f"D:P(A;;FA;;;{user_sid})", 0, user_rt))
        for bad_dacl in (
            "D:P(A;;FA;;;LA)",
            "D:P(A;;FA;;;BA)",
            f"D:P(A;;FA;;;{user_sid})(A;;FR;;;WD)",
            f"D:(A;;FA;;;{user_sid})",
        ):
            with self.subTest(bad_dacl=bad_dacl):
                self.assertFalse(run_case(user_sid, bad_dacl, 0, user_rt))

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_first_instance_and_reopen(self):
        name = fixture_name()
        with fixture_server(name) as server:
            self.assertFalse(fixture_connected(server))
            with self.assertRaises(OSError):
                with fixture_server(name):
                    self.fail("unexpected competing instance")
        with fixture_server(name) as restarted:
            self.assertFalse(fixture_connected(restarted))

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_cross_process_pinned_peer_and_wrong_identity(self):
        name = fixture_name()
        parent = windows_identity(os.getpid())
        self.assertIsNotNone(parent)
        script = """import sys
from tools.ai_forge.governor_jobs import ProcessIdentity
from tools.ai_forge.governor_windows_fixture import fixture_client
name, pid, epoch, birth = sys.argv[1:]
with fixture_client(name, ProcessIdentity('windows', int(pid), epoch, birth)):
    sys.stdin.buffer.read(1)
"""
        with fixture_server(name) as server:
            child = subprocess.Popen(
                [sys.executable, "-B", "-c", script, name, str(parent.pid), parent.epoch, parent.birth],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                deadline = time.monotonic() + 5
                while not fixture_connected(server):
                    if child.poll() is not None or time.monotonic() >= deadline:
                        self.fail("fixture client did not connect")
                    time.sleep(0.02)
                expected = windows_identity(child.pid)
                self.assertIsNotNone(expected)
                self.assertEqual(fixture_peer(server, expected, server_end=True), expected)
                with self.assertRaises(PermissionError):
                    fixture_peer(server, parent, server_end=True)
                with self.assertRaises(PermissionError):
                    fixture_peer(server, replace(expected, birth="1"), server_end=True)
                _, errors = child.communicate(input=b"x", timeout=5)
                self.assertEqual(child.returncode, 0, errors.decode(errors="replace"))
            finally:
                if child.poll() is None:
                    child.kill()
                child.communicate(timeout=5)

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_abrupt_fixture_server_exit_and_restart(self):
        name = fixture_name()
        script = """import sys
from tools.ai_forge.governor_windows_fixture import fixture_server
with fixture_server(sys.argv[1]):
    sys.stdin.buffer.read(1)
"""
        child = subprocess.Popen(
            [sys.executable, "-B", "-c", script, name],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            expected = windows_identity(child.pid)
            self.assertIsNotNone(expected)
            deadline = time.monotonic() + 5
            while True:
                try:
                    with fixture_client(name, expected) as client:
                        child.kill()  # only this disposable fixture subprocess
                        child.wait(timeout=5)
                        self.assertIsNone(windows_identity(child.pid))
                        with self.assertRaises((PermissionError, OSError)):
                            fixture_peer(client, expected, server_end=False)
                    break
                except FileNotFoundError:
                    if child.poll() is not None or time.monotonic() >= deadline:
                        raise
                    time.sleep(0.02)
            with fixture_server(name) as restarted:
                self.assertFalse(fixture_connected(restarted))
        finally:
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=5)

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_client_rejects_wrong_pinned_server(self):
        name = fixture_name()
        parent = windows_identity(os.getpid())
        self.assertIsNotNone(parent)
        with fixture_server(name):
            with self.assertRaises(PermissionError):
                with fixture_client(name, replace(parent, birth="1")):
                    self.fail("unexpected client connection")


    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_native_effective_sid_disposable_server(self):
        name = fixture_name()
        parent = windows_identity(os.getpid())
        self.assertIsNotNone(parent)
        child = subprocess.Popen([sys.executable, "-B", "-m", "tools.ai_forge.governor_windows_fixture",
                                  "--effective-sid-child", name, str(parent.pid), parent.epoch, parent.birth],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            with disposable_job_tree(child):
                expected = windows_identity(child.pid)
                self.assertIsNotNone(expected)
                child.stdin.write(b"G"); child.stdin.flush()
                deadline = time.monotonic() + 5
                with ExitStack() as stack:
                    while True:
                        if child.poll() is not None or time.monotonic() >= deadline:
                            self.fail("disposable effective SID server did not start")
                        try:
                            handle = stack.enter_context(fixture_client(name, expected))
                            break
                        except OSError as exc:
                            if exc.winerror not in (2, 231):
                                raise
                            time.sleep(.01)
                    api = _Api()
                    deadline = time.monotonic() + 1
                    _write_message(api, handle, _REQUEST, deadline)
                    self.assertEqual(_read_message(api, handle, deadline), _RESPONSE)
                    self.assertEqual(fixture_peer(handle, expected, server_end=False), expected)
                    child.stdin.write(b"A"); child.stdin.flush(); child.stdin.close()
                child.wait(timeout=5)
                output = child.stdout.read(4097)
                errors = child.stderr.read(4097)
                self.assertLessEqual(len(output),4096)
                self.assertEqual(child.returncode,0,errors.decode(errors="replace"))
                self.assertEqual(json.loads(output), {"scope":"same_user_identification_fixture",
                    "effective_sid_matched":True,"identification_only":True,"thread_token_reverted":True,
                    "trusted_principal":False,"decision":"HOLD","authorizes_dispatch":False,
                    "releases_resources":False})
        finally:
            if child.poll() is None: child.kill()
            child.wait(timeout=5)
            for stream in (child.stdin,child.stdout,child.stderr):
                if stream is not None and not stream.closed: stream.close()

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_native_status_round_trip_cross_process(self):
        name = fixture_name()
        parent = windows_identity(os.getpid())
        script = """import json, sys
from tools.ai_forge.governor_jobs import ProcessIdentity
from tools.ai_forge.governor_windows_fixture import fixture_status_client
name, pid, epoch, birth = sys.argv[1:]
print(json.dumps(fixture_status_client(name, ProcessIdentity("windows", int(pid), epoch, birth))))
"""
        with fixture_server(name) as server:
            child = subprocess.Popen(
                [sys.executable, "-B", "-c", script, name, str(parent.pid), parent.epoch, parent.birth],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                deadline = time.monotonic() + 5
                while not fixture_connected(server):
                    if child.poll() is not None or time.monotonic() >= deadline:
                        self.fail("fixture client did not connect")
                    time.sleep(0.01)
                fixture_status_server(server, windows_identity(child.pid))
                output, errors = child.communicate(timeout=5)
                self.assertEqual(child.returncode, 0, errors.decode(errors="replace"))
                import json
                self.assertEqual(json.loads(output), {
                    "decision": "HOLD", "reason": "fixture-only",
                    "authorizes_dispatch": False, "releases_resources": False,
                })
            finally:
                if child.poll() is None:
                    child.kill()
                child.communicate(timeout=5)

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_managed_preview_round_trip_and_missing_jobs(self):
        import hashlib
        import json
        import tempfile
        from pathlib import Path
        from tools.ai_forge.governor import Snapshot
        from tools.ai_forge.governor_managed import ShadowManagedStore
        from tools.ai_forge.governor_windows_fixture import fixture_preview_client, fixture_preview_server
        parent = windows_identity(os.getpid())
        script = """import json, sys
from tools.ai_forge.governor_jobs import ProcessIdentity
from tools.ai_forge.governor_windows_fixture import fixture_preview_client
name, pid, epoch, birth = sys.argv[1:]
print(json.dumps(fixture_preview_client(name, ProcessIdentity('windows', int(pid), epoch, birth),
                                        ram_mib=100, vram_mib=0, gpu=False)))
"""
        with tempfile.TemporaryDirectory() as td:
            store = ShadowManagedStore.create_fixture(Path(td) / "fixture.db")
            good = lambda: Snapshot(time.time(), 11000, 3000, 3000, 1000, "internal", True)
            store.begin_fixture(job_id="prior", ram_mib=2400, vram_mib=0, gpu=False, sample=good)
            before = hashlib.sha256(store.path.read_bytes()).hexdigest()
            for jobs_known, expected_reason in ((True, "insufficient budget or GPU slot"),
                                                 (False, "telemetry unavailable or stale")):
                name = fixture_name()
                with self.subTest(jobs_known=jobs_known), fixture_server(name) as server:
                    child = subprocess.Popen(
                        [sys.executable, "-B", "-c", script, name, str(parent.pid), parent.epoch, parent.birth],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    )
                    try:
                        deadline = time.monotonic() + 5
                        while not fixture_connected(server):
                            if child.poll() is not None or time.monotonic() >= deadline:
                                self.fail("fixture client did not connect")
                            time.sleep(0.01)
                        sample = lambda: Snapshot(time.time(), 11001, 3000, 3000, 1000, "internal", jobs_known)
                        fixture_preview_server(server, windows_identity(child.pid), store=store,
                                               expected_store_id=store.store_id, sample=sample)
                        output, errors = child.communicate(timeout=5)
                        self.assertEqual(child.returncode, 0, errors.decode(errors="replace"))
                        self.assertEqual(json.loads(output), {"mode": "shadow_preview", "decision": "HOLD",
                            "reason": expected_reason, "authorizes_dispatch": False, "releases_resources": False})
                    finally:
                        if child.poll() is None:
                            child.kill()
                        child.communicate(timeout=5)
            self.assertEqual(hashlib.sha256(store.path.read_bytes()).hexdigest(), before)

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_managed_preview_live_sample_and_positive_control(self):
        import hashlib
        import tempfile
        from pathlib import Path
        from tools.ai_forge.governor import Snapshot, live_snapshot
        from tools.ai_forge.governor_managed import ShadowManagedStore
        from tools.ai_forge.governor_windows_fixture import fixture_preview_client, fixture_preview_server
        parent = windows_identity(os.getpid())
        with tempfile.TemporaryDirectory() as td, ThreadPoolExecutor(max_workers=1) as pool:
            store = ShadowManagedStore.create_fixture(Path(td) / "fixture.db")
            before = hashlib.sha256(store.path.read_bytes()).hexdigest()
            actual = live_snapshot()
            self.assertFalse(actual.active_jobs_known)
            for sample, verdict in ((lambda: actual, "HOLD"),
                                    (lambda: Snapshot(time.time(), 11000, 3000, 3000, 1000, "internal", True), "WOULD_FIT")):
                name = fixture_name()
                with fixture_server(name) as server:
                    future = pool.submit(fixture_preview_client, name, parent, ram_mib=100, vram_mib=0, gpu=False)
                    deadline = time.monotonic() + 0.8
                    while not fixture_connected(server):
                        if time.monotonic() >= deadline:
                            self.fail("fixture did not connect")
                        time.sleep(0.005)
                    fixture_preview_server(server, parent, store=store, expected_store_id=store.store_id, sample=sample)
                    result = future.result(timeout=2)
                    self.assertEqual(result["decision"], verdict)
                    self.assertIs(result["authorizes_dispatch"], False)
                    self.assertIs(result["releases_resources"], False)
            self.assertEqual(hashlib.sha256(store.path.read_bytes()).hexdigest(), before)

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_managed_preview_client_rejects_forged_authority(self):
        from tools.ai_forge.governor_windows_fixture import fixture_preview_client
        parent = windows_identity(os.getpid())
        name = fixture_name()
        with fixture_server(name) as server, ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(fixture_preview_client, name, parent, ram_mib=100, vram_mib=0, gpu=False)
            deadline = time.monotonic() + 0.8
            while not fixture_connected(server):
                if time.monotonic() >= deadline:
                    self.fail("fixture did not connect")
                time.sleep(0.005)
            api = _Api()
            self.assertIn(b'fixture_preview', _read_message(api, server, deadline))
            _write_message(api, server, b'{"mode":"shadow_preview","decision":"WOULD_FIT","reason":"","authorizes_dispatch":true,"releases_resources":false}\n', deadline)
            with self.assertRaises(ValueError):
                future.result(timeout=2)

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_disposable_job_member_can_be_observed_without_releasing_budget(self):
        import tempfile
        from pathlib import Path
        from tools.ai_forge.governor import Snapshot
        from tools.ai_forge.governor_managed import ShadowManagedStore
        from tools.ai_forge.governor_windows_fixture import fixture_job_tree, fixture_job_members
        owner = windows_identity(os.getpid())
        verify_owner = lambda: windows_identity(os.getpid())
        good = lambda: Snapshot(time.time(), 11000, 3000, 3000, 1000, "internal", True)
        with tempfile.TemporaryDirectory() as td, fixture_job_tree() as (job, child):
            store = ShadowManagedStore.create_fixture(Path(td) / "fixture.db")
            result = store.begin_fixture(job_id="observed", ram_mib=1500, vram_mib=0, gpu=False,
                                         sample=good, owner=owner, verify_owner=verify_owner)
            self.assertEqual(result["decision"], "SHADOW_RESERVED")
            def probe(pid):
                members = fixture_job_members(job)
                return next((member for member in members if member.pid == pid), None) if members is not None else None
            observed = store.bind_fixture("observed", child.pid, probe=probe, verify_owner=verify_owner)
            self.assertEqual(observed["state"], "OBSERVED")
            self.assertFalse(observed["authorizes_dispatch"])
            child.communicate(input=b"q", timeout=5)
            self.assertIsNone(windows_identity(child.pid))
            self.assertEqual(store.reconcile_fixture()[0]["state"], "UNCERTAIN")
            self.assertEqual(store.begin_fixture(job_id="blocked", ram_mib=1500, vram_mib=0,
                                                 gpu=False, sample=good)["decision"], "HOLD")

    def test_disposable_commit_limit_rejects_bad_bounds_before_os_access(self):
        from tools.ai_forge.governor_windows_fixture import disposable_job_tree
        for value in (True, 0, -1, 513, 512.0, "512"):
            with self.subTest(value=value), patch("tools.ai_forge.governor_windows_fixture._Api") as api:
                with self.assertRaises(ValueError), disposable_job_tree(None, commit_limit_mib=value):
                    self.fail("invalid cap accepted")
                api.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_disposable_commit_limit_is_kernel_verified_before_release(self):
        from tools.ai_forge.governor_windows_fixture import disposable_job_tree, fixture_job_members
        if ctypes.sizeof(ctypes.c_void_p) != 8:
            self.skipTest("raw structure assertion requires 64-bit Windows")
        with subprocess.Popen([sys.executable, "-I", "-B", "-c", "import sys; sys.stdin.buffer.read(1)"],
                              stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as child:
            try:
                with disposable_job_tree(child, commit_limit_mib=512) as handle:
                    self.assertEqual(fixture_job_members(handle), (windows_identity(child.pid),))
                    real = _Api().QueryInformationJobObject
                    # Inspect the actual kernel-provided structure via a separate call.
                    buf, returned = ctypes.create_string_buffer(144), w.DWORD()
                    self.assertTrue(real(handle, 9, buf, len(buf), ctypes.byref(returned)))
                    self.assertEqual(returned.value, 144)
                    self.assertEqual(w.DWORD.from_buffer(buf, 16).value, 0x2200)
                    self.assertEqual(ctypes.c_size_t.from_buffer(buf, 120).value, 512 * 1024 * 1024)
                    child.communicate(input=b"q", timeout=5)
                    self.assertEqual(child.returncode, 0)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_disposable_job_tree_scoped_inventory(self):
        from tools.ai_forge.governor import live_snapshot
        from tools.ai_forge.governor_windows_fixture import fixture_job_tree, fixture_job_members
        with fixture_job_tree() as (job, child):
            flags = w.DWORD()
            _Api.check(_Api().GetHandleInformation(job, ctypes.byref(flags)))
            self.assertFalse(flags.value & 1)
            observed = fixture_job_members(job)
            self.assertEqual(observed, (windows_identity(child.pid),))
            child.stdin.write(b"g")
            child.stdin.flush()
            deadline = time.monotonic() + 5
            while True:
                observed = fixture_job_members(job)
                if observed is not None and len(observed) == 2:
                    break
                if child.poll() is not None or time.monotonic() >= deadline:
                    self.fail("disposable grandchild not observed in job")
                time.sleep(0.02)
            self.assertIn(windows_identity(child.pid), observed)
            self.assertTrue(all(windows_identity(member.pid) == member for member in observed))
            self.assertIsNone(fixture_job_members(job, max_members=1))
            self.assertFalse(live_snapshot().active_jobs_known)
            child.communicate(input=b"q", timeout=5)
            self.assertEqual(child.returncode, 0)
            deadline = time.monotonic() + 5
            while fixture_job_members(job) != ():
                if time.monotonic() >= deadline:
                    self.fail("job member list did not empty")
                time.sleep(0.02)

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_fixture_reserve_requires_opt_in_and_complete_inventory(self):
        import hashlib
        import json
        import tempfile
        from pathlib import Path
        from unittest.mock import Mock
        from tools.ai_forge.governor import live_snapshot
        from tools.ai_forge.governor_managed import ShadowManagedStore
        from tools.ai_forge.governor_windows_fixture import fixture_reserve_server
        parent = windows_identity(os.getpid())
        with tempfile.TemporaryDirectory() as td:
            store = ShadowManagedStore.create_fixture(Path(td) / "fixture.db")
            before = hashlib.sha256(store.path.read_bytes()).hexdigest()
            actual = live_snapshot()
            self.assertFalse(actual.active_jobs_known)
            sample = Mock(return_value=actual)
            for opt_in, reason in ((False, "fixture reserve disabled"), (True, "telemetry unavailable or stale")):
                name = fixture_name()
                with fixture_server(name) as server, fixture_client(name, parent) as client:
                    self.assertTrue(fixture_connected(server))
                    deadline = time.monotonic() + 0.8
                    api = _Api()
                    _write_message(api, client, b'{"method":"fixture_reserve","job_id":"owned","ram_mib":1500,"vram_mib":0,"gpu":false}\n', deadline)
                    fixture_reserve_server(server, parent, store=store, expected_store_id=store.store_id,
                                           sample=sample, allow_fixture_reserve=opt_in)
                    self.assertEqual(json.loads(_read_message(api, client, deadline)), {"decision": "HOLD",
                                     "reason": reason, "authorizes_dispatch": False, "releases_resources": False})
                    self.assertEqual(sample.call_count, int(opt_in))
            self.assertEqual(hashlib.sha256(store.path.read_bytes()).hexdigest(), before)

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_owned_fixture_reservation_survives_client_exit(self):
        import json
        import sqlite3
        import tempfile
        from contextlib import closing
        from pathlib import Path
        from tools.ai_forge.governor import Snapshot
        from tools.ai_forge.governor_managed import ShadowManagedStore
        from tools.ai_forge.governor_windows_fixture import fixture_reserve_server
        parent = windows_identity(os.getpid())
        script = """import sys, time
from tools.ai_forge.governor_jobs import ProcessIdentity
from tools.ai_forge.governor_windows_fixture import fixture_client, _Api, _read_message, _write_message
name, pid, epoch, birth = sys.argv[1:]
with fixture_client(name, ProcessIdentity('windows', int(pid), epoch, birth)) as handle:
    deadline = time.monotonic() + 1
    _write_message(_Api(), handle, b'{"method":"fixture_reserve","job_id":"owned","ram_mib":1500,"vram_mib":0,"gpu":false}\\n', deadline)
    print(_read_message(_Api(), handle, deadline).decode())
"""
        with tempfile.TemporaryDirectory() as td:
            store = ShadowManagedStore.create_fixture(Path(td) / "fixture.db")
            good = lambda: Snapshot(time.time(), 11000, 3000, 3000, 1000, "internal", True)
            name = fixture_name()
            with fixture_server(name) as server:
                child = subprocess.Popen([sys.executable, "-B", "-c", script, name, str(parent.pid), parent.epoch, parent.birth],
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                try:
                    deadline = time.monotonic() + 5
                    while not fixture_connected(server):
                        if child.poll() is not None or time.monotonic() >= deadline:
                            self.fail("fixture client did not connect")
                        time.sleep(0.01)
                    owner = windows_identity(child.pid)
                    fixture_reserve_server(server, owner, store=store, expected_store_id=store.store_id,
                                           sample=good, allow_fixture_reserve=True)
                    output, errors = child.communicate(timeout=5)
                    self.assertEqual(child.returncode, 0, errors.decode(errors="replace"))
                    result = json.loads(output)
                    self.assertEqual(result["decision"], "SHADOW_RESERVED")
                    self.assertIs(result["authorizes_dispatch"], False)
                    self.assertIs(result["releases_resources"], False)
                finally:
                    if child.poll() is None:
                        child.kill()
                    child.communicate(timeout=5)
            self.assertIsNone(windows_identity(owner.pid))
            with closing(sqlite3.connect(store.path)) as db:
                self.assertEqual(db.execute("SELECT owner_pid,owner_birth,ram_mib,state FROM managed_jobs").fetchall(),
                                 [(owner.pid, owner.birth, 1500, "PENDING")])
            restarted = ShadowManagedStore(store.path, expected_store_id=store.store_id)
            self.assertEqual(restarted.reconcile_fixture()[0]["state"], "UNCERTAIN")
            self.assertEqual(restarted.begin_fixture(job_id="other", ram_mib=1500, vram_mib=0,
                                                     gpu=False, sample=good)["decision"], "HOLD")

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_managed_preview_wrong_pin_denied_before_sample(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import Mock
        from tools.ai_forge.governor_managed import ShadowManagedStore
        from tools.ai_forge.governor_windows_fixture import fixture_preview_server
        parent = windows_identity(os.getpid())
        with tempfile.TemporaryDirectory() as td:
            store = ShadowManagedStore.create_fixture(Path(td) / "fixture.db")
            wrong = ShadowManagedStore.create_fixture(Path(td) / "other.db")
            sample = Mock()
            name = fixture_name()
            with fixture_server(name) as server, fixture_client(name, parent) as client:
                self.assertTrue(fixture_connected(server))
                deadline = time.monotonic() + 0.5
                _write_message(_Api(), client, b'{"method":"fixture_preview","ram_mib":100,"vram_mib":0,"gpu":false}\n', deadline)
                with self.assertRaises(PermissionError):
                    fixture_preview_server(server, parent, store=store, expected_store_id=wrong.store_id, sample=sample)
                sample.assert_not_called()
                with self.assertRaises(TimeoutError):
                    _read_message(_Api(), client, time.monotonic() + 0.02)

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_invalid_messages_no_reply(self):
        parent = windows_identity(os.getpid())
        for data in (
            b'{"method":"shadow_reserve"}\n',
            b'{"method":"fixture_status","method":"fixture_status"}\n',
            _REQUEST + b"{}\n",
            _REQUEST[:-1],
            b"\xff",
            b"x" * (_MAX_MESSAGE + 1),
        ):
            with self.subTest(data_length=len(data)):
                name = fixture_name()
                with fixture_server(name) as server, fixture_client(name, parent) as client:
                    self.assertTrue(fixture_connected(server))
                    api = _Api()
                    # Bypass the fixture writer only to exercise the kernel's
                    # actual oversized-message rejection path.
                    raw = ctypes.create_string_buffer(data)
                    count = ctypes.c_uint32()
                    api.check(api.WriteFile(client, raw, len(data), ctypes.byref(count), None))
                    self.assertEqual(count.value, len(data))
                    with self.assertRaises(ValueError):
                        fixture_status_server(server, parent)
                    with self.assertRaises(TimeoutError):
                        _read_message(api, client, time.monotonic() + 0.02)

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_silent_client_deadline_and_peer_reject_before_read(self):
        name = fixture_name()
        parent = windows_identity(os.getpid())
        with fixture_server(name) as server, fixture_client(name, parent):
            self.assertTrue(fixture_connected(server))
            with patch("tools.ai_forge.governor_windows_fixture._read_message") as read:
                with self.assertRaises(PermissionError):
                    fixture_status_server(server, replace(parent, birth="1"))
                read.assert_not_called()
            started = time.monotonic()
            with self.assertRaises(TimeoutError):
                fixture_status_server(server, parent)
            self.assertLess(time.monotonic() - started, 2.0)

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_response_deadline_and_forged_authority(self):
        parent = windows_identity(os.getpid())
        for response in (None, b'{"decision":"WOULD_FIT","authorizes_dispatch":true}\n'):
            name = fixture_name()
            with self.subTest(response=response), fixture_server(name) as server:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    started = time.monotonic()
                    future = pool.submit(fixture_status_client, name, parent)
                    deadline = started + 0.8
                    while not fixture_connected(server):
                        if time.monotonic() >= deadline:
                            self.fail("fixture did not connect")
                        time.sleep(0.005)
                    api = _Api()
                    self.assertEqual(_read_message(api, server, deadline), _REQUEST)
                    if response is not None:
                        _write_message(api, server, response, deadline)
                    with self.assertRaises(TimeoutError if response is None else ValueError):
                        future.result(timeout=2)
                    self.assertLess(time.monotonic() - started, 2.0)


if __name__ == "__main__":
    unittest.main()
