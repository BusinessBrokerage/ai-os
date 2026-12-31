"""Windows-only named-pipe fixture; read-only advisory exchanges, never dispatch."""
from __future__ import annotations

import ctypes
import json
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path
from contextlib import contextmanager
from ctypes import wintypes as w

from .governor import RAM_CAP_MIB, VRAM_CAPS_MIB, _number
from .governor_ipc import _object_no_duplicates
from .governor_jobs import ProcessIdentity, windows_identity
from .governor_managed import ShadowManagedStore

_PREFIX = r"\\.\pipe\aios-governor-fixture-"
_INVALID = ctypes.c_void_p(-1).value
_MAX_MESSAGE = 256
_EXCHANGE_SECONDS = 1.0
_REQUEST = b'{"method":"fixture_status"}\n'
_RESPONSE = (b'{"decision":"HOLD","reason":"fixture-only",'
             b'"authorizes_dispatch":false,"releases_resources":false}\n')


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [("length", w.DWORD), ("descriptor", ctypes.c_void_p),
                ("inherit", w.BOOL)]


class _Api:
    def __init__(self):
        if os.name != "nt":
            raise RuntimeError("Windows fixture only")
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)

        def bind(dll, name, args, result):
            func = getattr(dll, name)
            func.argtypes, func.restype = args, result
            setattr(self, name, func)

        ptr = ctypes.c_void_p
        dword_ptr = ctypes.POINTER(w.DWORD)
        handle_ptr = ctypes.POINTER(w.HANDLE)
        bind(kernel, "CloseHandle", [w.HANDLE], w.BOOL)
        bind(kernel, "CreateDirectoryW", [w.LPCWSTR, ctypes.POINTER(_SecurityAttributes)], w.BOOL)
        bind(kernel, "CreateJobObjectW", [ptr, w.LPCWSTR], w.HANDLE)
        bind(kernel, "AssignProcessToJobObject", [w.HANDLE, w.HANDLE], w.BOOL)
        bind(kernel, "QueryInformationJobObject", [w.HANDLE, ctypes.c_int, ptr, w.DWORD, dword_ptr], w.BOOL)
        bind(kernel, "LocalFree", [ptr], ptr)
        bind(kernel, "GetCurrentProcess", [], w.HANDLE)
        bind(kernel, "GetCurrentThread", [], w.HANDLE)
        bind(kernel, "OpenProcess", [w.DWORD, w.BOOL, w.DWORD], w.HANDLE)
        bind(advapi, "OpenProcessToken", [w.HANDLE, w.DWORD, handle_ptr], w.BOOL)
        bind(advapi, "OpenThreadToken", [w.HANDLE, w.DWORD, w.BOOL, handle_ptr], w.BOOL)
        bind(advapi, "ImpersonateNamedPipeClient", [w.HANDLE], w.BOOL)
        bind(advapi, "RevertToSelf", [], w.BOOL)
        bind(advapi, "GetTokenInformation", [w.HANDLE, w.DWORD, ptr, w.DWORD, dword_ptr], w.BOOL)
        bind(advapi, "IsValidSid", [ptr], w.BOOL)
        bind(advapi, "ConvertSidToStringSidW", [ptr, ctypes.POINTER(ptr)], w.BOOL)
        bind(advapi, "ConvertStringSecurityDescriptorToSecurityDescriptorW",
             [w.LPCWSTR, w.DWORD, ctypes.POINTER(ptr), dword_ptr], w.BOOL)
        bind(advapi, "GetSecurityInfo",
             [w.HANDLE, w.DWORD, w.DWORD, ptr, ptr, ptr, ptr, ctypes.POINTER(ptr)], w.DWORD)
        bind(advapi, "ConvertSecurityDescriptorToStringSecurityDescriptorW",
             [ptr, w.DWORD, w.DWORD, ctypes.POINTER(ptr), dword_ptr], w.BOOL)
        bind(kernel, "GetHandleInformation", [w.HANDLE, dword_ptr], w.BOOL)
        bind(kernel, "CreateNamedPipeW", [w.LPCWSTR, w.DWORD, w.DWORD, w.DWORD,
                                        w.DWORD, w.DWORD, w.DWORD,
                                        ctypes.POINTER(_SecurityAttributes)], w.HANDLE)
        bind(kernel, "CreateFileW", [w.LPCWSTR, w.DWORD, w.DWORD, ptr, w.DWORD,
                                   w.DWORD, w.HANDLE], w.HANDLE)
        bind(kernel, "ConnectNamedPipe", [w.HANDLE, ptr], w.BOOL)
        bind(kernel, "SetNamedPipeHandleState", [w.HANDLE, dword_ptr, ptr, ptr], w.BOOL)
        bind(kernel, "GetNamedPipeHandleStateW",
             [w.HANDLE, dword_ptr, ptr, ptr, ptr, ptr, w.DWORD], w.BOOL)
        bind(kernel, "ReadFile", [w.HANDLE, ptr, w.DWORD, dword_ptr, ptr], w.BOOL)
        bind(kernel, "WriteFile", [w.HANDLE, ptr, w.DWORD, dword_ptr, ptr], w.BOOL)
        bind(kernel, "GetNamedPipeClientProcessId", [w.HANDLE, dword_ptr], w.BOOL)
        bind(kernel, "GetNamedPipeServerProcessId", [w.HANDLE, dword_ptr], w.BOOL)

    @staticmethod
    def check(ok):
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())

    def user_sid(self, process=None):
        token = w.HANDLE()
        handle = self.GetCurrentProcess() if process is None else process
        self.check(self.OpenProcessToken(handle, 0x0008, ctypes.byref(token)))
        try:
            return self.token_user_sid(token)
        finally:
            self.CloseHandle(token)

    def token_user_sid(self, token):
        """TokenUser of an already retained query-only token handle."""
        class SidAndAttributes(ctypes.Structure):
            _fields_ = [("sid", ctypes.c_void_p), ("attributes", w.DWORD)]

        needed = w.DWORD()
        header = ctypes.sizeof(SidAndAttributes)
        ok = self.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
        if ok or ctypes.get_last_error() != 122 or not header + 8 <= needed.value <= 65536:
            raise PermissionError("could not size TokenUser")
        capacity = needed.value
        buffer = ctypes.create_string_buffer(capacity)
        self.check(self.GetTokenInformation(token, 1, buffer, capacity, ctypes.byref(needed)))
        size = needed.value
        if not header + 8 <= size <= capacity:
            raise PermissionError("invalid TokenUser size")
        base = ctypes.addressof(buffer)
        sid = SidAndAttributes.from_buffer(buffer).sid
        # Dereference only after proving the whole SID header lives inside the
        # returned TokenUser buffer, then bound its variable subauthority array.
        if not sid or not base + header <= sid or sid + 8 > base + size:
            raise PermissionError("invalid TokenUser SID pointer")
        subauthorities = ctypes.c_ubyte.from_address(sid + 1).value
        if subauthorities > 15 or sid + 8 + 4 * subauthorities > base + size:
            raise PermissionError("invalid TokenUser SID length")
        if not self.IsValidSid(sid):
            raise PermissionError("invalid TokenUser SID")
        text = ctypes.c_void_p()
        self.check(self.ConvertSidToStringSidW(sid, ctypes.byref(text)))
        try:
            value = ctypes.wstring_at(text)
            if len(value) > 184 or not re.fullmatch(r"S-1-(?:[0-9]+-)*[0-9]+", value):
                raise PermissionError("invalid user SID")
            return value
        finally:
            self.LocalFree(text)



def _canonical_dacl(api, sddl: str) -> str:
    """Round-trip an exact DACL SDDL through Windows for canonical SID encoding."""
    descriptor = ctypes.c_void_p()
    api.check(api.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, ctypes.byref(descriptor), None))
    try:
        text = ctypes.c_void_p()
        api.check(api.ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor, 1, 4, ctypes.byref(text), None))
        try:
            return ctypes.wstring_at(text)
        finally:
            api.LocalFree(text)
    finally:
        api.LocalFree(descriptor)


def fixture_private(handle) -> bool:
    """Read back kernel DACL and inheritance flag; do not expose the SID."""
    api = _Api()
    flags = w.DWORD()
    api.check(api.GetHandleInformation(handle, ctypes.byref(flags)))
    descriptor = ctypes.c_void_p()
    error = api.GetSecurityInfo(handle, 6, 4, None, None, None, None, ctypes.byref(descriptor))
    if error:
        raise ctypes.WinError(error)
    try:
        text = ctypes.c_void_p()
        api.check(api.ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor, 1, 4, ctypes.byref(text), None))
        try:
            actual = ctypes.wstring_at(text)
            sid = api.user_sid()
            allowed = {
                _canonical_dacl(api, "D:P(A;;" + rights + ";;;" + sid + ")")
                for rights in ("GA", "FA", "0x1f01ff")
            }
            return not flags.value & 1 and actual in allowed
        finally:
            api.LocalFree(text)
    finally:
        api.LocalFree(descriptor)


def create_private_fixture_store(parent: Path) -> ShadowManagedStore:
    """Fresh disposable directory with a protected, inheritable user-only ACL.

    The caller owns cleanup. Same-user processes remain in the trust boundary.
    """
    api = _Api()
    directory = parent / ("governor-" + uuid.uuid4().hex)
    sid = api.user_sid()
    descriptor = ctypes.c_void_p()
    api.check(api.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        f"O:{sid}D:P(A;OICI;FA;;;{sid})", 1, ctypes.byref(descriptor), None))
    try:
        attrs = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
        api.check(api.CreateDirectoryW(str(directory), ctypes.byref(attrs)))
    finally:
        api.LocalFree(descriptor)
    return ShadowManagedStore.create_fixture(directory / "managed.sqlite")


def fixture_name() -> str:
    return _PREFIX + uuid.uuid4().hex


def _validate_name(name):
    if not isinstance(name, str) or not re.fullmatch(re.escape(_PREFIX) + r"[0-9a-f]{32}", name):
        raise ValueError("not a disposable fixture pipe name")


@contextmanager
def fixture_server(name: str):
    """One local-only, non-inheritable instance restricted to this user SID.

    PIPE_NOWAIT is used only for the fixture's bounded polling, never as
    production asynchronous I/O. The sole protocol reply is HOLD.
    """
    _validate_name(name)
    api = _Api()
    descriptor = ctypes.c_void_p()
    api.check(api.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        "D:P(A;;GA;;;" + api.user_sid() + ")", 1, ctypes.byref(descriptor), None))
    attrs = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
    try:
        # PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
        # PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_NOWAIT |
        # PIPE_REJECT_REMOTE_CLIENTS; one instance only.
        handle = api.CreateNamedPipeW(name, 0x00080003, 0x0000000f, 1, 4096, 4096, 0,
                                      ctypes.byref(attrs))
        if handle == _INVALID:
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        api.LocalFree(descriptor)
    try:
        if not fixture_private(handle):
            raise PermissionError('fixture DACL or inheritance mismatch')
        yield handle
    finally:
        api.CloseHandle(handle)


def fixture_connected(handle) -> bool:
    """Poll without hanging; no client connected is not success."""
    api = _Api()
    if api.ConnectNamedPipe(handle, None):
        return True
    error = ctypes.get_last_error()
    if error == 535:  # ERROR_PIPE_CONNECTED
        return True
    if error == 536:  # ERROR_PIPE_LISTENING
        return False
    raise ctypes.WinError(error)


def fixture_peer(handle, expected: ProcessIdentity, *, server_end: bool) -> ProcessIdentity:
    """Compare kernel-reported peer PID and observed creation time to pinned fixture peer.

    A same-user process is NOT automatically trusted. This check is an
    observation and not a production ownership or boot-identity assertion.
    """
    if not isinstance(expected, ProcessIdentity) or expected.platform != "windows":
        raise PermissionError("missing pinned fixture process identity")
    api = _Api()
    query = api.GetNamedPipeClientProcessId if server_end else api.GetNamedPipeServerProcessId
    pid = w.DWORD()
    api.check(query(handle, ctypes.byref(pid)))
    first = windows_identity(pid.value)
    api.check(query(handle, ctypes.byref(pid)))
    second = windows_identity(pid.value)
    if first is None or first != expected or second != expected or pid.value != expected.pid:
        raise PermissionError("fixture peer identity mismatch")
    return second


@contextmanager
def fixture_client(name: str, expected_server: ProcessIdentity):
    _validate_name(name)
    api = _Api()
    # Individual data/attribute/synchronize rights, no GENERIC_WRITE /
    # FILE_CREATE_PIPE_INSTANCE. SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION.
    handle = api.CreateFileW(name, 0x00100183, 0, None, 3, 0x00110000, None)
    if handle == _INVALID:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fixture_peer(handle, expected_server, server_end=False)
        mode = w.DWORD(3)  # PIPE_READMODE_MESSAGE | PIPE_NOWAIT
        api.check(api.SetNamedPipeHandleState(handle, ctypes.byref(mode), None, None))
        _require_message_nowait(api, handle)
        yield handle
    finally:
        api.CloseHandle(handle)


def _require_message_nowait(api, handle):
    mode = w.DWORD()
    api.check(api.GetNamedPipeHandleStateW(handle, ctypes.byref(mode), None, None, None, None, 0))
    if mode.value & 3 != 3:
        raise PermissionError("fixture requires nonblocking message handles")


def _check_deadline(deadline):
    if time.monotonic() >= deadline:
        raise TimeoutError("fixture exchange deadline expired")


def _poll(deadline):
    _check_deadline(deadline)
    time.sleep(min(0.005, max(0.0, deadline - time.monotonic())))


def _read_message(api, handle, deadline):
    _require_message_nowait(api, handle)
    buffer = ctypes.create_string_buffer(_MAX_MESSAGE)
    while True:
        _check_deadline(deadline)
        size = w.DWORD()
        ok = api.ReadFile(handle, buffer, _MAX_MESSAGE, ctypes.byref(size), None)
        error = ctypes.get_last_error()
        _check_deadline(deadline)
        if ok:
            if not 0 < size.value <= _MAX_MESSAGE:
                raise ValueError("empty or invalid fixture message")
            return buffer.raw[:size.value]
        if error == 234:  # ERROR_MORE_DATA: never assemble a partial message.
            raise ValueError("oversized fixture message")
        if error != 232:  # ERROR_NO_DATA (nonblocking pipe)
            raise ctypes.WinError(error)
        _poll(deadline)


def _write_message(api, handle, data, deadline):
    if type(data) is not bytes or not 0 < len(data) <= _MAX_MESSAGE:
        raise ValueError("invalid fixture message size")
    _require_message_nowait(api, handle)
    buffer = ctypes.create_string_buffer(data)
    while True:
        _check_deadline(deadline)
        size = w.DWORD()
        ok = api.WriteFile(handle, buffer, len(data), ctypes.byref(size), None)
        error = ctypes.get_last_error()
        _check_deadline(deadline)
        if not ok:
            raise ctypes.WinError(error)
        if size.value == len(data):
            return
        if size.value:
            raise ValueError("partial fixture message write")
        _poll(deadline)


def fixture_status_server(handle, expected_client: ProcessIdentity) -> None:
    """Serve exactly one fixed status request; caller closes the fixture handle."""
    deadline = time.monotonic() + _EXCHANGE_SECONDS
    api = _Api()
    fixture_peer(handle, expected_client, server_end=True)
    if _read_message(api, handle, deadline) != _REQUEST:
        raise ValueError("unrecognized fixture request")
    fixture_peer(handle, expected_client, server_end=True)
    _write_message(api, handle, _RESPONSE, deadline)


def fixture_status_client(name: str, expected_server: ProcessIdentity) -> dict:
    """The only recognized result is HOLD; missing/late/invalid replies raise."""
    deadline = time.monotonic() + _EXCHANGE_SECONDS
    with fixture_client(name, expected_server) as handle:
        api = _Api()
        _write_message(api, handle, _REQUEST, deadline)
        if _read_message(api, handle, deadline) != _RESPONSE:
            raise ValueError("unrecognized fixture response")
        fixture_peer(handle, expected_server, server_end=False)
        _check_deadline(deadline)
        return {"decision": "HOLD", "reason": "fixture-only",
                "authorizes_dispatch": False, "releases_resources": False}


_PREVIEW_FIELDS = {"method", "ram_mib", "vram_mib", "gpu"}
_PREVIEW_RESULT_FIELDS = {"mode", "decision", "reason", "authorizes_dispatch", "releases_resources"}


def _preview_json(raw: bytes) -> dict:
    if not raw.endswith(b"\n") or raw.count(b"\n") != 1:
        raise ValueError("invalid fixture preview frame")
    value = json.loads(raw[:-1].decode("utf-8"), object_pairs_hook=_object_no_duplicates)
    if type(value) is not dict:
        raise ValueError("invalid fixture preview object")
    return value


def _preview_requirements(request: dict) -> None:
    if (set(request) != _PREVIEW_FIELDS or request["method"] != "fixture_preview"
            or not _number(request["ram_mib"]) or not _number(request["vram_mib"])
            or request["ram_mib"] > RAM_CAP_MIB or request["vram_mib"] > VRAM_CAPS_MIB["internal"]
            or type(request["gpu"]) is not bool or (not request["gpu"] and request["vram_mib"])):
        raise ValueError("invalid fixture preview requirements")


def _preview_result(result: dict) -> None:
    if (set(result) != _PREVIEW_RESULT_FIELDS or result["mode"] != "shadow_preview"
            or result["authorizes_dispatch"] is not False or result["releases_resources"] is not False
            or (result["decision"], result["reason"]) not in (
                ("WOULD_FIT", ""), ("HOLD", "telemetry unavailable or stale"),
                ("HOLD", "unresolved job"),
                ("HOLD", "insufficient budget or GPU slot"))):
        raise ValueError("unrecognized fixture preview result")


def _preview_frame(message: dict) -> bytes:
    return json.dumps(message, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n"


def _require_store_pin(store: ShadowManagedStore, expected_store_id: str) -> None:
    if (type(expected_store_id) is not str or not re.fullmatch(r"[0-9a-f]{32}", expected_store_id)
            or expected_store_id != store.store_id):
        raise PermissionError("fixture store pin mismatch")


def fixture_preview_server(handle, expected_client: ProcessIdentity, *, store: ShadowManagedStore,
                           expected_store_id: str, sample) -> None:
    """Use a controller-pinned fixture store; never reserve or authorize."""
    deadline = time.monotonic() + _EXCHANGE_SECONDS
    api = _Api()
    fixture_peer(handle, expected_client, server_end=True)
    _require_store_pin(store, expected_store_id)
    request = _preview_json(_read_message(api, handle, deadline))
    _preview_requirements(request)
    fixture_peer(handle, expected_client, server_end=True)
    result = store.preview_fixture(ram_mib=request["ram_mib"], vram_mib=request["vram_mib"],
                                   gpu=request["gpu"], sample=sample)
    _preview_result(result)
    fixture_peer(handle, expected_client, server_end=True)
    _write_message(api, handle, _preview_frame(result), deadline)


def fixture_preview_client(name: str, expected_server: ProcessIdentity, *, ram_mib: float,
                           vram_mib: float, gpu: bool) -> dict:
    """One read-only request; reject missing, late or authority-bearing replies."""
    deadline = time.monotonic() + _EXCHANGE_SECONDS
    request = dict(method="fixture_preview", ram_mib=ram_mib, vram_mib=vram_mib, gpu=gpu)
    _preview_requirements(request)
    with fixture_client(name, expected_server) as handle:
        api = _Api()
        _write_message(api, handle, _preview_frame(request), deadline)
        result = _preview_json(_read_message(api, handle, deadline))
        _preview_result(result)
        fixture_peer(handle, expected_server, server_end=False)
        _check_deadline(deadline)
        return result



def fixture_reserve_server(handle, expected_client: ProcessIdentity, *, store: ShadowManagedStore,
                           expected_store_id: str, sample, allow_fixture_reserve: bool = False) -> None:
    """Explicitly enabled disposable fixture only, not a workload admission API."""
    deadline = time.monotonic() + _EXCHANGE_SECONDS
    api = _Api()

    def verify_owner() -> ProcessIdentity:
        _check_deadline(deadline)
        return fixture_peer(handle, expected_client, server_end=True)

    owner = verify_owner()
    _require_store_pin(store, expected_store_id)
    request = _preview_json(_read_message(api, handle, deadline))
    if (set(request) != _PREVIEW_FIELDS | {"job_id"} or request["method"] != "fixture_reserve"
            or not isinstance(request["job_id"], str)
            or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,100}", request["job_id"])):
        raise ValueError("invalid fixture reservation request")
    _preview_requirements(dict(method="fixture_preview", ram_mib=request["ram_mib"],
                               vram_mib=request["vram_mib"], gpu=request["gpu"]))
    if allow_fixture_reserve is not True:
        result = {"decision": "HOLD", "reason": "fixture reserve disabled",
                  "authorizes_dispatch": False, "releases_resources": False}
    else:
        result = store.begin_fixture(job_id=request["job_id"], ram_mib=request["ram_mib"],
                                     vram_mib=request["vram_mib"], gpu=request["gpu"], sample=sample,
                                     owner=owner, verify_owner=verify_owner)
    if result.get("authorizes_dispatch") is not False or result.get("releases_resources", False) is not False:
        raise ValueError("fixture reservation cannot authorize or release resources")
    result["releases_resources"] = False
    verify_owner()
    _write_message(api, handle, _preview_frame(result), deadline)



def _job_pids(api: _Api, handle, max_members: int) -> tuple[int, ...] | None:
    class ProcessList(ctypes.Structure):
        _fields_ = [("assigned", w.DWORD), ("listed", w.DWORD),
                    ("pids", ctypes.c_size_t * max_members)]

    info, returned = ProcessList(), w.DWORD()
    # JobObjectBasicProcessIdList = 3. No truncation or partial structure is success.
    if not api.QueryInformationJobObject(handle, 3, ctypes.byref(info), ctypes.sizeof(info), ctypes.byref(returned)):
        return None
    if info.assigned != info.listed or info.listed > max_members:
        return None
    if returned.value < ProcessList.pids.offset + info.listed * ctypes.sizeof(ctypes.c_size_t):
        return None
    pids = tuple(sorted(info.pids[:info.listed]))
    if len(set(pids)) != len(pids) or any(pid <= 0 or pid > 0xffffffff for pid in pids):
        return None
    return pids


def fixture_job_members(handle, *, max_members: int = 16) -> tuple[ProcessIdentity, ...] | None:
    """Bounded repeat observation of just this job; NOT a host job inventory."""
    if type(max_members) is not int or not 1 <= max_members <= 64:
        raise ValueError("invalid fixture member bound")
    api = _Api()
    pids = _job_pids(api, handle, max_members)
    if pids is None:
        return None
    first = tuple(windows_identity(pid) for pid in pids)
    if any(member is None for member in first) or _job_pids(api, handle, max_members) != pids:
        return None
    if first != tuple(windows_identity(pid) for pid in pids) or _job_pids(api, handle, max_members) != pids:
        return None
    return first


@contextmanager
def fixture_job_tree():
    """Own one unnamed job and fixed disposable Python process tree, never arbitrary PIDs."""
    child = None
    try:
        # The child blocks on stdin before starting its one grandchild. Only
        # after assignment and verification can the test send the first byte.
        script = """import subprocess, sys
if sys.stdin.buffer.read(1) == b'g':
    grandchild = subprocess.Popen([sys.executable, '-I', '-B', '-c', 'import sys; sys.stdin.buffer.read(1)'], stdin=subprocess.PIPE, creationflags=subprocess.DETACHED_PROCESS)
    try:
        sys.stdin.buffer.read(1)
        grandchild.communicate(input=b'q', timeout=5)
        assert grandchild.returncode == 0
    finally:
        if grandchild.poll() is None:
            grandchild.kill()
            grandchild.wait(timeout=5)
"""
        # Detach the console, not the Job Object. CREATE_NO_WINDOW can
        # create a transient conhost.exe within the fixture job. Both
        # Python processes use explicit pipes and never allocate a console.
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", script], stdin=subprocess.PIPE,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                 creationflags=subprocess.DETACHED_PROCESS)
        # Assignment and strict membership checks happen before the child is
        # released. The job context requests termination of remaining members.
        with disposable_job_tree(child) as job:
            try:
                yield job, child
            finally:
                if child.poll() is None:
                    try:
                        child.communicate(input=b"q", timeout=5)
                    except subprocess.TimeoutExpired:
                        pass  # The job context reaps the owned tree.
    finally:
        if child is not None:
            try:
                try:
                    if child.poll() is None:
                        child.kill()  # Setup failure may precede job assignment.
                finally:
                    child.wait(timeout=5)
            finally:
                try:
                    if child.stderr is not None:
                        child.stderr.close()
                finally:
                    if child.stdin is not None:
                        child.stdin.close()


@contextmanager
def disposable_job_tree(child, *, commit_limit_mib=None):
    """Contain a blocked owned child; optionally enforce a bounded commit cap.

    This is job committed memory, not total physical host usage or GPU memory.
    It does not isolate filesystem or network access.
    """
    if commit_limit_mib is not None and (type(commit_limit_mib) is not int
                                        or not 1 <= commit_limit_mib <= 512):
        raise ValueError("invalid disposable job commit limit")
    api = _Api()
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    set_info = kernel.SetInformationJobObject
    set_info.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD]
    set_info.restype = w.BOOL
    terminate = kernel.TerminateJobObject
    terminate.argtypes = [w.HANDLE, w.UINT]
    terminate.restype = w.BOOL

    class BasicLimit(ctypes.Structure):
        _fields_ = [("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64),
                    ("flags", w.DWORD), ("min_ws", ctypes.c_size_t),
                    ("max_ws", ctypes.c_size_t), ("active_limit", w.DWORD),
                    ("affinity", ctypes.c_size_t), ("priority", w.DWORD),
                    ("scheduling", w.DWORD)]

    class ExtendedLimit(ctypes.Structure):
        _fields_ = [("basic", BasicLimit), ("io", ctypes.c_uint64 * 6),
                    ("process_memory", ctypes.c_size_t), ("job_memory", ctypes.c_size_t),
                    ("peak_process_memory", ctypes.c_size_t),
                    ("peak_job_memory", ctypes.c_size_t)]

    handle = api.CreateJobObjectW(None, None)
    api.check(handle)
    assigned = False
    try:
        flags = w.DWORD()
        api.check(api.GetHandleInformation(handle, ctypes.byref(flags)))
        if flags.value & 1 or fixture_job_members(handle) != ():
            raise PermissionError("job handle not empty and private")
        limits = ExtendedLimit()
        limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if commit_limit_mib is not None:
            limits.basic.flags |= 0x200  # JOB_OBJECT_LIMIT_JOB_MEMORY
            limits.job_memory = commit_limit_mib * 1024 * 1024
        api.check(set_info(handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)))
        observed, returned = ExtendedLimit(), w.DWORD()
        api.check(api.QueryInformationJobObject(handle, 9, ctypes.byref(observed),
                                                ctypes.sizeof(observed), ctypes.byref(returned)))
        if (returned.value != ctypes.sizeof(observed) or observed.basic.flags != limits.basic.flags
                or observed.job_memory != limits.job_memory):
            raise PermissionError("disposable job limits unverified")
        api.check(api.AssignProcessToJobObject(handle, int(child._handle)))
        assigned = True
        owner = windows_identity(child.pid)
        if owner is None or fixture_job_members(handle) != (owner,):
            raise PermissionError("disposable tree membership unverified")
        yield handle
    finally:
        try:
            if assigned:
                pids = _job_pids(api, handle, 64)
                if pids != ():
                    # Windows can remove a terminating process from the job list
                    # before its process handle is signaled. Track the observed
                    # identities as well; never act on an identity after exit.
                    members = tuple(identity for pid in (pids or ())
                                    if (identity := windows_identity(pid)) is not None)
                    api.check(terminate(handle, 1))
                    deadline = time.monotonic() + 5
                    while (_job_pids(api, handle, 64) != ()
                           or any(windows_identity(m.pid) == m for m in members)):
                        if time.monotonic() >= deadline:
                            raise PermissionError("disposable tree reaping unconfirmed")
                        time.sleep(0.02)
                    if pids is None:
                        raise PermissionError("pre-termination tree inventory unavailable")
        finally:
            api.CloseHandle(handle)


# This observer is used only by the explicit disposable child entrypoint below.
# Tests inject a non-terminating fake fatal handler; no imported function exits
# the caller process. Neither a SID match nor an identification token grants
# principal authority, reservation access, or dispatch.
def _thread_token_absent(api) -> bool:
    token = w.HANDLE()
    if api.OpenThreadToken(api.GetCurrentThread(), 0x0008, True, ctypes.byref(token)):
        api.check(api.CloseHandle(token))
        return False
    return ctypes.get_last_error() == 1008  # ERROR_NO_TOKEN, not access denied


def _observe_effective_sid(api, handle, expected_sid, fatal):
    """Observe an identification-only client token and revert before any reply."""
    def uncertain():
        fatal(92)
        raise RuntimeError("fatal termination returned")

    if not _thread_token_absent(api):
        raise PermissionError("initial thread identity unavailable")
    if not api.ImpersonateNamedPipeClient(handle):
        error = ctypes.get_last_error()
        try:
            absent = _thread_token_absent(api)
        except BaseException:
            uncertain()
        if not absent:
            uncertain()
        raise ctypes.WinError(error)
    token = w.HANDLE()
    try:
        # OpenAsSelf is needed for SecurityIdentification query access.
        api.check(api.OpenThreadToken(api.GetCurrentThread(), 0x0008, True,
                                      ctypes.byref(token)))
        try:
            level, size = w.DWORD(), w.DWORD()
            api.check(api.GetTokenInformation(token, 9, ctypes.byref(level),
                                              ctypes.sizeof(level), ctypes.byref(size)))
            if size.value != ctypes.sizeof(level) or level.value != 1:
                raise PermissionError("fixture requires SecurityIdentification")
            sid_matches = api.token_user_sid(token) == expected_sid
        finally:
            api.check(api.CloseHandle(token))
    finally:
        # No callbacks, filesystem access, logging or pipe reply while impersonated.
        # The dedicated CLI child supplies os._exit; uncertain reversion cannot
        # reach Python cleanup or leave a reusable process with this identity.
        try:
            reverted = api.RevertToSelf() and _thread_token_absent(api)
        except BaseException:
            uncertain()
        if not reverted:
            uncertain()
    if not sid_matches:
        raise PermissionError("effective client SID mismatch")
    return {"scope": "same_user_identification_fixture", "effective_sid_matched": True,
            "identification_only": True, "thread_token_reverted": True,
            "trusted_principal": False, "decision": "HOLD",
            "authorizes_dispatch": False, "releases_resources": False}


def _effective_sid_child_entry(argv):
    # Never allow imported/main test process execution of the fatal-capable path.
    if __name__ != "__main__" or len(argv) != 4:
        raise PermissionError("dedicated disposable server invocation required")
    name, pid, epoch, birth = argv
    _validate_name(name)
    if not pid.isascii() or not pid.isdigit():
        raise ValueError("invalid controller PID")
    expected = ProcessIdentity("windows", int(pid), epoch, birth)
    if (expected.pid == os.getpid() or os.getppid() != expected.pid
            or windows_identity(expected.pid) != expected):
        raise PermissionError("unverified disposable server controller")
    # Controller releases this fixed startup gate only after assigning the child
    # to its non-inheritable disposable Windows Job Object.
    if sys.stdin.buffer.read(1) != b"G":
        raise PermissionError("disposable server startup gate missing")
    api = _Api()
    sid = api.user_sid()
    with fixture_server(name) as handle:
        deadline = time.monotonic() + 5.0
        while not fixture_connected(handle):
            _poll(deadline)
        deadline = time.monotonic() + _EXCHANGE_SECONDS
        fixture_peer(handle, expected, server_end=True)
        if _read_message(api, handle, deadline) != _REQUEST:
            raise ValueError("unrecognized fixture request")
        fixture_peer(handle, expected, server_end=True)
        result = _observe_effective_sid(api, handle, sid, os._exit)
        fixture_peer(handle, expected, server_end=True)
        _write_message(api, handle, _RESPONSE, deadline)
        # Keep the exact server alive through the controller's post-reply peer
        # check; the controller owns the only acknowledgment and bounded reap.
        if sys.stdin.buffer.read(1) != b"A":
            raise PermissionError("fixture controller acknowledgment missing")
    print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    if len(sys.argv) != 6 or sys.argv[1] != "--effective-sid-child":
        raise SystemExit(2)
    _effective_sid_child_entry(sys.argv[2:])
