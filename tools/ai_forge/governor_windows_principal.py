"""Read-only Windows service-SID observation; never an authorization decision."""
from __future__ import annotations

import ctypes
import os
import re
from ctypes import wintypes as w

from .governor_jobs import ProcessIdentity, _FileTime

_SERVICE_SID = re.compile(r"S-1-5-80-([0-9]+)-([0-9]+)-([0-9]+)-([0-9]+)-([0-9]+)\Z")
_ENABLED = 0x4
_DENY_ONLY = 0x10
_MAX_TOKEN_BYTES = 1 << 20
_MAX_GROUPS = 4096


class _SidAndAttributes(ctypes.Structure):
    _fields_ = [("sid", ctypes.c_void_p), ("attributes", w.DWORD)]


class _TokenGroups(ctypes.Structure):
    _fields_ = [("count", w.DWORD), ("groups", _SidAndAttributes * 1)]


def _service_sid(sid: object) -> bool:
    if not isinstance(sid, str) or len(sid) > 80:
        return False
    match = _SERVICE_SID.fullmatch(sid)
    if not match:
        return False
    return all(str(int(part)) == part and int(part) <= 0xffffffff for part in match.groups())


def _current_token_groups() -> tuple[tuple[str, int], ...] | None:
    """Observe current process token groups; impersonation or errors are unknown."""
    if os.name != "nt":
        return None
    try:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        ptr = ctypes.c_void_p
        handle_ptr = ctypes.POINTER(w.HANDLE)
        dword_ptr = ctypes.POINTER(w.DWORD)
        kernel.GetCurrentProcess.argtypes = []
        kernel.GetCurrentProcess.restype = w.HANDLE
        kernel.GetCurrentThread.argtypes = []
        kernel.GetCurrentThread.restype = w.HANDLE
        kernel.CloseHandle.argtypes = [w.HANDLE]
        kernel.CloseHandle.restype = w.BOOL
        kernel.LocalFree.argtypes = [ptr]
        kernel.LocalFree.restype = ptr
        advapi.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, handle_ptr]
        advapi.OpenProcessToken.restype = w.BOOL
        advapi.OpenThreadToken.argtypes = [w.HANDLE, w.DWORD, w.BOOL, handle_ptr]
        advapi.OpenThreadToken.restype = w.BOOL
        advapi.GetTokenInformation.argtypes = [w.HANDLE, w.DWORD, ptr, w.DWORD, dword_ptr]
        advapi.GetTokenInformation.restype = w.BOOL
        advapi.IsValidSid.argtypes = [ptr]
        advapi.IsValidSid.restype = w.BOOL
        advapi.ConvertSidToStringSidW.argtypes = [ptr, ctypes.POINTER(ptr)]
        advapi.ConvertSidToStringSidW.restype = w.BOOL

        thread_token = w.HANDLE()
        if advapi.OpenThreadToken(kernel.GetCurrentThread(), 0x8, True, ctypes.byref(thread_token)):
            kernel.CloseHandle(thread_token)
            return None
        if ctypes.get_last_error() != 1008:  # ERROR_NO_TOKEN
            return None

        token = w.HANDLE()
        if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x8, ctypes.byref(token)):
            return None
        try:
            needed = w.DWORD()
            if (advapi.GetTokenInformation(token, 2, None, 0, ctypes.byref(needed))
                    or ctypes.get_last_error() != 122
                    or not _TokenGroups.groups.offset <= needed.value <= _MAX_TOKEN_BYTES):
                return None
            buffer = ctypes.create_string_buffer(needed.value)
            if not advapi.GetTokenInformation(token, 2, buffer, needed.value, ctypes.byref(needed)):
                return None
            base, size = ctypes.addressof(buffer), ctypes.sizeof(buffer)
            count = ctypes.cast(buffer, ctypes.POINTER(w.DWORD))[0]
            offset = _TokenGroups.groups.offset
            if count > _MAX_GROUPS or offset + count * ctypes.sizeof(_SidAndAttributes) > size:
                return None
            entries = (_SidAndAttributes * count).from_buffer(buffer, offset)
            result = []
            for entry in entries:
                sid = entry.sid
                if not sid or not base <= sid <= base + size - 8:
                    return None
                subauthorities = ctypes.c_ubyte.from_address(sid + 1).value
                if subauthorities > 15 or sid + 8 + 4 * subauthorities > base + size:
                    return None
                if not advapi.IsValidSid(sid):
                    return None
                text = ptr()
                if not advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)):
                    return None
                try:
                    value = ctypes.wstring_at(text)
                    if _service_sid(value):
                        result.append((value, int(entry.attributes)))
                finally:
                    kernel.LocalFree(text)
            return tuple(result)
        finally:
            kernel.CloseHandle(token)
    except (AttributeError, OSError, ValueError, OverflowError):
        return None


def observe_service_sid(expected_sid: object) -> dict:
    """Report one token-group observation, not service identity or permission."""
    result = {"status": "UNKNOWN", "authorizes_dispatch": False, "trusted_principal": False}
    if not _service_sid(expected_sid):
        return result
    groups = _current_token_groups()
    if groups is None:
        return result
    matches = [attributes for sid, attributes in groups if sid == expected_sid]
    if len(matches) > 1:
        return result
    if not matches or not matches[0] & _ENABLED or matches[0] & _DENY_ONLY:
        result["status"] = "NOT_OBSERVED"
    else:
        result["status"] = "OBSERVED_UNVERIFIED"
    return result


def _pinned_windows_identity(expected):
    return (type(expected) is ProcessIdentity and expected.platform == "windows"
            and expected.epoch == "windows-filetime-v1"
            and type(expected.pid) is int and 0 < expected.pid <= 0xffffffff
            and type(expected.birth) is str and 0 < len(expected.birth) <= 20
            and expected.birth.isascii() and expected.birth.isdigit()
            and not expected.birth.startswith("0") and int(expected.birth) < 2**64)


class _PrincipalApi:
    """Minimal read-only Windows handle queries; no impersonation or provisioning."""
    def __init__(self):
        if os.name != "nt":
            raise RuntimeError("Windows handle API required")
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        ptr = ctypes.c_void_p
        dword_ptr = ctypes.POINTER(w.DWORD)

        def bind(dll, name, args, restype):
            fn = getattr(dll, name)
            fn.argtypes, fn.restype = args, restype
            setattr(self, name, fn)

        bind(kernel, "OpenProcess", [w.DWORD, w.BOOL, w.DWORD], w.HANDLE)
        bind(kernel, "CloseHandle", [w.HANDLE], w.BOOL)
        bind(kernel, "GetProcessId", [w.HANDLE], w.DWORD)
        bind(kernel, "GetProcessTimes", [w.HANDLE] + [ctypes.POINTER(_FileTime)] * 4, w.BOOL)
        bind(kernel, "WaitForSingleObject", [w.HANDLE, w.DWORD], w.DWORD)
        bind(kernel, "GetNamedPipeClientProcessId", [w.HANDLE, dword_ptr], w.BOOL)
        bind(kernel, "GetNamedPipeServerProcessId", [w.HANDLE, dword_ptr], w.BOOL)
        bind(kernel, "LocalFree", [ptr], ptr)
        bind(advapi, "OpenProcessToken", [w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE)], w.BOOL)
        bind(advapi, "GetTokenInformation", [w.HANDLE, w.DWORD, ptr, w.DWORD, dword_ptr], w.BOOL)
        bind(advapi, "IsValidSid", [ptr], w.BOOL)
        bind(advapi, "ConvertSidToStringSidW", [ptr, ctypes.POINTER(ptr)], w.BOOL)

    def pipe_pid(self, pipe, server_end):
        query = self.GetNamedPipeClientProcessId if server_end else self.GetNamedPipeServerProcessId
        pid = w.DWORD()
        if not query(pipe, ctypes.byref(pid)) or not pid.value:
            raise PermissionError("named-pipe peer unavailable")
        return pid.value

    def open_process(self, pid):
        # PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE only.
        handle = self.OpenProcess(0x1000 | 0x100000, False, pid)
        if not handle:
            raise PermissionError("peer process unavailable")
        return handle

    def identity(self, handle):
        pid = self.GetProcessId(handle)
        times = [_FileTime() for _ in range(4)]
        if (not pid or not self.GetProcessTimes(handle, *(ctypes.byref(t) for t in times))
                or self.WaitForSingleObject(handle, 0) != 258):
            raise PermissionError("peer process identity unavailable")
        birth = (times[0].high << 32) | times[0].low
        if not birth:
            raise PermissionError("peer creation time unavailable")
        return ProcessIdentity("windows", int(pid), "windows-filetime-v1", str(birth))

    def token_user(self, process):
        """Read TokenUser (class 1), never substitute TokenGroups (class 2)."""
        token = w.HANDLE()
        if not self.OpenProcessToken(process, 0x8, ctypes.byref(token)):
            raise PermissionError("peer token unavailable")
        try:
            needed = w.DWORD()
            if (self.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
                    or ctypes.get_last_error() != 122
                    or not ctypes.sizeof(_SidAndAttributes) <= needed.value <= _MAX_TOKEN_BYTES):
                raise PermissionError("peer token user size unavailable")
            capacity = needed.value
            buffer = ctypes.create_string_buffer(capacity)
            if (not self.GetTokenInformation(token, 1, buffer, capacity, ctypes.byref(needed))
                    or not ctypes.sizeof(_SidAndAttributes) <= needed.value <= capacity):
                raise PermissionError("peer token user unavailable")
            # TOKEN_USER contains SID_AND_ATTRIBUTES. Bound the returned SID
            # pointer and sub-authority count before any Windows SID API call.
            user = _SidAndAttributes.from_buffer(buffer)
            sid = user.sid
            base, size = ctypes.addressof(buffer), needed.value
            if not sid or not base <= sid <= base + size - 8:
                raise PermissionError("peer token SID outside buffer")
            count = ctypes.c_ubyte.from_address(sid + 1).value
            if count > 15 or sid + 8 + 4 * count > base + size or not self.IsValidSid(sid):
                raise PermissionError("invalid peer token SID")
            text = ctypes.c_void_p()
            if not self.ConvertSidToStringSidW(sid, ctypes.byref(text)) or not text.value:
                raise PermissionError("peer token SID conversion failed")
            try:
                return ctypes.wstring_at(text)
            finally:
                self.LocalFree(text)
        finally:
            self.CloseHandle(token)


def _handle_principal(api, handle, expected):
    """Bind SID and birth to the same retained process handle, twice."""
    if api.identity(handle) != expected:
        raise PermissionError("peer process identity changed")
    sid = api.token_user(handle)
    if api.identity(handle) != expected or api.token_user(handle) != sid:
        raise PermissionError("peer token or process identity changed")
    if api.identity(handle) != expected:
        raise PermissionError("peer process identity changed")
    return sid


def _pipe_user_sid(handle, expected, server_end):
    if os.name != "nt":
        return None
    api = _PrincipalApi()
    if api.pipe_pid(handle, server_end) != expected.pid:
        raise PermissionError("pipe peer PID mismatch")
    process = api.open_process(expected.pid)
    try:
        sid = _handle_principal(api, process, expected)
        if (api.pipe_pid(handle, server_end) != expected.pid
                or api.identity(process) != expected):
            raise PermissionError("pipe peer changed during observation")
        return sid
    finally:
        api.CloseHandle(process)


def observe_service_peer(handle, expected_sid, expected_identity, *, server_end=False):
    """Observe an exact virtual-account TokenUser SID on a pinned pipe peer.

    The caller must independently retain the peer's PID/creation pin and own
    the connected pipe handle throughout. This does not prove SCM assignment,
    effective impersonation identity, dedicated service isolation, or authority.
    No account, service, pipe, or token is created or modified here.
    """
    result = {"status": "UNKNOWN", "trusted_principal": False,
              "dedicated_service_verified": False, "authorizes_dispatch": False}
    if (type(handle) is not int or not 0 < handle < ctypes.c_void_p(-1).value
            or type(server_end) is not bool or not _service_sid(expected_sid)
            or expected_sid == "S-1-5-80-0-0-0-0-0" or not _pinned_windows_identity(expected_identity)):
        return result
    try:
        sid = _pipe_user_sid(handle, expected_identity, server_end)
        if sid is not None:
            result["status"] = "OBSERVED_UNVERIFIED" if sid == expected_sid else "NOT_OBSERVED"
    except (AttributeError, OSError, ValueError, OverflowError, RuntimeError):
        pass
    return result
