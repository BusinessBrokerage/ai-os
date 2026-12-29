"""Read-only Windows service-SID observation; never an authorization decision."""
from __future__ import annotations

import ctypes
import os
import re
from ctypes import wintypes as w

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
