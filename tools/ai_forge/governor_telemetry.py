"""Read-only, non-authoritative host observations for the shadow governor."""
from __future__ import annotations

import ctypes
import os
import re
import sys
from ctypes import wintypes
from pathlib import Path

_CARD = re.compile(r"^card[0-9]+$")
_CONNECTOR = re.compile(r"^(card[0-9]+)-(eDP|LVDS|DSI|DP|HDMI-A|HDMI-B|DVI-I|DVI-D|DVI-A|VGA)-[0-9]+(?:-[0-9]+)*$", re.I)
_JOB_NAMES = frozenset({"opencode", "cline", "cargo", "rustc", "qemu-system-x86",
                        "qemu-system-x86_64", "llama-server", "lms", "lm studio",
                        "python", "python3", "node"})


def linux_display(drm: Path = Path("/sys/class/drm")) -> str | None:
    """Conservative scan; any connected external connector uses the lower cap.

    An internal result requires visible NVIDIA connectors and two consistent
    reads. This is advisory, not proof against concurrent display hotplug.
    """
    def scan():
        with os.scandir(drm) as entries:
            names = {entry.name for entry in entries}
        cards = {name for name in names if _CARD.fullmatch(name)}
        connectors = {name for name in names if name.startswith("card") and "-" in name}
        if not cards or not connectors:
            raise ValueError("no DRM card/connectors")
        vendors = {card: (drm / card / "device" / "vendor").read_text(encoding="ascii").strip().lower()
                   for card in cards}
        if any(not re.fullmatch(r"0x[0-9a-f]{4}", value) for value in vendors.values()):
            raise ValueError("invalid DRM vendor")
        statuses = {}
        for name in connectors:
            match = _CONNECTOR.fullmatch(name)
            if not match or match[1] not in cards:
                raise ValueError("unknown connector")
            value = (drm / name / "status").read_text(encoding="ascii").strip()
            if value not in ("connected", "disconnected"):
                raise ValueError("unknown connector state")
            statuses[name] = value
        nvidia = {card for card, vendor in vendors.items() if vendor == "0x10de"}
        if len(nvidia) != 1 or not any(name.split("-", 1)[0] in nvidia for name in connectors):
            raise ValueError("NVIDIA topology unavailable")
        return vendors, statuses

    try:
        first = scan()
        if scan() != first:
            return None
        for name, state in first[1].items():
            kind = _CONNECTOR.fullmatch(name)[2].lower()
            if state == "connected" and kind not in ("edp", "lvds", "dsi"):
                return "external"
        return "internal"
    except (OSError, UnicodeError, ValueError):
        return None


def _interesting(name: str) -> bool:
    name = name.lower().removesuffix(".exe")
    return name in _JOB_NAMES


def linux_processes(proc: Path = Path("/proc")) -> dict:
    """List visible candidate process names, never claiming complete job coverage."""
    found = []
    try:
        with os.scandir(proc) as entries:
            pids = sorted(int(entry.name) for entry in entries if entry.name.isascii() and entry.name.isdigit())
        if len(pids) > 65536:
            raise ValueError("process inventory exceeds bound")
        for pid in pids:
            name = (proc / str(pid) / "comm").read_text(encoding="utf-8").strip()
            if _interesting(name):
                found.append({"pid": pid, "name": name})
        return {"scan_ok": True, "jobs_complete": False, "processes": found}
    except (OSError, UnicodeError, ValueError):
        return {"scan_ok": False, "jobs_complete": False, "processes": []}


class _ProcessEntry(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]


def windows_processes() -> dict:
    """Toolhelp process names are observations, not a workload/reservation ledger."""
    failed = {"scan_ok": False, "jobs_complete": False, "processes": []}
    if os.name != "nt":
        return failed
    try:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        for method in (kernel.Process32FirstW, kernel.Process32NextW):
            method.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessEntry)]
            method.restype = wintypes.BOOL
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel.CloseHandle.restype = wintypes.BOOL
        handle = kernel.CreateToolhelp32Snapshot(0x2, 0)
        if not handle or handle == ctypes.c_void_p(-1).value:
            return failed
        try:
            entry = _ProcessEntry()
            entry.dwSize = ctypes.sizeof(entry)
            ok = kernel.Process32FirstW(handle, ctypes.byref(entry))
            found = []
            count = 0
            while ok:
                count += 1
                if count > 65536:
                    return failed
                name = str(entry.szExeFile)
                if _interesting(name):
                    found.append({"pid": int(entry.th32ProcessID), "name": name})
                ok = kernel.Process32NextW(handle, ctypes.byref(entry))
            if ctypes.get_last_error() != 18:
                return failed
            return {"scan_ok": True, "jobs_complete": False, "processes": found}
        finally:
            kernel.CloseHandle(handle)
    except (AttributeError, OSError, ValueError):
        return failed


def live_processes() -> dict:
    if os.name == "nt":
        return windows_processes()
    if sys.platform.startswith("linux"):
        return linux_processes()
    return {"scan_ok": False, "jobs_complete": False, "processes": []}
