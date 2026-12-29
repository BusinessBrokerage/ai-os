"""Read-only, non-authoritative host observations for the shadow governor."""
from __future__ import annotations

import ctypes
import os
import re
import sys
import time
from ctypes import wintypes
from pathlib import Path

_CARD = re.compile(r"^card[0-9]+$")
_CONNECTOR = re.compile(r"^(card[0-9]+)-(eDP|LVDS|DSI|DP|HDMI-A|HDMI-B|DVI-I|DVI-D|DVI-A|VGA)-[0-9]+(?:-[0-9]+)*$", re.I)
_JOB_NAMES = frozenset({"opencode", "cline", "cargo", "rustc", "qemu-system-x86",
                        "qemu-system-x86_64", "llama-server", "lms", "lm studio",
                        "python", "python3", "node", "ollama", "ollama app", "ollama_llama_server"})


class _Luid(ctypes.Structure):
    _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_int32)]


class _DisplaySource(ctypes.Structure):
    _fields_ = [("adapter", _Luid), ("id", ctypes.c_uint32),
                ("mode_index", ctypes.c_uint32), ("status", ctypes.c_uint32)]


class _DisplayTarget(ctypes.Structure):
    _fields_ = [("adapter", _Luid), ("id", ctypes.c_uint32),
                ("mode_index", ctypes.c_uint32), ("technology", ctypes.c_uint32),
                ("rotation", ctypes.c_uint32), ("scaling", ctypes.c_uint32),
                ("refresh_numerator", ctypes.c_uint32), ("refresh_denominator", ctypes.c_uint32),
                ("scanline", ctypes.c_uint32), ("available", ctypes.c_int32),
                ("status", ctypes.c_uint32)]


class _DisplayPath(ctypes.Structure):
    _fields_ = [("source", _DisplaySource), ("target", _DisplayTarget), ("flags", ctypes.c_uint32)]


class _DisplayMode(ctypes.Structure):
    # The largest union member is DISPLAYCONFIG_VIDEO_SIGNAL_INFO: 48 bytes.
    _fields_ = [("kind", ctypes.c_uint32), ("id", ctypes.c_uint32),
                ("adapter", _Luid), ("mode_union", ctypes.c_uint64 * 6)]


def _windows_active_paths():
    """Query active paths including HMDs. Empty/error results are unavailable."""
    if os.name != "nt":
        return None
    try:
        user = ctypes.WinDLL("user32", use_last_error=True)
        size = user.GetDisplayConfigBufferSizes
        size.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32)]
        size.restype = ctypes.c_int32
        query = user.QueryDisplayConfig
        query.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32),
                          ctypes.POINTER(_DisplayPath), ctypes.POINTER(ctypes.c_uint32),
                          ctypes.POINTER(_DisplayMode), ctypes.c_void_p]
        query.restype = ctypes.c_int32
        flags = 0x2 | 0x20  # active paths, including head-mounted displays
        for _ in range(2):
            path_count, mode_count = ctypes.c_uint32(), ctypes.c_uint32()
            if size(flags, ctypes.byref(path_count), ctypes.byref(mode_count)) != 0:
                return None
            if not 0 < path_count.value <= 64 or not 0 < mode_count.value <= 256:
                return None
            paths = (_DisplayPath * path_count.value)()
            modes = (_DisplayMode * mode_count.value)()
            capacity = path_count.value
            rc = query(flags, ctypes.byref(path_count), paths,
                       ctypes.byref(mode_count), modes, None)
            if rc == 122:  # ERROR_INSUFFICIENT_BUFFER: topology changed
                continue
            if rc != 0 or not 0 < path_count.value <= capacity:
                return None
            return tuple(sorted((p.target.adapter.low, p.target.adapter.high, p.target.id,
                                 p.target.technology, p.target.available, p.flags, p.target.status)
                                for p in paths[:path_count.value]))
        return None
    except (AttributeError, OSError, ValueError):
        return None


def windows_display() -> str | None:
    """Only assert an external display; active paths cannot prove none is connected."""
    first = _windows_active_paths()
    if not first or _windows_active_paths() != first:
        return None
    internal = {6, 11, 13, 0x80000000}
    external = {0, 1, 2, 3, 4, 5, 8, 9, 10, 12, 14, 15, 16, 18}
    saw_external = False
    for _low, _high, _id, tech, available, flags, status in first:
        if available != 1 or not flags & 1 or tech not in internal | external:
            return None
        if status & 0x1c:  # Forced availability is not a trusted connection observation.
            return None
        saw_external |= tech in external or bool(status & 0x20)
    # Windows active-only paths omit connected-but-disabled targets; do not infer
    # "internal" or the higher cap from absence of external active paths.
    return "external" if saw_external else None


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



def windows_candidate_census() -> dict:
    """Reconcile two bounded candidate observations with PID birth identities.

    Name matching is still an incomplete heuristic, not executable, job,
    GPU-residency or service attestation. Even stable results remain HOLD.
    """
    from .governor_jobs import ProcessIdentity, windows_identity

    base = {"scope": "windows_candidate_observation", "decision": "HOLD",
            "jobs_complete": False, "inventory_verified": False,
            "authorizes_dispatch": False, "releases_resources": False}

    deadline = time.monotonic() + 5.0

    def check_deadline():
        if time.monotonic() >= deadline:
            raise ValueError("candidate census deadline exceeded")

    def observe():
        check_deadline()
        scan = windows_processes()
        check_deadline()
        if (type(scan) is not dict or scan.get("scan_ok") is not True
                or type(scan.get("processes")) is not list
                or len(scan["processes"]) > 8192):
            raise ValueError("candidate scan unavailable")
        rows = {}
        # Validate all rows, including duplicate PIDs, before opening handles.
        for item in scan["processes"]:
            if (type(item) is not dict or type(item.get("pid")) is not int
                    or not 0 < item["pid"] < 2**32 or item["pid"] in rows
                    or type(item.get("name")) is not str
                    or not _interesting(item["name"])):
                raise ValueError("ambiguous candidate row")
            rows[item["pid"]] = item["name"]
        identities = {}
        for pid, name in sorted(rows.items()):
            check_deadline()
            identity = windows_identity(pid)
            check_deadline()
            if (type(identity) is not ProcessIdentity or identity.platform != "windows"
                    or type(identity.pid) is not int or identity.pid != pid or identity.epoch != "windows-filetime-v1"
                    or type(identity.birth) is not str
                    or not re.fullmatch(r"[1-9][0-9]{0,19}", identity.birth)
                    or int(identity.birth) >= 2**64):
                raise ValueError("candidate identity unavailable")
            identities[pid] = (name, identity)
        return identities

    try:
        first = observe()
        second = observe()
        check_deadline()
        if first != second:
            raise ValueError("candidate census changed")
    except (OSError, ValueError, TypeError):
        return {**base, "scan_ok": False, "candidate_stable": False,
                "reason": "candidate census incomplete or changed", "processes": []}
    return {**base, "scan_ok": True, "candidate_stable": True,
            "reason": "stable candidate names and births, incomplete inventory",
            "processes": [{"pid": pid, "name": name, "birth": identity.birth,
                           "platform": identity.platform, "epoch": identity.epoch}
                          for pid, (name, identity) in first.items()]}


def live_processes() -> dict:
    if os.name == "nt":
        return windows_candidate_census()
    if sys.platform.startswith("linux"):
        return linux_processes()
    return {"scan_ok": False, "jobs_complete": False, "processes": []}
