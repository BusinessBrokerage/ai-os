"""Read-only Windows protected-store lease preparation. No create/write/SQLite.

Only an independently authorized, run-scoped service may call open_existing.
Existing lock/DB/root pins must be obtained independently, not inferred here.
A hot journal observation proves metadata only; it neither opens SQLite nor
permits recovery. No dispatch, release, or inventory authority is returned.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes as w
from dataclasses import dataclass, field
import hashlib
import ntpath
import os
import re
import struct
import stat
import uuid

from .governor_jobs import ProcessIdentity, windows_identity
from .governor_windows_fixture import _Api, _INVALID, _thread_token_absent

_HEX = re.compile(r"[0-9a-f]{32}")
_ID = re.compile(r"[0-9a-f]{8}:[0-9a-f]{16}:[0-9a-f]{16}")
_SID = re.compile(r"S-1-(?:[0-9]+-)*[0-9]+")
_ADMIN = {"S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}
_NAMES = {"broker.lock", "managed.sqlite", "managed.sqlite-journal"}
_FULL = 0x1F01FF
# Preserve ordinary directory/file creation, but reject untrusted delete,
# replace, ownership/DACL, attribute/EA and generic write/all rights.
_UNSAFE = 0x500D0150


def _check(ok, reason):
    if not ok:
        raise PermissionError(reason)


def _hex(value):
    return type(value) is str and _HEX.fullmatch(value) is not None and value != "0" * 32


def _identity(value):
    return (type(value) is str and _ID.fullmatch(value) is not None and
            all(part != "0" * 16 for part in value.split(":")[1:]))


def service_sid(run):
    _check(_hex(run), "invalid run")
    # Windows service naming derivation, not a cryptographic trust hash.
    raw = hashlib.sha1(("AIOSGovernorFixture-" + run).upper().encode("utf-16le")).digest()
    return "S-1-5-80-" + "-".join(str(n) for n in struct.unpack("<5I", raw))


def _canonical(path):
    return (type(path) is str and 3 <= len(path) <= 260 and
            re.fullmatch(r"[A-Za-z]:\\[^\x00\r\n]*", path) is not None and
            ":" not in path[2:] and ntpath.normpath(path) == path)


@dataclass(frozen=True)
class StorePins:
    run: str
    service_sid: str
    store_id: str
    root: str
    root_id: str
    database_id: str
    lock_id: str
    broker: ProcessIdentity

    def __post_init__(self):
        _check(_hex(self.run), "invalid run")
        suffix = "\\ProgramData\\AIOSGovernorFixture-" + self.run + "\\protected"
        _check(_hex(self.run) and self.service_sid == service_sid(self.run) and _hex(self.store_id) and self.store_id!=self.run and
               _canonical(self.root) and self.root[2:] == suffix and
               all(_identity(i) for i in (self.root_id, self.database_id, self.lock_id)) and
               len({self.root_id, self.database_id, self.lock_id}) == 3 and
               len({i.split(":")[0] for i in (self.root_id,self.database_id,self.lock_id)})==1 and
               type(self.broker) is ProcessIdentity and self.broker.platform == "windows" and
               self.broker.epoch == "windows-filetime-v1" and type(self.broker.pid) is int and
               0 < self.broker.pid <= 0xFFFFFFFF and type(self.broker.birth) is str and
               re.fullmatch(r"[1-9][0-9]{0,19}", self.broker.birth) is not None and
               int(self.broker.birth) <= 0xFFFFFFFFFFFFFFFF,"invalid independently pinned store")


@dataclass(frozen=True)
class Ace:
    kind: int
    flags: int
    mask: int
    sid: str


@dataclass(frozen=True)
class Metadata:
    final_path: str
    identity: str
    attributes: int
    links: int
    size: int
    owner: str
    protected: bool
    aces: tuple[Ace, ...]


def _direct(meta, path, *, directory):
    _check(type(meta) is Metadata and type(meta.final_path) is str and
           meta.final_path.casefold() == path.casefold() and _identity(meta.identity) and
           type(meta.attributes) is int and not meta.attributes & 0x400 and
           bool(meta.attributes & 0x10) == directory and
           (directory or (type(meta.links) is int and meta.links == 1)) and type(meta.size) is int and meta.size >= 0,
           "direct object metadata mismatch")


def validate_ancestor(meta, path):
    _direct(meta, path, directory=True)
    _check(meta.owner in _ADMIN and type(meta.aces) is tuple and 0 < len(meta.aces) <= 256,
           "untrusted ancestor owner/DACL")
    for ace in meta.aces:
        _check(type(ace) is Ace and ace.kind in (0, 1) and type(ace.flags) is int and
               0 <= ace.flags <= 0x1F and type(ace.mask) is int and 0 <= ace.mask <= 0xFFFFFFFF and
               type(ace.sid) is str and len(ace.sid)<=184 and _SID.fullmatch(ace.sid) is not None,
               "ambiguous ancestor ACE")
        if ace.kind == 0 and not ace.flags & 8 and ace.sid not in _ADMIN:
            _check(not ace.mask & _UNSAFE,"untrusted ancestor replacement rights")


def validate_member(meta, path, sid, expected_id=None, *, directory=False, positive=False):
    _direct(meta, path, directory=directory)
    _check((expected_id is None or meta.identity == expected_id) and meta.owner == sid and
           meta.protected is directory and type(meta.aces) is tuple and len(meta.aces)==1 and
           type(meta.aces[0]) is Ace and type(meta.aces[0].kind) is int and
           type(meta.aces[0].flags) is int and type(meta.aces[0].mask) is int and
           meta.aces == (Ace(0, 3 if directory else 16, _FULL, sid),) and
           (not positive or meta.size > 0), "protected owner/ACL/file identity mismatch")


def validate_inventory(names):
    _check(type(names) is tuple and len(names) <= 3 and all(type(n) is str for n in names) and len(set(names)) == len(names) and
           set(names).issubset(_NAMES) and {"broker.lock", "managed.sqlite"}.issubset(names),
           "unexpected protected store inventory")
    return "managed.sqlite-journal" in names


def exact_absent(attributes, error):
    return type(attributes) is int and type(error) is int and attributes == 0xFFFFFFFF and error == 2


@dataclass(frozen=True)
class LeaseObservation:
    store_id: str
    root_id: str
    database_id: str
    lock_id: str
    journal_id: str | None
    phase: str  # preopen, dirty, clean; metadata observation only
    database_store_id_verified: bool = field(init=False, default=False)
    journal_contents_verified: bool = field(init=False, default=False)
    native_recovery_verified: bool = field(init=False, default=False)
    authorizes_dispatch: bool = field(init=False, default=False)
    releases_resources: bool = field(init=False, default=False)
    inventory_verified: bool = field(init=False, default=False)


class _FT(ctypes.Structure):
    _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]


class _FI(ctypes.Structure):
    _fields_ = [("attributes", ctypes.c_uint32), ("created", _FT), ("access", _FT),
                ("written", _FT)] + [(n, ctypes.c_uint32) for n in
                ("volume", "size_high", "size_low", "links", "index_high", "index_low")]


class _LeaseApi:
    """Narrow native bindings; reuse existing bounded TokenUser implementation."""
    check=staticmethod(_Api.check)
    user_sid=_Api.user_sid
    token_user_sid=_Api.token_user_sid

    def __init__(self):
        _check(os.name=="nt","Windows fixture only")
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        shell = ctypes.WinDLL("shell32", use_last_error=True)
        ole = ctypes.WinDLL("ole32", use_last_error=True)
        ptr = ctypes.c_void_p
        def bind(dll, name, args, restype):
            fn = getattr(dll, name); fn.argtypes = args; fn.restype = restype
            setattr(self, name, fn)
        bind(kernel,"CloseHandle",[w.HANDLE],w.BOOL)
        bind(kernel,"LocalFree",[ptr],ptr)
        bind(kernel,"GetCurrentProcess",[],w.HANDLE)
        bind(kernel,"GetCurrentThread",[],w.HANDLE)
        bind(advapi,"OpenProcessToken",[w.HANDLE,w.DWORD,ctypes.POINTER(w.HANDLE)],w.BOOL)
        bind(advapi,"OpenThreadToken",[w.HANDLE,w.DWORD,w.BOOL,ctypes.POINTER(w.HANDLE)],w.BOOL)
        bind(advapi,"GetTokenInformation",[w.HANDLE,w.DWORD,ptr,w.DWORD,ctypes.POINTER(w.DWORD)],w.BOOL)
        bind(advapi,"IsValidSid",[ptr],w.BOOL)
        bind(advapi,"ConvertSidToStringSidW",[ptr,ctypes.POINTER(ptr)],w.BOOL)
        bind(advapi,"GetSecurityInfo",[w.HANDLE,w.DWORD,w.DWORD,ptr,ptr,ptr,ptr,ctypes.POINTER(ptr)],w.DWORD)
        bind(kernel,"GetHandleInformation",[w.HANDLE,ctypes.POINTER(w.DWORD)],w.BOOL)
        bind(kernel,"CreateFileW",[w.LPCWSTR,w.DWORD,w.DWORD,ptr,w.DWORD,w.DWORD,w.HANDLE],w.HANDLE)
        bind(kernel,"GetFileInformationByHandle",[w.HANDLE,ctypes.POINTER(_FI)],w.BOOL)
        bind(kernel,"GetFinalPathNameByHandleW",[w.HANDLE,w.LPWSTR,w.DWORD,w.DWORD],w.DWORD)
        bind(kernel,"GetFileAttributesW",[w.LPCWSTR],w.DWORD)
        bind(kernel,"GetWindowsDirectoryW",[w.LPWSTR,w.UINT],w.UINT)
        bind(kernel,"GetDriveTypeW",[w.LPCWSTR],w.UINT)
        bind(kernel,"GetVolumeInformationW",[w.LPCWSTR,w.LPWSTR,w.DWORD,ctypes.POINTER(w.DWORD),
            ctypes.POINTER(w.DWORD),ctypes.POINTER(w.DWORD),w.LPWSTR,w.DWORD],w.BOOL)
        bind(advapi,"GetSecurityDescriptorLength",[ptr],w.DWORD)
        bind(advapi,"GetSecurityDescriptorControl",[ptr,ctypes.POINTER(w.WORD),ctypes.POINTER(w.DWORD)],w.BOOL)
        bind(shell,"SHGetKnownFolderPath",[ptr,w.DWORD,w.HANDLE,ctypes.POINTER(ptr)],ctypes.c_long)
        bind(ole,"CoTaskMemFree",[ptr],None)

    def stat_duplicate(self, retained):
        # Duplicate only, noninheritable; CRT owns the duplicate after a
        # successful conversion. Never pass the retained lease handle itself.
        import msvcrt
        duplicate = w.HANDLE()
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        fn = kernel.DuplicateHandle
        fn.argtypes = [w.HANDLE, w.HANDLE, w.HANDLE, ctypes.POINTER(w.HANDLE), w.DWORD, w.BOOL, w.DWORD]
        fn.restype = w.BOOL
        current = self.GetCurrentProcess()
        self.check(fn(current, retained, current, ctypes.byref(duplicate), 0, False, 2))
        try:
            fd = msvcrt.open_osfhandle(duplicate.value, os.O_RDONLY | os.O_BINARY | os.O_NOINHERIT)
        except BaseException:
            self.check(self.CloseHandle(duplicate))
            raise
        try:
            return os.fstat(fd)
        finally:
            os.close(fd)

    def known_common(self):
        guid = (ctypes.c_ubyte * 16).from_buffer_copy(uuid.UUID("62ab5d82-fdc1-4dc3-a9dd-070d1d495d97").bytes_le)
        result = ctypes.c_void_p()
        _check(self.SHGetKnownFolderPath(ctypes.byref(guid),0,None,ctypes.byref(result)) == 0 and result.value,
               "ProgramData known folder unavailable")
        try:
            common = ctypes.wstring_at(result)
        finally:
            self.CoTaskMemFree(result)
        buf = ctypes.create_unicode_buffer(512); n = self.GetWindowsDirectoryW(buf, len(buf))
        _check(0 < n < len(buf) and _canonical(common), "Windows volume unavailable")
        drive = ntpath.splitdrive(buf.value)[0] + "\\"
        fs = ctypes.create_unicode_buffer(32)
        _check(common == ntpath.join(drive,"ProgramData") and self.GetDriveTypeW(drive)==3 and
               self.GetVolumeInformationW(drive,None,0,None,None,None,fs,len(fs)) and fs.value=="NTFS",
               "fixed system NTFS ProgramData required")
        return common

    def open(self, path, *, directory=False, lock=False, journal=False):
        # An accidental journal+lock combination would select metadata-only
        # access, defeating read-data sharing exclusion even with share=0.
        roles=(directory,lock,journal)
        _check(all(type(flag) is bool for flag in roles) and sum(roles)<=1,"ambiguous store open role")
        # OPEN_EXISTING only. GENERIC_READ / FILE_LIST_DIRECTORY engages file
        # sharing; metadata-only lock opens would not exclude another broker.
        access = 0x20080 if journal else (0x20081 if directory else 0x80020080)
        share = 0 if lock else (7 if journal else 3)
        h = self.CreateFileW(path, access, share, None, 3,
                             0x00200000 | (0x02000000 if directory else 0), None)
        _check(h and h != _INVALID,"existing protected object unavailable")
        try:
            flags = w.DWORD(); self.check(self.GetHandleInformation(h,ctypes.byref(flags)))
            _check(not flags.value & 1,"inheritable store lease rejected")
            return h
        except BaseException:
            _check(self.CloseHandle(h),"failed store open; handle closure unverified")
            raise

    def _sid(self, ptr, end):
        _check(ptr and ptr + 8 <= end,"truncated SID")
        n = ctypes.c_ubyte.from_address(ptr + 1).value
        _check(n <= 15 and ptr + 8 + n * 4 <= end and self.IsValidSid(ptr),"invalid SID")
        text = ctypes.c_void_p(); self.check(self.ConvertSidToStringSidW(ptr,ctypes.byref(text)))
        try:
            value = ctypes.wstring_at(text)
            _check(len(value)<=184 and _SID.fullmatch(value) is not None,"invalid SID text")
            return value
        finally:
            self.LocalFree(text)

    def _acl(self, handle):
        sd, owner, dacl = ctypes.c_void_p(),ctypes.c_void_p(),ctypes.c_void_p()
        result=self.GetSecurityInfo(handle,1,5,ctypes.byref(owner),None,ctypes.byref(dacl),None,ctypes.byref(sd))
        try:
            _check(result==0 and sd.value and owner.value and dacl.value,"file owner/DACL unavailable")
            n=self.GetSecurityDescriptorLength(sd); base=sd.value; end=base+n
            _check(20<=n<=65536 and base<=owner.value<end and base<=dacl.value and dacl.value+8<=end,"descriptor bounds")
            control=w.WORD(); rev=w.DWORD(); self.check(self.GetSecurityDescriptorControl(sd,ctypes.byref(control),ctypes.byref(rev)))
            _check(control.value&4,"DACL absent")
            owner_sid=self._sid(owner.value,end)
            acl_rev,sbz1,size,count,sbz2=struct.unpack("<BBHHH",ctypes.string_at(dacl.value,8))
            _check(acl_rev in (2,4) and sbz1==0 and sbz2==0 and 8<=size<=end-dacl.value and 0<count<=256,"ACL bounds")
            offset=dacl.value+8; limit=dacl.value+size; aces=[]
            for _ in range(count):
                _check(offset+8<=limit,"ACE header truncated")
                kind,flags,length,mask=struct.unpack("<BBHI",ctypes.string_at(offset,8))
                _check(kind in (0,1) and length>=16 and offset+length<=limit,"ambiguous ACE")
                ptr=offset+8; count_sid=ctypes.c_ubyte.from_address(ptr+1).value
                _check(length==16+4*count_sid,"unexpected ACE payload")
                aces.append(Ace(kind,flags,mask,self._sid(ptr,offset+length)))
                offset+=length
            _check(offset<=limit,"ACL count invalid")
            return owner_sid,bool(control.value&0x1000),tuple(aces)
        finally:
            if sd.value:self.LocalFree(sd)

    def metadata(self, handle):
        i=_FI();self.check(self.GetFileInformationByHandle(handle,ctypes.byref(i)))
        name=ctypes.create_unicode_buffer(4096);n=self.GetFinalPathNameByHandleW(handle,name,len(name),0)
        _check(0<n<len(name) and name.value.startswith("\\\\?\\"),"final DOS path unavailable")
        path=name.value[4:];_check(_canonical(path),"final path not canonical local path")
        ident=f"{i.volume:08x}:{((i.index_high<<32)|i.index_low):016x}:{((i.created.high<<32)|i.created.low):016x}"
        owner,protected,aces=self._acl(handle)
        return Metadata(path,ident,i.attributes,i.links,(i.size_high<<32)|i.size_low,owner,protected,aces)


class WindowsProtectedStoreLease:
    """Existing-only metadata lease; do not use as a SQLite opener.

    A future reviewed service must create and pin the store under its dedicated
    SID and call this lease before ANY SQLite connection/recovery. The lock is
    an existing independently pinned service-owned file with exclusive share.
    Never create, overwrite, delete, migrate, recover or dispatch here.
    """
    def __init__(self, _):
        raise TypeError("use separately reviewed open_existing_rehearsal")

    @classmethod
    def open_existing_rehearsal(cls, pins):
        _check(os.name=="nt" and type(pins) is StorePins and
               os.environ.get("AIOS_GOVERNOR_V4_STORE_FIXTURE")==pins.run,
               "explicit reviewed fixture opt-in required")
        self=object.__new__(cls); self.pins=pins; self._api=_LeaseApi();self.handles=[];self.ancestors=[];self.closed=False;self.poisoned=False;self._empty_init_state=None
        try:
            self._require_broker()
            common=self._api.known_common();_check(pins.root.startswith(common+"\\"),"known-folder root mismatch")
            path=ntpath.dirname(pins.root); ancestors=[]
            while True:
                ancestors.append(path); parent=ntpath.dirname(path)
                if parent==path:break
                path=parent
            for path in reversed(ancestors):
                h=self._retain(path,directory=True);meta=self._api.metadata(h)
                validate_ancestor(meta,path);self.ancestors.append((path,h,meta.identity))
            self.root=self._retain(pins.root,directory=True)
            validate_member(self._api.metadata(self.root),pins.root,pins.service_sid,pins.root_id,directory=True)
            self.lock=self._retain(ntpath.join(pins.root,"broker.lock"),lock=True)
            self.db=self._retain(ntpath.join(pins.root,"managed.sqlite"))
            self.observe_preopen()  # metadata only; no SQLite or recovery
            return self
        except BaseException:
            self.close();raise

    def _retain(self,path,**flags):
        h=self._api.open(path,**flags);self.handles.append(h);return h

    def _require_broker(self):
        _check(not self.closed and os.environ.get("AIOS_GOVERNOR_V4_STORE_FIXTURE")==self.pins.run and
               os.getpid()==self.pins.broker.pid and windows_identity(os.getpid())==self.pins.broker and
               _thread_token_absent(self._api) and self._api.user_sid()==self.pins.service_sid,
               "exact current service identity unavailable")

    def _fixed(self, *, database_size="positive"):
        self._require_broker(); p=self.pins
        for path,h,ident in self.ancestors:
            observed=self._api.metadata(h);validate_ancestor(observed,path)
            _check(observed.identity==ident,"retained ancestor changed")
        validate_member(self._api.metadata(self.root),p.root,p.service_sid,p.root_id,directory=True)
        lock=self._api.metadata(self.lock)
        validate_member(lock,ntpath.join(p.root,"broker.lock"),p.service_sid,p.lock_id)
        _check(lock.size==0,"exclusive lock sentinel changed")
        db = self._api.metadata(self.db)
        _check(database_size in ("positive", "empty", "either"), "unknown DB size phase")
        validate_member(db,ntpath.join(p.root,"managed.sqlite"),p.service_sid,p.database_id,positive=database_size=="positive")
        _check(database_size != "empty" or db.size == 0, "fresh DB not empty")

    def _names(self):
        names=[]
        with os.scandir(self.pins.root) as items:
            for item in items:
                _check(len(names)<3,"unexpected store objects")
                names.append(item.name)
        return tuple(sorted(names))

    def _observe(self,phase):
        _check(not self.closed and not self.poisoned,"protected lease closed or poisoned")
        try:
            _check(getattr(self, "_empty_init_state", None) in (None, 5), "empty initialization not completed")
            return self._observe_once(phase)
        except BaseException:
            self.poisoned=True
            raise

    def _observe_once(self,phase, *, database_size="positive"):
        def fixed():
            if database_size == "positive":
                self._fixed()
            else:
                self._fixed(database_size=database_size)
        fixed();p=self.pins;before=self._names();present=validate_inventory(before)
        path=ntpath.join(p.root,"managed.sqlite-journal");ident=None
        def journal_observation():
            if not present:
                attrs=self._api.GetFileAttributesW(path);error=ctypes.get_last_error()
                _check(exact_absent(attrs,error),"journal absence unavailable")
                return None
            # Never keep a no-delete journal lease over SQLite commit/recovery.
            # Existing hot journal is merely a protected candidate, not proof
            # of valid journal contents or a recovery authorization.
            h=self._api.open(path,journal=True)
            try:
                meta=self._api.metadata(h);validate_member(meta,path,p.service_sid,positive=True)
                _check(meta.identity not in (p.root_id,p.database_id,p.lock_id) and meta.identity.split(":")[0]==p.root_id.split(":")[0],"journal identity/volume mismatch")
                return meta
            finally:
                self._api.check(self._api.CloseHandle(h))
        first=journal_observation()
        if first is not None:ident=first.identity
        _check(phase!="dirty" or present,"dirty rollback journal unavailable")
        _check(phase!="clean" or not present,"rollback journal remains after clean phase")
        _check(self._names()==before,"protected inventory changed")
        fixed()
        _check(journal_observation()==first,"journal metadata changed during observation")
        return LeaseObservation(p.store_id,p.root_id,p.database_id,p.lock_id,ident,phase)

    def _observe_empty_init(self, phase, expected_file_id):
        """Private bootstrap protocol for future retained provision handles only.

        Normal open never arms this mode. Provisioner must bind independently
        obtained stat identity to the retained DB and arm state 0 only after
        exclusive creation/readback. This observer never initializes SQLite.
        """
        _check(not self.closed and not self.poisoned, "protected lease closed or poisoned")
        try:
            phases = (("preopen", "clean", "empty"), ("opened_empty", "clean", "empty"),
                      ("dirty_precommit", "dirty", "either"), ("committed_clean", "clean", "positive"),
                      ("readback_clean", "clean", "positive"))
            state = self._empty_init_state
            _check(type(state) is int and 0 <= state < len(phases) and phase == phases[state][0] and
                   type(expected_file_id) is tuple and len(expected_file_id) == 2 and
                   all(type(n) is int and n >= 0 for n in expected_file_id) and expected_file_id[1] > 0 and
                   expected_file_id == self._empty_init_file_id, "invalid empty init phase or file pin")
            path = ntpath.join(self.pins.root, "managed.sqlite")
            def check_file():
                info = os.lstat(path)
                _check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                       (info.st_dev, info.st_ino) == expected_file_id, "empty init DB identity changed")
            check_file()
            observed = self._observe_once(phases[state][1], database_size=phases[state][2])
            _check((observed.journal_id is not None) == (state == 2), "empty init journal phase mismatch")
            check_file()
            self._empty_init_state = state + 1
            return True
        except BaseException:
            self.poisoned = True
            raise

    def observe_preopen(self):return self._observe("preopen")
    def observe_dirty(self):return self._observe("dirty")
    def observe_clean(self):return self._observe("clean")

    def close(self):
        if self.closed:return
        self.closed=True;failed=False
        for h in reversed(self.handles):
            if not self._api.CloseHandle(h):failed=True
        self.handles.clear()
        _check(not failed,"protected lease handle closure unverified")

    def __enter__(self):return self
    def __exit__(self,*_):self.close()
