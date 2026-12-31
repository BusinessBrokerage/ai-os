"""Source-only protected-store provisioning and initialization rehearsal.

Native creation entrypoints are hard-disabled; never invoked by runtime.
The private handoff can initialize disposable SQLite files with synthetic
observations in tests only. No native provisioning, recovery, deletion or
runtime dispatch is enabled. Future authorized native use must retain and
independently verify the exact root, DB and exclusive broker-lock handles.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes as w
import ntpath
import os
import stat
from pathlib import Path
from dataclasses import dataclass

from . import governor_windows_store_lease as m
from .governor_windows_claim_contract import ProtectedClaimRehearsal


@dataclass(frozen=True)
class FreshStoreRequest:
    run: str
    store_id: str
    broker: m.ProcessIdentity
    stage_id: str

    def root(self, common):
        m._check(m._hex(self.run) and m._hex(self.store_id) and self.run != self.store_id
                 and m._identity(self.stage_id), "invalid independently pinned fresh-store request")
        root = ntpath.join(common, "AIOSGovernorFixture-" + self.run, "protected")
        # Reuse the exact existing pin/broker/path constraints before any mutation.
        volume = self.stage_id.split(":")[0]
        placeholder = tuple(f"{volume}:{n:016x}:0000000000000001" for n in (1, 2, 3))
        m.StorePins(self.run, m.service_sid(self.run), self.store_id, root, *placeholder, self.broker)
        return root


def pin_fresh(request, root, stage, directory, database, lock, names):
    """Derive pins from actual retained handles in caller, never path stat."""
    sid = m.service_sid(request.run)
    m.validate_ancestor(stage, ntpath.dirname(root))
    m._check(stage.identity == request.stage_id, "stage identity changed")
    m.validate_member(directory, root, sid, directory=True)
    m.validate_member(database, ntpath.join(root, "managed.sqlite"), sid)
    m.validate_member(lock, ntpath.join(root, "broker.lock"), sid)
    m._check(database.size == lock.size == 0 and not m.validate_inventory(names),
             "fresh protected members must be empty and journal-free")
    pins = m.StorePins(request.run, sid, request.store_id, root, directory.identity,
                       database.identity, lock.identity, request.broker)
    m._check(stage.identity.split(":")[0] == pins.root_id.split(":")[0] and
             stage.identity not in (pins.root_id, pins.database_id, pins.lock_id), "stage/member identity mismatch")
    return pins


def _stat_pin(info, *, empty=False):
    m._check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
             type(info.st_dev) is int and info.st_dev >= 0 and
             type(info.st_ino) is int and info.st_ino > 0 and
             not (getattr(info, "st_file_attributes", 0) & 0x400) and
             (not empty or info.st_size == 0), "invalid pinned DB stat identity")
    return info.st_dev, info.st_ino


def _bind_existing_handle(api, handle, pins):
    """Independently observe stat through a duplicate of the actual retained
    DB handle, then compare with the exact path and native metadata. Do not
    assume Python st_ino/st_dev encoding equals Win32 file-index/volume fields.
    """
    path = ntpath.join(pins.root, "managed.sqlite")
    def native():
        value = api.metadata(handle)
        m.validate_member(value, path, pins.service_sid, pins.database_id)
        m._check(value.size == 0, "fresh retained handle nonempty")
        return value
    before = native()
    handle_pin = _stat_pin(api.stat_duplicate(handle), empty=True)
    m._check(_stat_pin(os.lstat(path), empty=True) == handle_pin, "named DB differs from retained handle")
    m._check(native() == before and _stat_pin(api.stat_duplicate(handle), empty=True) == handle_pin and
             _stat_pin(os.lstat(path), empty=True) == handle_pin, "retained DB identity changed")
    return handle_pin


# Positive-store restart uses a different, stricter stat phase than creation.
# Neither this helper nor its caller opens SQLite or authorizes recovery.
def _positive_fingerprint(info):
    pin = _stat_pin(info)
    birth = getattr(info,"st_birthtime_ns",None)
    m._check(type(info.st_size) is int and info.st_size>0 and
             type(info.st_mtime_ns) is int and (birth is None or type(birth) is int),
             "invalid positive store stat evidence")
    return (*pin,info.st_size,info.st_mtime_ns,birth)


def _bind_positive_handle(api,handle,pins,expected_file_id):
    path=ntpath.join(pins.root,"managed.sqlite")
    def native():
        value=api.metadata(handle)
        m.validate_member(value,path,pins.service_sid,pins.database_id,positive=True)
        return value
    before=native()
    fingerprint=_positive_fingerprint(api.stat_duplicate(handle))
    m._check(fingerprint[:2]==expected_file_id and fingerprint[2]==before.size and
             _positive_fingerprint(os.lstat(path))==fingerprint and native()==before and
             _positive_fingerprint(api.stat_duplicate(handle))==fingerprint and
             _positive_fingerprint(os.lstat(path))==fingerprint,
             "positive retained DB identity or metadata changed")
    return fingerprint


def _bind_clean_restart(lease, *, previous_pins, previous_stage_id,
                        previous_file_id, previous_exit_identity, previous_exit_signaled):
    """Private source-only clean-restart metadata binding.

    Previous pins and exit facts are a controller-held *shape*, not proof of
    an authenticated old retained-process signal. A future exact service
    launcher must independently establish them before opening existing-only
    lease. This helper never opens the lease, SQLite, or an arbitrary path;
    it may only observe the already retained direct members. It never grants
    claim/recovery authority. Failure closes/poisons, preserving artifacts.
    """
    try:
        m._check(not lease.closed and not lease.poisoned and lease._empty_init_state is None,
                 "healthy reopened existing lease required")
        pins=lease.pins
        m._check(type(previous_pins) is m.StorePins and type(pins) is m.StorePins and
                 type(previous_exit_identity) is m.ProcessIdentity and previous_exit_identity==previous_pins.broker and
                 previous_exit_signaled is True and previous_pins.broker!=pins.broker and
                 int(pins.broker.birth)>int(previous_pins.broker.birth) and
                 (pins.run,pins.service_sid,pins.store_id,pins.root,pins.root_id,pins.database_id,pins.lock_id)==
                 (previous_pins.run,previous_pins.service_sid,previous_pins.store_id,previous_pins.root,
                  previous_pins.root_id,previous_pins.database_id,previous_pins.lock_id),"restart owner or native member pins differ")
        m._check(type(previous_file_id) is tuple and len(previous_file_id)==2 and
                 all(type(n) is int and n>=0 for n in previous_file_id) and previous_file_id[1]>0 and
                 m._identity(previous_stage_id) and previous_stage_id.split(":")[0]==pins.root_id.split(":")[0] and
                 previous_stage_id not in (pins.root_id,pins.database_id,pins.lock_id),"missing independent previous file/stage pin")
        stage=ntpath.dirname(pins.root)
        m._check(bool(lease.ancestors),"retained stage ancestor unavailable")
        stage_path,stage_handle,stage_id=lease.ancestors[-1]
        members=(lease.root,lease.db,lease.lock)
        all_handles=(*members,stage_handle)
        m._check(stage_path==stage and stage_id==previous_stage_id and
                 all(type(h) is int and 0<h<m._INVALID for h in all_handles) and len(set(all_handles))==4 and
                 all(h in lease.handles for h in all_handles),"retained stage/member handles unavailable")
        path=ntpath.join(pins.root,"managed.sqlite")
        expected=m.LeaseObservation(pins.store_id,pins.root_id,pins.database_id,pins.lock_id,None,"clean")

        def retained():
            m._check(not lease.closed and not lease.poisoned and lease.pins==pins and lease._empty_init_state is None and
                     (lease.root,lease.db,lease.lock)==members and bool(lease.ancestors) and
                     lease.ancestors[-1]==(stage,stage_handle,previous_stage_id) and all(h in lease.handles for h in all_handles),
                     "reopened lease or member handle changed")

        def clean():
            retained()
            observed=lease.observe_clean()  # rejects existing hot journal, WAL/SHM and uncertain metadata
            retained()
            m._check(type(observed) is m.LeaseObservation and observed==expected,"clean existing lease observation differs")
            stage_meta=lease._api.metadata(stage_handle)
            m.validate_ancestor(stage_meta,stage)
            m._check(stage_meta.identity==previous_stage_id,"retained restart stage changed")
            return observed

        clean()  # no pathname stat before verified existing clean metadata
        fingerprint=_bind_positive_handle(lease._api,members[1],pins,previous_file_id)
        observation=clean()
        m._check(_positive_fingerprint(os.lstat(path))==fingerprint,"positive restart DB changed after clean observation")
        retained()
        return observation  # metadata only; no SQLite store object or dispatch authority
    except BaseException as original:
        lease.poisoned=True
        try:
            lease.close()
        except BaseException as cleanup:
            raise PermissionError("restart binding failed; retained-handle closure unverified") from cleanup
        raise original


def _initialize_retained_empty(lease, file_id, path):
    """Private W4 empty-store handoff. Never return an openable store object.

    This is still a disabled native path; disposable tests may supply fake
    observations. No use as a reservation or recovery authority. Failure after
    commit preserves the uncertain artifact instead of retrying or removing it.
    """
    try:
        m._check(not lease.closed and not lease.poisoned and lease._empty_init_state is None,
                 "fresh lease required")
        pins = lease.pins
        m._check(type(pins) is m.StorePins, "exact retained store pins required")
        path = Path(path)
        m._check(_stat_pin(path.lstat(), empty=True) == file_id, "fresh file pin mismatch")
        lease._empty_init_file_id = file_id
        lease._empty_init_state = 0

        def retained():
            m._check(not lease.closed and not lease.poisoned and lease.pins == pins and
                     lease._empty_init_file_id == file_id, "retained empty lease changed")

        def init_phase(phase):
            retained()
            result = lease._observe_empty_init(phase, file_id)
            retained()
            return result

        store = ProtectedClaimRehearsal._initialize_pinned_empty_rehearsal(
            path, expected_store_id=pins.store_id, expected_file_id=file_id,
            observe_lease=init_phase)
        retained()
        m._check(lease._empty_init_state == 5 and
                 store.store_id == pins.store_id and store._file_id == file_id,
                 "incomplete retained empty initialization")

        def clean_path():
            info = path.lstat()
            m._check(_stat_pin(info) == file_id and info.st_size > 0,
                     "clean retained database identity changed")
            for suffix in ("-journal", "-wal", "-shm"):
                try:
                    Path(str(path) + suffix).lstat()
                except FileNotFoundError:
                    continue
                raise PermissionError("unexpected clean store sidecar")
            return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
                    getattr(info, "st_birthtime_ns", None))

        def clean_boundary():
            retained()
            m._check(lease._empty_init_state == 5, "retained empty state changed")
            before = clean_path()
            observed = lease.observe_clean()
            retained()
            m._check(lease._empty_init_state == 5, "retained empty state changed")
            expected = m.LeaseObservation(pins.store_id, pins.root_id, pins.database_id,
                                          pins.lock_id, None, "clean")
            m._check(type(observed) is m.LeaseObservation and observed == expected and
                     clean_path() == before, "clean retained readback boundary changed")
            return observed, before

        # All SQL readback remains between exact retained clean boundaries.
        # Never let the path-openable rehearsal escape the handoff.
        before = clean_boundary()
        m._check(store.inventory_rows_fixture() == [], "fresh active inventory not empty")
        after = clean_boundary()
        m._check(after == before, "fresh empty readback changed")
        return after[0]
    except BaseException as original:
        lease.poisoned = True
        try:
            lease.close()
        except BaseException as cleanup:
            raise PermissionError("initialization failed; retained-handle closure unverified") from cleanup
        raise original


class _ProvisionApi(m._LeaseApi):
    """Two fixed creation primitives; no existing-object adoption or delete."""
    def __init__(self):
        super().__init__()
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        self.CreateDirectoryW = kernel.CreateDirectoryW
        self.CreateDirectoryW.argtypes = [w.LPCWSTR, ctypes.c_void_p]
        self.CreateDirectoryW.restype = w.BOOL
        self.ConvertSD = advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
        self.ConvertSD.argtypes = [w.LPCWSTR, w.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(w.DWORD)]
        self.ConvertSD.restype = w.BOOL

    def create_private_root(self, path, sid):
        class SA(ctypes.Structure):
            _fields_ = [("length", w.DWORD), ("descriptor", ctypes.c_void_p), ("inherit", w.BOOL)]
        sd = ctypes.c_void_p()
        self.check(self.ConvertSD(f"O:{sid}D:P(A;OICI;FA;;;{sid})", 1, ctypes.byref(sd), None))
        try:
            sa = SA(ctypes.sizeof(SA), sd, False)
            self.check(self.CreateDirectoryW(path, ctypes.byref(sa)))  # collision always fails
        finally:
            self.LocalFree(sd)

    def create_empty_member(self, path, *, lock=False):
        # CREATE_NEW only. Inherited root ACL; subsequent handle readback must
        # prove owner and exact inherited DACL. DB handle shares read/write,
        # never delete; lock handle uses exclusive sharing for entire lifetime.
        h = self.CreateFileW(path, 0x80020080, 0 if lock else 3, None, 1, 0x00200000, None)
        m._check(h and h != m._INVALID, "fresh file creation failed or collided")
        try:
            flags = w.DWORD()
            self.check(self.GetHandleInformation(h, ctypes.byref(flags)))
            m._check(not flags.value & 1, "fresh member handle inheritable")
            return h
        except BaseException:
            self.check(self.CloseHandle(h))
            raise


def prepare_empty_source_only(request):
    """Disabled on purpose pending separate native run approval and review.

    The implementation is retained below solely for review, not a callable
    native fixture entrypoint. No import/use in Studio or service code.
    """
    raise PermissionError("native protected-store initialization not approved or enabled")


def _provision_reviewed_future(request):
    # Deliberately disabled even when called directly; no reachable mutation.
    raise PermissionError("fresh protected-store native provisioning disabled")
    if os.name != "nt" or type(request) is not FreshStoreRequest:
        raise PermissionError("Windows fresh fixture only")
    m._check(os.environ.get("AIOS_GOVERNOR_V4_STORE_PROVISION") == request.run and
                 os.environ.get("AIOS_GOVERNOR_V4_STORE_FIXTURE") == request.run,
             "explicit separately reviewed fixture required")
    api = _ProvisionApi()
    root = request.root(api.known_common())
    sid = m.service_sid(request.run)
    lease = object.__new__(m.WindowsProtectedStoreLease)
    lease._api = api
    lease.handles = []
    lease.ancestors = []
    lease.closed = False
    lease.poisoned = False
    lease._empty_init_state = None
    def broker_check():
        m._check(os.getpid() == request.broker.pid and m.windows_identity(os.getpid()) == request.broker and
                 m._thread_token_absent(api) and api.user_sid() == sid and
                 os.environ.get("AIOS_GOVERNOR_V4_STORE_PROVISION") == request.run and
                 os.environ.get("AIOS_GOVERNOR_V4_STORE_FIXTURE") == request.run,
                 "exact service process identity unavailable")
    def ancestors_check():
        broker_check()
        for path, handle, identity in lease.ancestors:
            meta = api.metadata(handle)
            m.validate_ancestor(meta, path)
            m._check(meta.identity == identity, "retained ancestor changed")
    try:
        broker_check()
        path = ntpath.dirname(root)
        ancestry = []
        while True:
            ancestry.append(path)
            parent = ntpath.dirname(path)
            if parent == path:
                break
            path = parent
        for path in reversed(ancestry):
            h = lease._retain(path, directory=True)
            meta = api.metadata(h)
            m.validate_ancestor(meta, path)
            lease.ancestors.append((path, h, meta.identity))
        stage = lease.ancestors[-1][1]
        m._check(api.metadata(stage).identity == request.stage_id, "independent stage pin mismatch")
        ancestors_check()
        attrs = api.GetFileAttributesW(root)
        m._check(m.exact_absent(attrs, ctypes.get_last_error()), "root missing evidence or collision")
        api.create_private_root(root, sid)
        lease.root = lease._retain(root, directory=True)
        m.validate_member(api.metadata(lease.root), root, sid, directory=True)
        with os.scandir(root) as items:
            m._check(next(items, None) is None, "new root unexpectedly nonempty")
        ancestors_check()
        lease.lock = api.create_empty_member(ntpath.join(root, "broker.lock"), lock=True)
        lease.handles.append(lease.lock)
        m.validate_member(api.metadata(lease.lock), ntpath.join(root, "broker.lock"), sid)
        ancestors_check()
        lease.db = api.create_empty_member(ntpath.join(root, "managed.sqlite"))
        lease.handles.append(lease.db)
        def read_pins():
            with os.scandir(root) as items:
                names = tuple(sorted(x.name for _, x in zip(range(4), items)))
            return pin_fresh(request, root, api.metadata(stage), api.metadata(lease.root),
                             api.metadata(lease.db), api.metadata(lease.lock), names)
        first = read_pins()
        ancestors_check()
        m._check(read_pins() == first, "fresh retained handle evidence changed")
        lease.pins = first
        file_id = _bind_existing_handle(api, lease.db, first)
        ancestors_check()
        observation = _initialize_retained_empty(lease, file_id, ntpath.join(root, "managed.sqlite"))
        # Caller must retain lease until independent readback is done; only
        # metadata escapes, never a path-openable SQL store or authority.
        return lease, observation
    except BaseException:
        lease.poisoned = True
        lease.close()  # close only retained handles; never remove partial objects
        raise
