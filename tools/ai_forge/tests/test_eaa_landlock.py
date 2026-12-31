"""Opt-in native Linux Landlock write-operation canaries, never a dispatcher.

The fixture establishes only selected kernel-enforced filesystem operations.
It does not confine metadata operations, reads, network, IPC, or arbitrary
programs. A reviewed disposable offline VM is an independent prerequisite.
"""
from scripts.ci_test_env import patched_environment
import ctypes
import errno
import inspect
import json
import os
from pathlib import Path
import platform
import re
import select
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from tools.ai_forge.governor_jobs import process_identity
from tools.ai_forge.tests.test_governor_lifecycle import _require_isolated_guest, wait_for

OPT_IN = 'AIOS_EAA_LANDLOCK_FIXTURE'
MARKER = 'ONE_OFFLINE_LANDLOCK_WRITE_CANARIES'
UID = 65529
CAP = 64 * 1024 * 1024
PIDS = 4
# Linux x86_64: ABI 2 adds REFER and ABI 3 adds TRUNCATE.
# Intentionally do not claim read/exec/metadata/IPC/network confinement.
HANDLED = sum(1 << bit for bit in (1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14))
ALLOWED = sum(1 << bit for bit in (1, 4, 5, 7, 8, 14))


def require_guest():
    if os.environ.get(OPT_IN) != MARKER:
        raise RuntimeError('separate Landlock fixture opt-in required')
    _require_isolated_guest()
    if platform.machine() != 'x86_64':
        raise RuntimeError('fixture syscall ABI requires Linux x86_64')


def _install_write_rules(directory, libc=None):
    """Fixed x86-64 ABI. Invoke only from the gated disposable worker."""
    if libc is None:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long

    def checked(result, operation):
        if result < 0:
            raise OSError(ctypes.get_errno() or errno.EIO, operation)
        return result

    # landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)
    abi = checked(libc.syscall(ctypes.c_long(444), ctypes.c_void_p(),
                              ctypes.c_size_t(0), ctypes.c_uint(1)), 'Landlock ABI')
    if abi < 3:
        raise RuntimeError('Landlock ABI 3 or newer required')
    # struct landlock_ruleset_attr { __u64 handled_access_fs; }
    access = ctypes.c_uint64(HANDLED)
    ruleset = checked(libc.syscall(ctypes.c_long(444), ctypes.byref(access),
                                   ctypes.c_size_t(ctypes.sizeof(access)),
                                   ctypes.c_uint(0)), 'Landlock ruleset')
    try:
        class PathBeneath(ctypes.Structure):
            _pack_ = 1
            _fields_ = [('allowed_access', ctypes.c_uint64), ('parent_fd', ctypes.c_int32)]

        if ctypes.sizeof(PathBeneath) != 12:
            raise RuntimeError('Landlock path-beneath ABI mismatch')
        directory_fd = os.open(directory, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            rule = PathBeneath(ALLOWED, directory_fd)
            # LANDLOCK_RULE_PATH_BENEATH = 1. Do not silently relax on failure.
            checked(libc.syscall(ctypes.c_long(445), ctypes.c_int(ruleset),
                                 ctypes.c_int(1), ctypes.byref(rule), ctypes.c_uint(0)),
                    'Landlock path rule')
        finally:
            os.close(directory_fd)
        checked(libc.prctl(ctypes.c_int(38), ctypes.c_ulong(1), ctypes.c_ulong(0),
                           ctypes.c_ulong(0), ctypes.c_ulong(0)), 'no_new_privs')
        checked(libc.syscall(ctypes.c_long(446), ctypes.c_int(ruleset),
                             ctypes.c_uint(0)), 'Landlock restrict_self')
    finally:
        os.close(ruleset)
    return abi


def _worker():
    own, outside = map(Path, sys.argv[1:3])
    assert os.getuid() == UID and os.getgid() == UID and os.getgroups() == []
    assert sys.stdin.readline() == 'GO\n'

    def positive(directory):
        # Same operations in both DAC-writable directories before restriction.
        original = directory/'baseline'
        original.write_bytes(b'baseline')
        os.truncate(original, 4)
        assert original.read_bytes() == b'base'
        renamed = directory/'renamed'
        original.rename(renamed)
        renamed.unlink()
        sub = directory/'subdir'
        sub.mkdir()
        sub.rmdir()

    positive(own)
    positive(outside)
    target = outside/'canary'
    target.write_bytes(b'unchanged')
    empty = outside/'empty'
    empty.mkdir()
    link = own/'outside-link'
    link.symlink_to(target)
    cross = own/'cross'
    cross.write_bytes(b'cross remains')
    abi = _install_write_rules(own)
    assert 'NoNewPrivs:\t1' in Path('/proc/self/status').read_text()
    positive(own)
    denied = []

    def reject(name, action, cross_directory=False):
        try:
            action()
        except OSError as exc:
            if exc.errno not in ((errno.EACCES, errno.EXDEV) if cross_directory else (errno.EACCES,)):
                raise
            denied.append(name)
        else:
            raise AssertionError('unexpected write access: ' + name)

    reject('write', lambda: target.write_bytes(b'bad'))
    reject('truncate', lambda: os.truncate(target, 0))
    reject('create', lambda: (outside/'new').write_bytes(b'bad'))
    reject('unlink', target.unlink)
    reject('rename', lambda: target.rename(outside/'moved'))
    reject('mkdir', lambda: (outside/'newdir').mkdir())
    reject('rmdir', empty.rmdir)
    reject('cross_rename', lambda: cross.rename(outside/'cross'), True)
    reject('cross_link', lambda: os.link(target, own/'hardlink'), True)
    reject('symlink_target_write', lambda: link.write_bytes(b'bad'))
    assert target.read_bytes() == b'unchanged' and cross.read_bytes() == b'cross remains'
    print(json.dumps({'pid':os.getpid(), 'uid':os.getuid(), 'abi':abi,
                      'dac_positive':2, 'restricted_positive':1, 'denied':denied}), flush=True)
    time.sleep(20)


def _worker_source():
    # No external script path, generated code, or user-supplied arguments.
    return ('import ctypes, errno, json, os, sys, time\nfrom pathlib import Path\n'
            + f'UID={UID}\nHANDLED={HANDLED}\nALLOWED={ALLOWED}\n'
            + inspect.getsource(_install_write_rules) + '\n' + inspect.getsource(_worker) + '\n_worker()\n')


def _require_headroom():
    values=re.findall(r'^MemAvailable:\s+(\d+) kB$',Path('/proc/meminfo').read_text(),re.M)
    if len(values)!=1 or int(values[0])*1024<CAP+256*1024*1024:
        raise RuntimeError('fixture guest memory headroom unavailable')


def _credentials(pid, require_nnp=False):
    fields=dict(line.split(':',1) for line in Path(f'/proc/{pid}/status').read_text().splitlines() if ':' in line)
    if (fields.get('Uid','').split()!=[str(UID)]*4 or fields.get('Gid','').split()!=[str(UID)]*4
            or fields.get('Groups','').split() or (require_nnp and fields.get('NoNewPrivs','').strip()!='1')):
        raise RuntimeError('fixture credentials or no_new_privs mismatch')


def _members(cg):
    return set(map(int, (cg/'cgroup.procs').read_text().split()))


def _bounded_receipt(child):
    deadline = time.monotonic() + 8
    data = bytearray()
    fd = child.stdout.fileno()
    os.set_blocking(fd, False)
    while b'\n' not in data:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            raise RuntimeError('bounded Landlock worker timeout')
        chunk = os.read(fd, 1024)
        if not chunk or len(data)+len(chunk)>4096:
            raise RuntimeError('missing or oversized Landlock receipt')
        data.extend(chunk)
    if data[-1:] != b'\n' or data.count(b'\n') != 1:
        raise RuntimeError('unexpected Landlock receipt framing')
    return json.loads(data)


def _cleanup(cg, child, verify_resources):
    try:
        (cg/'cgroup.kill').write_text('1')
    finally:
        if child is not None:
            try:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=6)
                if process_identity(child.pid) is not None:
                    raise RuntimeError('owned child still observed')
            finally:
                for stream in (child.stdin, child.stdout, child.stderr):
                    if stream is not None:
                        stream.close()
    wait_for(lambda: 'populated 0' in (cg/'cgroup.events').read_text())
    if _members(cg):
        raise RuntimeError('fixture cgroup still populated')
    try:
        if verify_resources:
            peak = int((cg/'memory.peak').read_text())
            memory = dict(line.split() for line in (cg/'memory.events').read_text().splitlines())
            pids = dict(line.split() for line in (cg/'pids.events').read_text().splitlines())
            if not 0 < peak <= CAP or any(memory.get(k) != '0' for k in ('oom','oom_kill','max')) or pids.get('max') != '0':
                raise RuntimeError('fixture resource evidence invalid')
            return peak
    finally:
        cg.rmdir()


def run_landlock_fixture():
    require_guest()  # before filesystem, cgroup, or child mutation
    base = Path('/sys/fs/cgroup')
    if not {'memory','pids'} <= set((base/'cgroup.subtree_control').read_text().split()):
        raise RuntimeError('required cgroup controllers unavailable')
    with tempfile.TemporaryDirectory(dir='/tmp', prefix='eaa-landlock-') as name:
        root = Path(name)
        root.chmod(0o711)
        own, outside = (root/n for n in ('allowed','outside'))
        for directory in (own, outside):
            directory.mkdir(mode=0o700)
            os.chown(directory, UID, UID)
        cg = base/root.name
        cg.mkdir()
        child = None
        verified = False
        try:
            for field, value in [('memory.max', CAP), ('memory.swap.max', 0), ('pids.max', PIDS)]:
                (cg/field).write_text(str(value))
                if int((cg/field).read_text()) != value:
                    raise RuntimeError('fixture cgroup limit mismatch')
            if not (cg/'cgroup.kill').exists() or not (cg/'memory.peak').exists():
                raise RuntimeError('fixture cgroup evidence unavailable')
            _require_headroom()
            child = subprocess.Popen([sys.executable,'-I','-B','-c',_worker_source(), str(own),str(outside)],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0,
                user=UID,group=UID,extra_groups=[],cwd='/',env={'LANG':'C','PATH':'/usr/bin:/bin'})
            identity = process_identity(child.pid)
            if identity is None or child.poll() is not None:
                raise RuntimeError('fixture child identity unavailable')
            (cg/'cgroup.procs').write_text(str(child.pid))
            if _members(cg) != {child.pid} or process_identity(child.pid) != identity:
                raise RuntimeError('fixture cgroup placement failed')
            _credentials(child.pid)
            if child.stdin.write(b'GO\n') != 3:
                raise RuntimeError('fixture startup gate failed')
            receipt = _bounded_receipt(child)
            expected_denials = ['write','truncate','create','unlink','rename','mkdir','rmdir',
                                'cross_rename','cross_link','symlink_target_write']
            if (type(receipt.get('abi')) is not int or receipt['abi'] < 3
                    or receipt != {'pid':child.pid,'uid':UID,'abi':receipt['abi'],
                                   'dac_positive':2,'restricted_positive':1,'denied':expected_denials}):
                raise RuntimeError('fixture receipt mismatch')
            if (process_identity(child.pid) != identity or child.poll() is not None
                    or _members(cg) != {child.pid}):
                raise RuntimeError('fixture child identity or membership lost')
            _credentials(child.pid, require_nnp=True)
            if ((outside/'canary').read_bytes() != b'unchanged' or (own/'cross').read_bytes() != b'cross remains'
                    or set(p.name for p in outside.iterdir()) != {'canary','empty'}
                    or set(p.name for p in own.iterdir()) != {'cross','outside-link'}
                    or not (outside/'empty').is_dir() or not (own/'outside-link').is_symlink()):
                raise RuntimeError('fixture postconditions failed')
            verified = True
        finally:
            peak = _cleanup(cg,child,verified)
    return {'scope':'fixed_landlock_write_operations_only','decision':'HOLD',
            'dispatch_allowed':False,'release_evidence':False,'owned_cleanup':True,
            'peak_cgroup_bytes':peak,'worker':receipt}


class LandlockGuardTests(unittest.TestCase):
    def test_missing_opt_in_stops_before_guest_or_mutation(self):
        with patched_environment({OPT_IN:''}), patch(__name__+'._require_isolated_guest') as guard, patch.object(subprocess,'Popen') as launch:
            with self.assertRaises(RuntimeError):
                run_landlock_fixture()
            guard.assert_not_called()
            launch.assert_not_called()

    def test_invalid_guest_stops_before_files_or_workers(self):
        with patched_environment({OPT_IN:MARKER}), patch(__name__+'._require_isolated_guest',side_effect=RuntimeError('guard')), patch.object(tempfile,'TemporaryDirectory') as mkdir, patch.object(subprocess,'Popen') as launch:
            with self.assertRaises(RuntimeError):
                run_landlock_fixture()
            mkdir.assert_not_called()
            launch.assert_not_called()

    def test_abi_unavailable_or_below_three_never_adds_rules(self):
        for abi in (-1, 0, 1, 2):
            libc = Mock()
            libc.syscall.return_value = abi
            with patch.object(os,'open') as opened, self.assertRaises((OSError,RuntimeError)):
                _install_write_rules(Path('unused'),libc)
            self.assertEqual(libc.syscall.call_count,1)
            opened.assert_not_called()
            libc.prctl.assert_not_called()

    def test_missing_low_or_duplicate_memory_headroom_fails(self):
        with patch.object(Path,'read_text',return_value='MemAvailable: 327680 kB'):
            _require_headroom()
        for value in ('','MemAvailable: 327679 kB','MemAvailable: 327680 kB\nMemAvailable: 327680 kB'):
            with patch.object(Path,'read_text',return_value=value), self.assertRaises(RuntimeError):
                _require_headroom()

    def test_write_mask_has_refer_and_truncate_but_no_read_execute(self):
        self.assertEqual(HANDLED & 1,0)
        self.assertEqual(HANDLED & (1<<2 | 1<<3),0)
        self.assertTrue(HANDLED & 1<<13)
        self.assertTrue(HANDLED & 1<<14)
        self.assertFalse(ALLOWED & 1<<13)
        self.assertEqual(ALLOWED & HANDLED, ALLOWED)
        compile(_worker_source(),'fixed-worker','exec')  # syntax only


@unittest.skipUnless(os.environ.get(OPT_IN)==MARKER, 'requires separately authorized offline Landlock guest')
class NativeLandlockFixture(unittest.TestCase):
    def test_fixed_write_canaries(self):
        receipt=run_landlock_fixture()
        print('EAA_NATIVE_LANDLOCK='+json.dumps(receipt),flush=True)
        self.assertEqual(len(receipt['worker']['denied']),10)
