"""Staged fixed pre-exec Landlock wrapper for a future offline mock-wire test.

No launcher lives here. The future caller must obtain separate authorization,
verify the disposable guest, pin process/cgroup identities and observe cleanup.
These canaries concern selected write operations, not read/tool policy, network,
metadata operations, or a complete sandbox.
"""
from scripts.ci_test_env import patched_environment
import ctypes
import errno
import inspect
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import unittest
from unittest.mock import patch

from tools.ai_forge.governor_ipc import _object_no_duplicates
from tools.ai_forge.tests.test_governor_lifecycle import _require_isolated_guest
from tools.ai_forge.tests.test_eaa_landlock import HANDLED, ALLOWED, _install_write_rules

OPT_IN = 'AIOS_EAA_NATIVE_WRITE_SCOPE'
MARKER = 'ONE_OFFLINE_NATIVE_WRITE_SCOPE'
UID = 65530
PROOF_LIMIT = 1024
CANARY = 'eaa-write-scope-control'


def require_write_scope_guest():
    """Mandatory caller preflight before any fixture mutation or launch."""
    if os.environ.get(OPT_IN) != MARKER:
        raise RuntimeError('separate native write-scope opt-in required')
    _require_isolated_guest()
    if platform.machine() != 'x86_64':
        raise RuntimeError('native write-scope requires Linux x86_64')


def _paths(runtime, allowed, outside):
    """Exactly the controller-owned native fixture and a distinct canary root."""
    for path in (runtime, allowed, outside):
        if (type(path) is not str or str(PurePosixPath(path)) != path or '\\' in path):
            raise ValueError('invalid native write-scope path')
    if (not re.fullmatch(r'/tmp/eaa-acp-[0-9a-f]{16}', allowed)
            or not re.fullmatch(r'/tmp/eaa-acp-denied-[0-9a-f]{16}', outside)
            or runtime != allowed+'/opencode'):
        raise ValueError('unexpected native write-scope roots')
    return Path(allowed)/'work', Path(outside)/'canary'


def _denied(action):
    try:
        action()
    except OSError as exc:
        if exc.errno != errno.EACCES:
            raise
    else:
        raise RuntimeError('unexpected outside write access')


def _write_scope_wrapper():
    # The future controller passes only these fixed-format paths and pipe fds.
    gate_fd, proof_fd = map(int,sys.argv[1:3])
    runtime, allowed, outside = sys.argv[3:6]
    if len(sys.argv)!=6 or gate_fd<3 or proof_fd<3 or gate_fd==proof_fd:
        raise RuntimeError('invalid native write-scope pipe descriptors')
    own, denied_root = _paths(runtime,allowed,outside)
    if os.getuid()!=UID or os.getgid()!=UID or os.getgroups()!=[]:
        raise RuntimeError('wrong native write-scope credentials')
    if os.read(gate_fd,1)!=b'G':
        raise RuntimeError('native write-scope gate not released')
    os.close(gate_fd)
    # Both directories must be DAC-writable before Landlock: otherwise the
    # negative result is not attributable to the kernel rule.
    internal, external = own/CANARY, denied_root/CANARY
    for path in (internal,external):
        with path.open('xb') as f:
            f.write(b'baseline')
        os.truncate(path,4)
        if path.read_bytes()!=b'base':
            raise RuntimeError('DAC write/truncate control failed')
    abi = _install_write_rules(allowed)
    internal.write_bytes(b'allowed')
    os.truncate(internal,5)
    if internal.read_bytes()!=b'allow':
        raise RuntimeError('restricted inside write/truncate failed')
    deny_new = denied_root/'eaa-write-scope-new'
    _denied(lambda: external.write_bytes(b'bad'))
    _denied(lambda: os.truncate(external,0))
    _denied(lambda: deny_new.write_bytes(b'bad'))
    # A fixed child exercises the inherited rules before the native exec.
    # It never invokes a shell, sends a proof, or launches OpenCode.
    fork = os.fork()
    if fork == 0:
        try:
            os.close(proof_fd)
            _denied(lambda: external.write_bytes(b'bad-child'))
            _denied(lambda: os.truncate(external,0))
            _denied(lambda: deny_new.write_bytes(b'bad-child'))
            os._exit(0)
        except BaseException:
            os._exit(1)
    deadline=time.monotonic()+2
    while True:
        reaped,status=os.waitpid(fork,os.WNOHANG)
        if reaped==fork:
            if status!=0:
                raise RuntimeError('inherited write scope failed')
            break
        if time.monotonic()>=deadline:
            os.kill(fork,signal.SIGKILL)  # exact, unreaped owned direct child
            cleanup_deadline=time.monotonic()+1
            while time.monotonic()<cleanup_deadline:
                if os.waitpid(fork,os.WNOHANG)[0]==fork:
                    break
                time.sleep(0.01)
            raise RuntimeError('inherited write scope timed out')
        time.sleep(0.01)
    if external.read_bytes()!=b'base' or deny_new.exists():
        raise RuntimeError('outside write canary changed')
    # Separate bounded evidence pipe, never ACP stdout. No inherited rule or
    # writable file descriptors: installer closed both of its descriptors.
    payload=(json.dumps({'schema':1,'pid':os.getpid(),'uid':UID,'abi':abi,
                         'dac_positive':2,'inside_positive':1,'outside_denied':3,
                         'inherited_denied':3},separators=(',',':'))+'\n').encode('ascii')
    if len(payload)>PROOF_LIMIT or os.write(proof_fd,payload)!=len(payload):
        raise RuntimeError('native write-scope evidence write failed')
    os.close(proof_fd)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024*1024,16*1024*1024))
    os.execve(runtime,[runtime,'acp'],os.environ)


def build_write_scope_wrapper():
    """Pure source generator. Caller supplies fixed paths only after guard."""
    return ('import ctypes, errno, json, os, re, resource, signal, sys, time\n'
            'from pathlib import Path, PurePosixPath\n'
            + f'UID={UID}\nHANDLED={HANDLED}\nALLOWED={ALLOWED}\n'
            + f'PROOF_LIMIT={PROOF_LIMIT}\nCANARY={CANARY!r}\n'
            + '\n'.join(inspect.getsource(fn) for fn in
                        (_install_write_rules,_paths,_denied,_write_scope_wrapper))
            + '\n_write_scope_wrapper()\n')


def validate_proof(raw, expected_pid):
    """Validate one bounded pre-exec receipt; not permission or runtime proof."""
    if (type(raw) is not bytes or not 1<=len(raw)<=PROOF_LIMIT or raw[-1:]!=b'\n'
            or raw.count(b'\n')!=1 or type(expected_pid) is not int or expected_pid<=0):
        raise ValueError('invalid native write-scope proof frame')
    obj=json.loads(raw.decode('ascii'),object_pairs_hook=_object_no_duplicates)
    if (type(obj) is not dict or set(obj)!={'schema','pid','uid','abi','dac_positive','inside_positive','outside_denied','inherited_denied'}
            or any(type(value) is not int for value in obj.values()) or obj['abi']<3
            or obj!={'schema':1,'pid':expected_pid,'uid':UID,'abi':obj['abi'],
                     'dac_positive':2,'inside_positive':1,'outside_denied':3,'inherited_denied':3}):
        raise ValueError('invalid native write-scope proof fields')
    return {'scope':'fixed_preexec_landlock_write_operations_only','abi':obj['abi'],
            'pid':expected_pid,'decision':'HOLD','dispatch_allowed':False,'release_evidence':False}


def verify_canaries(runtime, allowed, outside):
    """Independent parent-side bytes/ownership check; caller keeps process live."""
    own, denied_root=_paths(runtime,allowed,outside)
    for directory in (own,denied_root):
        root=directory.parent
        info=root.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            raise RuntimeError('unprotected native write-scope root')
        info=directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=UID or info.st_gid!=UID
                or stat.S_IMODE(info.st_mode)!=0o700):
            raise RuntimeError('unexpected native write-scope canary directory')
    for directory, expected in ((own,b'allow'),(denied_root,b'base')):
        # Never follow a worker-controlled canary symlink or block on a FIFO;
        # the root-owned parent prevents replacing the canary directory itself.
        fd=os.open(directory/CANARY,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        try:
            info=os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid!=UID or info.st_gid!=UID
                    or info.st_nlink!=1 or info.st_size!=len(expected)
                    or os.read(fd,len(expected)+1)!=expected):
                raise RuntimeError('native write-scope canary bytes mismatch')
        finally:
            os.close(fd)
    # lstat rejects a dangling symlink too.
    try:
        (denied_root/'eaa-write-scope-new').lstat()
    except FileNotFoundError:
        pass
    else:
        raise RuntimeError('unexpected outside canary exists')


class NativeWriteScopeTests(unittest.TestCase):
    def test_guard_requires_separate_opt_in_and_verified_guest(self):
        with patched_environment({OPT_IN:''}), patch(__name__+'._require_isolated_guest') as guard:
            with self.assertRaises(RuntimeError):
                require_write_scope_guest()
            guard.assert_not_called()
        with patched_environment({OPT_IN:MARKER}), patch(__name__+'._require_isolated_guest',side_effect=RuntimeError('guard')), patch.object(platform,'machine') as machine:
            with self.assertRaisesRegex(RuntimeError,'guard'):
                require_write_scope_guest()
            machine.assert_not_called()
        with patched_environment({OPT_IN:MARKER}), patch(__name__+'._require_isolated_guest'), patch.object(platform,'machine',return_value='arm64'):
            with self.assertRaises(RuntimeError):
                require_write_scope_guest()

    def test_fixed_source_compiles_without_execution(self):
        source=build_write_scope_wrapper()
        compile(source,'fixed-native-write-scope','exec')
        self.assertIn(inspect.getsource(_install_write_rules),source)
        self.assertIn("os.execve(runtime,[runtime,'acp'],os.environ)",source)
        self.assertIn('os.write(proof_fd,payload)',source)
        self.assertNotIn('session/prompt',source)
        self.assertNotIn('subprocess.',source)

    def test_exact_fixture_paths_only(self):
        allowed='/tmp/eaa-acp-0123456789abcdef'
        outside='/tmp/eaa-acp-denied-abcdef0123456789'
        self.assertEqual(_paths(allowed+'/opencode',allowed,outside),
                         (Path(allowed)/'work',Path(outside)/'canary'))
        for args in ((allowed+'/opencode',allowed,allowed),('/bin/sh',allowed,outside),
                     (allowed+'/opencode',allowed+'/..',outside),
                     (allowed+'/opencode',allowed,outside+'/canary'),
                     (allowed+'/opencode',allowed,'/home/user')):
            with self.subTest(args=args), self.assertRaises(ValueError):
                _paths(*args)

    def test_strict_proof_does_not_authorize_dispatch(self):
        good={'schema':1,'pid':42,'uid':UID,'abi':3,'dac_positive':2,
              'inside_positive':1,'outside_denied':3,'inherited_denied':3}
        wire=lambda value: (json.dumps(value)+'\n').encode('ascii')
        result=validate_proof(wire(good),42)
        self.assertFalse(result['dispatch_allowed'])
        for bad in (b'',wire(good)+wire(good),wire({**good,'abi':2}),wire({**good,'schema':True}),
                    wire({**good,'pid':43}),wire({**good,'inherited_denied':2}),
                    wire({**good,'extra':0}),b'{"schema":1,"schema":1}\n',b'x'*(PROOF_LIMIT+1)):
            with self.subTest(bad=bad), self.assertRaises((ValueError,TypeError)):
                validate_proof(bad,42)
