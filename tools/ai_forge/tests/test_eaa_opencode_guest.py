"""One separately authorized offline native ACP initialize; never a model dispatcher."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import select
import shutil
import stat
import subprocess
import sys
import time
import unittest
import uuid
from unittest.mock import patch

from tools.ai_forge.governor_jobs import process_identity
from tools.ai_forge.tests.test_governor_lifecycle import wait_for
from tools.ai_forge.tests.test_eaa_opencode_native import (
    AGENT_NAME, MAX_FRAME, VERSION, _frame, _result, _wire, require_guest, staged_requests,
)

NATIVE_OPT_IN = 'AIOS_EAA_NATIVE_INIT'
NATIVE_MARKER = 'ONE_OFFLINE_NATIVE_INITIALIZE'
RUNTIME = Path('/root/eaa-acp-runtime/opencode')
RUNTIME_SHA256 = 'e92f7128630d206bd32ae5a8e9adfed106b1c97082ffdc591e742ae6a396d34f'
RUNTIME_SIZE = 271288496
CAP = 384 * 1024 * 1024
PIDS = 32
UID = 65530
DEADLINE_S = 25
MAX_OUTPUT = MAX_FRAME

# Trusted fixed wrapper blocks before native exec; the controller owns the only
# GO writer. No shell, ambient credential environment, or untrusted arguments.
WRAPPER = '''import ctypes, os, resource, sys
fd=int(sys.argv[1])
assert os.getuid()==65530 and os.getgid()==65530 and os.getgroups()==[]
assert os.read(fd,1)==b'G'
os.close(fd)
assert ctypes.CDLL(None,use_errno=True).prctl(38,1,0,0,0)==0
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024*1024,16*1024*1024))
os.execve(sys.argv[2],[sys.argv[2],'acp'],os.environ)
'''


def require_native_guest():
    if os.environ.get(NATIVE_OPT_IN) != NATIVE_MARKER:
        raise RuntimeError('separate native initialize authorization required')
    require_guest()


def _check_runtime(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o555 or info.st_size != RUNTIME_SIZE):
        raise RuntimeError('unsafe runtime metadata')
    with path.open('rb') as binary:
        head = binary.read(20)
        if head[:7] != b'\x7fELF\x02\x01\x01' or head[18:20] != b'\x3e\x00':
            raise RuntimeError('not pinned Linux x64 ELF')
        binary.seek(0)
        if hashlib.file_digest(binary, 'sha256').hexdigest() != RUNTIME_SHA256:
            raise RuntimeError('runtime digest mismatch')


def _check_private_runtime():
    # The runtime location is fixed, root-controlled and not user supplied.
    for directory in (RUNTIME.parent, RUNTIME.parent.parent):
        info = directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o077):
            raise RuntimeError('runtime source parent is not private root directory')
    _check_runtime(RUNTIME)


def _config():
    # An empty synthetic provider, no real credentials or reachable model server.
    # This is configuration intent only; the offline VM is the egress boundary.
    return {'autoupdate': False, 'share': 'disabled', 'model': 'fixture-local/fixture-model',
            'default_agent': 'aios-eaa-coordinator', 'enabled_providers': ['fixture-local'],
            'provider': {'fixture-local': {'npm': '@ai-sdk/openai-compatible',
                'name': 'Offline fixture', 'options': {'baseURL': 'http://127.0.0.1:1/v1'},
                'models': {'fixture-model': {'name':'Offline fixture'}}}},
            'agents': {'aios-eaa-coordinator': {'mode':'primary','steps':1,
                'permissions':[{'action':'*','resource':'*','effect':'deny'}]}},
            'permissions':[{'action':'*','resource':'*','effect':'deny'}]}


def _prepare(root):
    root.chmod(0o711)
    runtime = root/'opencode'
    with RUNTIME.open('rb') as src, runtime.open('xb') as dst:
        shutil.copyfileobj(src, dst, 1024*1024)
    runtime.chmod(0o555)
    _check_runtime(runtime)
    config_dir = root/'config'
    config_dir.mkdir(mode=0o755)
    config = config_dir/'opencode.json'
    config.write_text(json.dumps(_config()), encoding='utf-8')
    config.chmod(0o444)
    env = {'PATH':'/usr/bin:/bin', 'LANG':'C.UTF-8', 'TERM':'dumb',
           'OPENCODE_CONFIG':str(config), 'OPENCODE_CONFIG_DIR':str(config_dir),
           'OPENCODE_DISABLE_AUTOUPDATE':'true', 'OPENCODE_DISABLE_LSP':'true',
           'OPENCODE_DISABLE_DEFAULT_PLUGINS':'true'}
    for key, name in [('HOME','home'), ('XDG_CONFIG_HOME','xdg-config'),
                      ('XDG_DATA_HOME','xdg-data'), ('XDG_CACHE_HOME','xdg-cache'),
                      ('XDG_STATE_HOME','xdg-state'), ('TMPDIR','tmp')]:
        folder = root/name
        folder.mkdir(mode=0o700)
        os.chown(folder, UID, UID)
        env[key] = str(folder)
    work=root/'work'
    work.mkdir(mode=0o700)
    os.chown(work, UID, UID)
    return runtime, work, env


def _require_headroom():
    text=Path('/proc/meminfo').read_text()
    fields=re.findall(r'^MemAvailable:\s+(\d+) kB$',text,re.M)
    if len(fields)!=1 or int(fields[0])*1024 < CAP+256*1024*1024:
        raise RuntimeError('required guest memory headroom unavailable')


def _members(cg):
    return set(map(int,(cg/'cgroup.procs').read_text().split()))


def _identity(pid):
    identity = process_identity(pid)
    fields = dict(line.split(':',1) for line in Path(f'/proc/{pid}/status').read_text().splitlines() if ':' in line)
    if (identity is None or fields.get('Uid','').split()!=[str(UID)]*4
            or fields.get('Gid','').split()!=[str(UID)]*4
            or fields.get('Groups','').split()):
        raise RuntimeError('worker identity unavailable or wrong credentials')
    return identity


def _capture(child, deadline):
    """Drain bounded stdout/stderr without blocking on fragmented responses."""
    streams = {'stdout': bytearray(), 'stderr': bytearray()}
    with selectors.DefaultSelector() as selector:
        for name in streams:
            pipe = getattr(child, name)
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, name)
        while selector.get_map():
            remaining = deadline-time.monotonic()
            if remaining <= 0:
                raise TimeoutError('ACP initialization deadline')
            # After a complete line, allow a bounded quiet window for additional
            # frames; no requests are sent in response to any received frame.
            complete = b'\n' in streams['stdout']
            ready = selector.select(min(remaining, 0.25) if complete else remaining)
            if not ready and complete:
                break
            for key, _ in ready:
                data = os.read(key.fileobj.fileno(), 4096)
                if not data:
                    selector.unregister(key.fileobj)
                    continue
                stream = streams[key.data]
                if len(stream)+len(data)>MAX_OUTPUT:
                    raise RuntimeError('bounded ACP output exceeded')
                stream.extend(data)
    return {k:bytes(v) for k,v in streams.items()}


def _member_observation(pid):
    """Bounded guest-only diagnostic, not membership or credential authority."""
    before = _identity(pid)
    proc = Path(f'/proc/{pid}')
    fields = dict(line.split(':', 1) for line in
                  (proc/'status').read_text().splitlines() if ':' in line)
    exe = proc/'exe'
    executable = Path(os.readlink(exe)).name[:256]
    info = exe.stat()
    if _identity(pid) != before:
        raise RuntimeError('member changed during observation')
    return {'pid': pid, 'birth': before.birth, 'parent_pid': int(fields['PPid']),
            'no_new_privs': int(fields['NoNewPrivs']), 'executable': executable,
            'device': info.st_dev, 'inode': info.st_ino}



def _native_tree_snapshot(cg, child, identity, runtime_key):
    """Verify only the two-process shape observed for this pinned fixture."""
    members = _members(cg)
    if len(members) != 2 or child.pid not in members:
        raise RuntimeError('unexpected native process count')
    observations = {pid: _member_observation(pid) for pid in sorted(members)}
    if (_members(cg) != members or _identity(child.pid) != identity
            or child.poll() is not None):
        raise RuntimeError('native tree changed during observation')
    for pid, row in observations.items():
        expected_parent = os.getpid() if pid == child.pid else child.pid
        if (row['pid'] != pid or row['parent_pid'] != expected_parent
                or row['no_new_privs'] != 1 or row['executable'] != 'opencode'
                or (row['device'], row['inode']) != runtime_key):
            raise RuntimeError('native process provenance mismatch')
    if observations[child.pid]['birth'] != identity.birth:
        raise RuntimeError('native root birth mismatch')
    return observations


def _pin_native_tree(cg, child, identity, runtime_key):
    """Pidfds bind the observed identities across teardown; no PID-based kill."""
    first = _native_tree_snapshot(cg, child, identity, runtime_key)
    handles = []
    try:
        for pid in first:
            handles.append(os.pidfd_open(pid, 0))
        if _native_tree_snapshot(cg, child, identity, runtime_key) != first:
            raise RuntimeError('native process identities changed during pinning')
        if any(_pidfd_exited(fd, 0) for fd in handles):
            raise RuntimeError('native process exited during pinning')
        return first, handles
    except BaseException:
        for fd in handles:
            os.close(fd)
        raise


def _pidfd_exited(fd, timeout_ms):
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    events = poller.poll(timeout_ms)
    if not events:
        return False
    if any(key != fd or flags & (select.POLLERR | select.POLLNVAL)
           for key, flags in events):
        raise RuntimeError('pidfd exit observation failed')
    return any(flags & select.POLLIN for _, flags in events)


def _post_capture_status(child, cg, identity, output):
    # Evaluate separately: a single compound guard concealed the failing axis.
    # This is diagnostic only; unknown/extra members never authorize a pass.
    def observe(fn):
        try:
            return fn()
        except (OSError, RuntimeError, ValueError, KeyError):
            return None

    actual = observe(lambda: _identity(child.pid))
    rc = child.poll()
    members = observe(lambda: sorted(_members(cg)))
    peak = observe(lambda: int((cg/'memory.peak').read_text()))
    events = observe(lambda: dict(line.split() for line in
                                  (cg/'memory.events').read_text().splitlines()))
    pid_events = observe(lambda: dict(line.split() for line in
                                      (cg/'pids.events').read_text().splitlines()))
    return {
        'scope': 'native_offline_initialize_diagnostic', 'decision': 'HOLD',
        'dispatch_allowed': False, 'release_evidence': False,
        'identity_matched': None if actual is None else actual == identity,
        'pre_cleanup_returncode': rc, 'members': members,
        'expected_pid': child.pid, 'peak_cgroup_bytes': peak,
        'extra_member_observations': None if members is None or len(members)>PIDS else
            {str(pid): observe(lambda: _member_observation(pid))
             for pid in members if pid != child.pid},
        'memory_events': events, 'pids_events': pid_events,
        'output': {name: {'bytes': len(data),
                          'sha256': hashlib.sha256(data).hexdigest(),
                          'tail_b64': base64.b64encode(data[-4096:]).decode('ascii'),
                          'truncated': len(data)>4096}
                   for name, data in output.items()},
    }


def _validate_initialize(stdout):
    init = _result(_frame(stdout), 1)
    info = init.get('agentInfo')
    if (type(init.get('protocolVersion')) is not int or init['protocolVersion'] != 1
            or type(info) is not dict or info.get('name') != AGENT_NAME
            or info.get('version') != VERSION):
        raise ValueError('unexpected native runtime identity')



def _check_resource_evidence(peak, events, pid_events):
    if (type(peak) is not int or not 0<peak<=CAP or events is None
            or any(events.get(k)!='0' for k in ('oom','oom_kill','max'))
            or pid_events is None or pid_events.get('max')!='0'):
        raise RuntimeError('resource ceiling or OOM evidence failed')


def _final_resources(cg):
    peak = int((cg/'memory.peak').read_text())
    events = dict(line.split() for line in (cg/'memory.events').read_text().splitlines())
    pid_events = dict(line.split() for line in (cg/'pids.events').read_text().splitlines())
    _check_resource_evidence(peak, events, pid_events)
    return peak


def _reap(cg, child, verify_resources=False):
    # No communicate() here: untrusted pipe output must never accumulate during
    # cleanup. cgroup.kill plus exact owned direct-child fallback are independent.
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
                for stream in (child.stdin,child.stdout,child.stderr):
                    if stream is not None:
                        stream.close()
    wait_for(lambda: 'populated 0' in (cg/'cgroup.events').read_text())
    if _members(cg):
        raise RuntimeError('cgroup still populated')
    try:
        return _final_resources(cg) if verify_resources else None
    finally:
        cg.rmdir()


def run_native_initialize():
    require_native_guest()  # before filesystem, cgroup, or child mutation
    _check_private_runtime()
    base=Path('/sys/fs/cgroup')
    if not {'memory','pids'} <= set((base/'cgroup.subtree_control').read_text().split()):
        raise RuntimeError('required controllers unavailable')
    root=Path('/tmp')/('eaa-acp-'+uuid.uuid4().hex[:16])
    root.mkdir(mode=0o700)
    try:
        runtime,work,env=_prepare(root)
        info=runtime.stat()  # _prepare already hashed the root-owned immutable file
        runtime_key=(info.st_dev,info.st_ino)
        cg=base/root.name
        cg.mkdir()
        child=None
        read_fd=write_fd=None
        handles=[]
        try:
            for field,value in [('memory.max',CAP), ('memory.swap.max',0), ('pids.max',PIDS)]:
                (cg/field).write_text(str(value))
                if int((cg/field).read_text())!=value:
                    raise RuntimeError('cgroup limit not verified')
            if not (cg/'cgroup.kill').exists() or not (cg/'memory.peak').exists():
                raise RuntimeError('required cgroup observations unavailable')
            read_fd,write_fd=os.pipe()
            _require_headroom()  # remeasure immediately before launching the blocked child
            start=time.monotonic()
            child=subprocess.Popen([sys.executable,'-I','-B','-c',WRAPPER,str(read_fd),str(runtime)],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0,
                pass_fds=(read_fd,),user=UID,group=UID,extra_groups=[],cwd=work,env=env)
            os.close(read_fd)
            read_fd=None
            identity=_identity(child.pid)
            (cg/'cgroup.procs').write_text(str(child.pid))
            if _members(cg)!={child.pid} or _identity(child.pid)!=identity or child.poll() is not None:
                raise RuntimeError('cgroup placement not verified')
            request=staged_requests(str(work))[0]  # initialize ONLY, never session/new
            wire=_wire(request)
            if child.stdin.write(wire)!=len(wire):
                raise RuntimeError('partial initialize request')
            if os.write(write_fd,b'G')!=1:
                raise RuntimeError('startup gate failed')
            os.close(write_fd)
            write_fd=None
            output=_capture(child,start+DEADLINE_S)
            diagnostic = _post_capture_status(child, cg, identity, output)
            if (diagnostic['identity_matched'] is not True
                    or diagnostic['pre_cleanup_returncode'] is not None):
                print('EAA_NATIVE_DIAGNOSTIC='+json.dumps(diagnostic), flush=True)
                raise RuntimeError('native worker identity or cgroup membership lost')
            try:
                tree,handles=_pin_native_tree(cg,child,identity,runtime_key)
            except (OSError, RuntimeError, ValueError, KeyError, AttributeError):
                print('EAA_NATIVE_DIAGNOSTIC='+json.dumps(diagnostic), flush=True)
                raise
            peak=diagnostic['peak_cgroup_bytes']
            events=diagnostic['memory_events']
            try:
                _check_resource_evidence(peak,events,diagnostic['pids_events'])
            except RuntimeError:
                print('EAA_NATIVE_DIAGNOSTIC='+json.dumps(diagnostic), flush=True)
                raise
            matched=True
            try:
                _validate_initialize(output['stdout'])
            except (ValueError,TypeError,KeyError,RecursionError):
                matched=False
            elapsed=time.monotonic()-start
        finally:
            for fd in (read_fd,write_fd):
                if fd is not None:
                    os.close(fd)
            try:
                final_peak=_reap(cg,child,verify_resources=bool(handles))
                if handles and not all(_pidfd_exited(fd, 3000) for fd in handles):
                    raise RuntimeError('native pidfd exit not verified')
            finally:
                for fd in handles:
                    os.close(fd)
        return {'scope':'native_offline_initialize_only','decision':'HOLD',
                'initialize_identity_matched':matched,'session_created':False,
                'dispatch_allowed':False,'release_evidence':False,
                'provider_requests_verified':False,'request_count':1,'elapsed_s':elapsed,
                'peak_cgroup_bytes':final_peak,'runtime_sha256':RUNTIME_SHA256,'owned_cleanup':True,
                'process_tree':tree,'pidfd_exit_verified':True,
                'stdout_b64':base64.b64encode(output['stdout']).decode('ascii'),
                'stderr_b64':base64.b64encode(output['stderr']).decode('ascii')}
    finally:
        # Only the randomly named, controller-created disposable guest tree.
        shutil.rmtree(root)


class NativeControllerTests(unittest.TestCase):
    def test_missing_native_opt_in_stops_before_guest_or_runtime(self):
        with patch.dict(os.environ,{NATIVE_OPT_IN:''}), patch(__name__+'.require_guest') as guard, patch(__name__+'._check_private_runtime') as runtime:
            with self.assertRaises(RuntimeError):
                run_native_initialize()
            guard.assert_not_called()
            runtime.assert_not_called()

    def test_wrong_guest_stops_before_runtime_or_worker(self):
        with patch.dict(os.environ,{NATIVE_OPT_IN:NATIVE_MARKER}), patch(__name__+'.require_guest',side_effect=RuntimeError('guard')), patch(__name__+'._check_private_runtime') as runtime, patch.object(subprocess,'Popen') as launch:
            with self.assertRaises(RuntimeError):
                run_native_initialize()
            runtime.assert_not_called()
            launch.assert_not_called()

    def test_bad_runtime_stops_before_worker_or_cgroup(self):
        with patch(__name__+'.require_native_guest'), patch(__name__+'._check_private_runtime',side_effect=RuntimeError('runtime')), patch.object(subprocess,'Popen') as launch, patch.object(Path,'mkdir') as mkdir:
            with self.assertRaises(RuntimeError):
                run_native_initialize()
            launch.assert_not_called()
            mkdir.assert_not_called()

    def test_guest_headroom_missing_duplicate_and_low_block(self):
        with patch.object(Path,'read_text',return_value='MemAvailable: 655360 kB'+chr(10)):
            _require_headroom()
        for bad in ('', 'MemAvailable: 655359 kB', 'MemAvailable: 655360 kB'+chr(10)+'MemAvailable: 655360 kB'):
            with patch.object(Path,'read_text',return_value=bad), self.assertRaises(RuntimeError):
                _require_headroom()

    def test_post_capture_diagnostic_independent_observations(self):
        from unittest.mock import Mock
        child=Mock(pid=42)
        child.poll.return_value=17
        output={'stdout':b'x'*5000,'stderr':b'fixture error'}
        with patch(__name__+'._identity', side_effect=RuntimeError('gone')), \
                patch(__name__+'._members', return_value={42,43}), \
                patch.object(Path,'read_text', side_effect=['1024','oom 1\noom_kill 1','max 0']):
            result=_post_capture_status(child, Path('fixture'), object(), output)
        self.assertIsNone(result['identity_matched'])
        self.assertEqual(result['pre_cleanup_returncode'],17)
        self.assertEqual(result['members'],[42,43])
        self.assertEqual(result['extra_member_observations'], {'43': None})
        self.assertEqual(result['memory_events']['oom_kill'],'1')
        self.assertEqual(result['decision'],'HOLD')
        self.assertFalse(result['dispatch_allowed'])
        self.assertEqual(len(base64.b64decode(result['output']['stdout']['tail_b64'])),4096)
        self.assertTrue(result['output']['stdout']['truncated'])

    def test_member_observation_stable_identity(self):
        from types import SimpleNamespace
        identity=SimpleNamespace(birth='123')
        with patch(__name__+'._identity', return_value=identity), \
                patch.object(Path,'read_text',return_value='PPid: 42\nNoNewPrivs: 1'), \
                patch.object(os,'readlink',return_value='/tmp/fixture/opencode'), \
                patch.object(Path,'stat',return_value=SimpleNamespace(st_dev=1,st_ino=2)):
            self.assertEqual(_member_observation(43), {'pid':43,'birth':'123',
                'parent_pid':42,'no_new_privs':1,'executable':'opencode','device':1,'inode':2})
        with patch(__name__+'._identity', side_effect=[identity,SimpleNamespace(birth='124')]), \
                patch.object(Path,'read_text',return_value='PPid: 42\nNoNewPrivs: 1'), \
                patch.object(os,'readlink',return_value='/tmp/fixture/opencode'), \
                patch.object(Path,'stat',return_value=SimpleNamespace(st_dev=1,st_ino=2)):
            with self.assertRaises(RuntimeError):
                _member_observation(43)

    def test_final_resources_reject_late_oom_limit_or_missing_counters(self):
        for memory,pids,ok in [('oom 0\noom_kill 0\nmax 0','max 0',True),
                               ('oom 1\noom_kill 0\nmax 0','max 0',False),
                               ('oom 0\noom_kill 0\nmax 1','max 0',False),
                               ('oom 0\noom_kill 0\nmax 0','max 1',False),
                               ('oom 0\noom_kill 0','max 0',False)]:
            with patch.object(Path,'read_text',side_effect=['1024',memory,pids]):
                if ok:
                    self.assertEqual(_final_resources(Path('fixture')),1024)
                else:
                    with self.assertRaises(RuntimeError):
                        _final_resources(Path('fixture'))

    def test_native_tree_requires_exact_pinned_parent_and_child(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        root=Mock(pid=42)
        root.poll.return_value=None
        identity=SimpleNamespace(birth='123')
        rows={42:{'pid':42,'birth':'123','parent_pid':os.getpid(),
                  'no_new_privs':1,'executable':'opencode','device':1,'inode':2},
              43:{'pid':43,'birth':'124','parent_pid':42,
                  'no_new_privs':1,'executable':'opencode','device':1,'inode':2}}
        with patch(__name__+'._members', return_value={42,43}), \
                patch(__name__+'._identity',return_value=identity), \
                patch(__name__+'._member_observation',side_effect=rows.__getitem__):
            self.assertEqual(_native_tree_snapshot(Path('fixture'),root,identity,(1,2)),rows)
            for field,bad in [('parent_pid',99),('no_new_privs',0),('inode',3),('device',3),('executable','other')]:
                with self.subTest(field=field):
                    saved=rows[43][field]
                    rows[43][field]=bad
                    with self.assertRaises(RuntimeError):
                        _native_tree_snapshot(Path('fixture'),root,identity,(1,2))
                    rows[43][field]=saved
        for members in ({42},{42,43,44},{43,44}):
            with patch(__name__+'._members',return_value=members), self.assertRaises(RuntimeError):
                _native_tree_snapshot(Path('fixture'),root,identity,(1,2))

    def test_native_tree_pin_requires_same_snapshot_and_unexited_pidfds(self):
        first={42:{'birth':'123'},43:{'birth':'124'}}
        for second,exited in [(first,False),({42:{'birth':'123'},43:{'birth':'125'}},False),(first,True)]:
            with patch(__name__+'._native_tree_snapshot',side_effect=[first,second]), \
                    patch.object(os,'pidfd_open',side_effect=[10,11],create=True), \
                    patch(__name__+'._pidfd_exited',return_value=exited), \
                    patch.object(os,'close') as close:
                if second==first and not exited:
                    self.assertEqual(_pin_native_tree(None,None,None,None),(first,[10,11]))
                    close.assert_not_called()
                else:
                    with self.assertRaises(RuntimeError):
                        _pin_native_tree(None,None,None,None)
                    self.assertEqual([x.args for x in close.call_args_list],[(10,),(11,)])

    def test_initialize_alone_and_exact_runtime_identity(self):
        response={'jsonrpc':'2.0','id':1,'result':{'protocolVersion':1,'agentInfo':{'name':AGENT_NAME,'version':VERSION}}}
        _validate_initialize(_wire(response))
        for bad in (b'', _wire(response)+_wire(response), _wire({**response,'id':2}),
                    _wire({**response,'result':{**response['result'],'agentInfo':{'name':'opencode','version':VERSION}}}),
                    _wire({**response,'result':{**response['result'],'protocolVersion':True}}),
                    _wire({**response,'result':{**response['result'],'agentInfo':{'name':AGENT_NAME,'version':'other'}}})):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                _validate_initialize(bad)


@unittest.skipUnless(os.environ.get(NATIVE_OPT_IN)==NATIVE_MARKER,
                     'requires separately authorized offline native initialization')
class NativeInitializeFixture(unittest.TestCase):
    def test_native_initialize_only(self):
        receipt=run_native_initialize()
        print('EAA_NATIVE_INITIALIZE='+json.dumps(receipt),flush=True)
        self.assertTrue(receipt['initialize_identity_matched'])
