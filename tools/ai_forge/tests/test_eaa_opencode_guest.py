"""Separate offline native ACP initialize/session fixtures; never a model dispatcher."""
from scripts.ci_test_env import patched_environment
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

from tools.ai_forge.provider_quota import project_request_budget
from tools.ai_forge.governor_jobs import process_identity
from tools.ai_forge.tests.test_governor_lifecycle import wait_for
from tools.ai_forge.tests.test_eaa_opencode_native import (
    AGENT_NAME, MAX_FRAME, VERSION, MODEL, ROLE, _frame, _result, _wire, require_guest, staged_requests,
    MOUNT_DIAGNOSTIC_OPT_IN, validate_native_session,
)

NATIVE_OPT_IN = 'AIOS_EAA_NATIVE_INIT'
NATIVE_MARKER = 'ONE_OFFLINE_NATIVE_INITIALIZE'
SESSION_OPT_IN = 'AIOS_EAA_NATIVE_SESSION'
SESSION_MARKER = 'ONE_OFFLINE_NATIVE_SESSION_NO_PROMPT'
OFFER_OPT_IN = 'AIOS_EAA_NATIVE_OFFER'
DENY_TEXT_OPT_IN = 'AIOS_EAA_NATIVE_DENY_TEXT'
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


def require_native_guest(create_session=False):
    if any(os.environ.get(key) for key in (OFFER_OPT_IN, DENY_TEXT_OPT_IN)):
        raise RuntimeError('conflicting native prompt fixture authorization')
    if create_session:
        if os.environ.get(SESSION_OPT_IN) != SESSION_MARKER or os.environ.get(NATIVE_OPT_IN):
            raise RuntimeError('separate native session authorization required')
    elif os.environ.get(NATIVE_OPT_IN) != NATIVE_MARKER or os.environ.get(SESSION_OPT_IN):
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


def _session_config():
    # Native V2 schema: explicit policy, no reachable provider or credentials.
    # This is configuration intent until independently exercised by a later
    # mock-wire permission test; the guest has no external network.
    deny = [{'action':'*','resource':'*','effect':'deny'}]
    agents = {name:{'disabled':True} for name in
              ('build','plan','general','explore','compaction','title','summary')}
    agents[ROLE] = {'mode':'primary','model':MODEL,'steps':1,'permissions':deny}
    return {'update':'disable','warming':False,'snapshots':False,
            'compaction':{'auto':False,'background':False}, 'model':MODEL,
            'default_agent':ROLE, 'agents':agents, 'permissions':deny,
            'providers':{'fixture-local':{'name':'Offline fixture',
                'package':'@opencode/ai/providers/openai-compatible',
                'settings':{'baseURL':'http://127.0.0.1:1/v1','apiKey':'FIXTURE_ONLY'},
                'models':{'fixture-model':{'name':'Offline fixture'}}}},
            'policies':[{'action':'provider.use','resource':'*','effect':'deny'},
                        {'action':'provider.use','resource':'fixture-local','effect':'allow'}]
                       + [{'action':action,'resource':'*','effect':'deny'} for action in
                          ('tool.use','mcp.use','skill.use','plugin.use','websearch.use')]}


_PRIVATE_ENV_FOLDERS = (('HOME','home'), ('XDG_CONFIG_HOME','xdg-config'),
                        ('XDG_DATA_HOME','xdg-data'), ('XDG_CACHE_HOME','xdg-cache'),
                        ('XDG_STATE_HOME','xdg-state'), ('TMPDIR','tmp'),
                        ('XDG_RUNTIME_DIR','xdg-runtime'))


def _fixture_environment(root):
    env = {'PATH':'/usr/bin:/bin', 'LANG':'C.UTF-8', 'TERM':'dumb',
           'OPENCODE_CONFIG':str(root/'config'/'opencode.json'), 'OPENCODE_CONFIG_DIR':str(root/'config'),
           'OPENCODE_DISABLE_AUTOUPDATE':'true', 'OPENCODE_DISABLE_LSP':'true',
           'OPENCODE_DISABLE_DEFAULT_PLUGINS':'true'}
    env.update((key,str(root/name)) for key,name in _PRIVATE_ENV_FOLDERS)
    return env


def _prepare(root, create_session=False):
    root.chmod(0o711)
    runtime = root/'opencode'
    with RUNTIME.open('rb') as src, runtime.open('xb') as dst:
        shutil.copyfileobj(src, dst, 1024*1024)
    runtime.chmod(0o555)
    _check_runtime(runtime)
    config_dir = root/'config'
    config_dir.mkdir(mode=0o755)
    config = config_dir/'opencode.json'
    config.write_text(json.dumps(_session_config() if create_session else _config()), encoding='utf-8')
    config.chmod(0o444)
    env = _fixture_environment(root)
    for _, name in _PRIVATE_ENV_FOLDERS:
        folder = root/name
        folder.mkdir(mode=0o700)
        os.chown(folder, UID, UID)
    work=root/'work'
    work.mkdir(mode=0o700)
    os.chown(work, UID, UID)
    return runtime, work, env


def project_diagnostic_mount_flags(raw, private_root, observed_devices=None):
    """Pure mountinfo projection, not actual path/DAC/Landlock or execution proof.

    Call only from a separately approved diagnostic observer in the same mount
    namespace, after independently verifying direct existing root/temp paths.
    No path, source name, mount ID or parser exception is exported.
    """
    keys = ('private_root', 'private_tmp', 'system_tmp')
    unknown = {key: {'exec_by_mount_flags': None, 'write_by_mount_flags': None} for key in keys}
    result = {'status': 'UNKNOWN', 'mount_flags': unknown, 'path_identity_verified': False,
              'native_execution_verified': False, 'dispatch_allowed': False}
    def decode_path(value):
        if re.search(r'\\(?!040|011|012|134)', value):
            raise ValueError('unknown mount escape')
        value = re.sub(r'\\(040|011|012|134)', lambda m: chr(int(m[1], 8)), value)
        if not value.startswith('/') or (value != '/' and any(p in ('', '.', '..') for p in value[1:].split('/'))):
            raise ValueError('noncanonical mount path')
        return value
    def options(value):
        values = value.split(',')
        if (not values or any(not v for v in values) or len(values) != len(set(values))
                or len({'ro', 'rw'} & set(values)) != 1 or {'exec', 'noexec'} <= set(values)):
            raise ValueError('ambiguous mount options')
        return set(values)
    def under(path, mount):
        return mount == '/' or path == mount or path.startswith(mount + '/')
    try:
        if (type(private_root) is not str or not re.fullmatch(r'/tmp/eaa-acp-[0-9a-f]{16}', private_root)
                or type(raw) is not bytes or not 0 < len(raw) <= 1024*1024 or not raw.endswith(b'\n')
                or any(c < 32 and c != 10 or c == 127 for c in raw)):
            return result
        lines = raw.decode('utf-8', errors='strict')[:-1].split('\n')
        if len(lines) > 4096:
            return result
        mounts = {}
        for line in lines:
            if not line or len(line) > 16384 or line.count(' - ') != 1:
                return result
            left, right = (part.split(' ') for part in line.split(' - '))
            if (len(left) < 6 or len(right) != 3 or any(not f for f in left+right)
                    or not all(re.fullmatch(r'[1-9][0-9]{0,9}', f) for f in left[:2])
                    or left[0] == left[1] or left[0] in mounts
                    or not re.fullmatch(r'[0-9]{1,10}:[0-9]{1,10}', left[2])):
                return result
            decode_path(left[3])  # filesystem root (not necessarily namespace root)
            point = decode_path(left[4])
            opts, superopts = options(left[5]), options(right[2])
            mounts[left[0]] = (left[1], point, opts, superopts, left[2])
        values = {}
        for key, path in zip(keys, (private_root, private_root+'/tmp', '/tmp')):
            matches = [(ident, row) for ident, row in mounts.items() if under(path, row[1])]
            # A stacked mount anywhere on the target's ancestry could hide a
            # more-specific child mount. Do not guess visibility/order.
            if (not matches or len({row[1] for _, row in matches}) != len(matches)
                    or sum(row[1] == '/' for _, row in matches) != 1):
                return result
            ident, selected = max(matches, key=lambda pair: len(pair[1][1]))
            # Check every relevant parent link reaches the sole namespace root;
            # a root's parent may be outside the visible namespace.
            for identity, row in matches:
                seen = {identity}
                while row[1] != '/':
                    parent = row[0]
                    if parent in seen or parent not in mounts:
                        return result
                    seen.add(parent)
                    above = mounts[parent]
                    if above[1] == row[1] or not under(row[1], above[1]):
                        return result
                    row = above
                # Device equality alone cannot disambiguate same-device bind
                # mounts. Selected ancestry must contain every relevant prefix;
                # a skipped prefix may be hidden by an overmount.
                if identity == ident and seen != {mount_id for mount_id, _ in matches}:
                    return result
            if observed_devices is not None and (type(observed_devices) is not dict or set(observed_devices)!=set(keys) or observed_devices[key]!=selected[4]):
                return result
            opts, superopts = selected[2:4]
            values[key] = {'exec_by_mount_flags': 'noexec' not in opts and 'noexec' not in superopts,
                           'write_by_mount_flags': 'rw' in opts and 'rw' in superopts}
        return {**result, 'status': 'MOUNT_FLAGS_ONLY', 'mount_flags': values}
    except (ValueError, UnicodeError):
        return result


MOUNT_DIAGNOSTIC_MARKER = 'ONE_OFFLINE_MOUNT_OBSERVATION_ONLY'


def _require_mount_diagnostic_guest():
    # No ACP opt-in on this mode: ordinary native ACP entrypoints remain denied.
    from tools.ai_forge.tests.test_governor_lifecycle import _require_isolated_guest
    from tools.ai_forge.tests.test_eaa_opencode_native import OPT_IN as ACP_OPT_IN
    if (os.environ.get(MOUNT_DIAGNOSTIC_OPT_IN) != MOUNT_DIAGNOSTIC_MARKER
            or any(os.environ.get(key) for key in (ACP_OPT_IN, NATIVE_OPT_IN, SESSION_OPT_IN,
                    OFFER_OPT_IN, DENY_TEXT_OPT_IN, 'AIOS_EAA_NATIVE_WRITE_SCOPE'))):
        raise RuntimeError('separate read-only diagnostic authorization required')
    _require_isolated_guest()


def _observe_existing_mount_diagnostic(private_root):
    """Existing prepared fixture only; no mkdir, writes, worker or network."""
    if type(private_root) is not str or not re.fullmatch(r'/tmp/eaa-acp-[0-9a-f]{16}',private_root):
        raise ValueError('invalid fixed diagnostic scope')
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
    names=('/', 'tmp', private_root.rsplit('/',1)[1], 'tmp')
    handles=[]
    def identity(info):
        if not stat.S_ISDIR(info.st_mode) or info.st_ino<=0:
            raise RuntimeError('direct diagnostic directory required')
        return (info.st_dev,info.st_ino,info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode))
    def read_mounts():
        with open('/proc/self/mountinfo','rb') as stream:
            return stream.read(1024*1024+1)
    try:
        for name in names:
            handles.append(os.open(name,flags,**({'dir_fd':handles[-1]} if handles else {})))
        saved=[identity(os.fstat(fd)) for fd in handles]
        if (len({i[:2] for i in saved})!=4 or saved[0][2]!=0 or saved[1][2]!=0 or not saved[1][4]&stat.S_ISVTX
                or saved[2][2:]!=(0,0,0o711) or saved[3][2:]!=(UID,UID,0o700)):
            raise RuntimeError('unexpected diagnostic directory metadata')
        def recheck():
            for i,fd in enumerate(handles):
                named=os.stat(names[i],follow_symlinks=False,**({'dir_fd':handles[i-1]} if i else {}))
                if identity(os.fstat(fd))!=saved[i] or identity(named)!=saved[i]:
                    raise RuntimeError('diagnostic directory changed')
        recheck(); first=read_mounts(); recheck(); second=read_mounts(); recheck()
        if first!=second:
            raise RuntimeError('mount snapshot changed')
        def device(index):
            return f'{os.major(saved[index][0])}:{os.minor(saved[index][0])}'
        devices={'private_root':device(2),'private_tmp':device(3),'system_tmp':device(1)}
        result=project_diagnostic_mount_flags(first,private_root,devices)
        planned=_fixture_environment(Path(private_root))
        # Do not export ambient environment or the planned path values. This
        # describes the actual shared source projection, not a worker env.
        result.update(path_identity_verified=True, planned_environment={
            'tmpdir_matches_private_tmp':planned.get('TMPDIR')==private_root+'/tmp',
            'bun_tmpdir_present':'BUN_TMPDIR' in planned,
            'worker_environment_observed':False}, diagnostic_only=True)
        return result
    finally:
        for fd in reversed(handles):
            os.close(fd)


def mount_diagnostic_main(argv):
    """Explicit read-only entry for an already-prepared offline guest."""
    # A missing/invalid guard, root, mount observation or cleanup yields HOLD.
    try:
        if len(argv)!=2 or argv[0]!='--mount-diagnostic-only':
            raise ValueError('diagnostic scope required')
        _require_mount_diagnostic_guest()
        result=_observe_existing_mount_diagnostic(argv[1])
        result['decision']='HOLD'
        print(json.dumps(result,sort_keys=True),flush=True)
        return 0 if result['status']=='MOUNT_FLAGS_ONLY' else 1
    except (OSError,ValueError,RuntimeError,AttributeError):
        print(json.dumps({'status':'UNKNOWN','decision':'HOLD','diagnostic_only':True,
                          'native_execution_verified':False,'dispatch_allowed':False}),flush=True)
        return 1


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


def _capture(child, deadline, response_id=1, output_limit=MAX_OUTPUT, *, failure_output=None):
    """Drain bounded stdout/stderr without blocking on fragmented responses.

    An optional private failure sink retains already-captured bytes for a
    caller's diagnostic only. It never makes a failed capture successful.
    """
    streams = {'stdout': bytearray(), 'stderr': bytearray()}
    try:
        with selectors.DefaultSelector() as selector:
            for name in streams:
                pipe = getattr(child, name)
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, selectors.EVENT_READ, name)
            while selector.get_map():
                remaining = deadline-time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('ACP response deadline')
                # After a complete line, allow a bounded quiet window for additional
                # frames; no requests are sent in response to any received frame.
                complete = any(type(obj.get('id')) is int and obj['id']==response_id
                               for obj in (_frame(bytes(line)+b'\n') for line in
                                           streams['stdout'].split(b'\n')[:-1]))
                ready = selector.select(min(remaining, 0.25) if complete else remaining)
                if not ready and complete:
                    break
                for key, _ in ready:
                    data = os.read(key.fileobj.fileno(), 4096)
                    if not data:
                        selector.unregister(key.fileobj)
                        continue
                    stream = streams[key.data]
                    if len(stream)+len(data)>output_limit:
                        raise RuntimeError('bounded ACP output exceeded')
                    stream.extend(data)
    except Exception:
        # Keep the original error and traceback. In particular _frame may
        # reject a complete malformed line before _capture can return.
        if failure_output is not None:
            try:
                failure_output.update({k:bytes(v) for k,v in streams.items()})
            except Exception:
                pass  # diagnostic retention must not replace the gate error
        raise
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


def _exchange_session(child,cg,identity,runtime_key,tree,handles,output,work,deadline):
    # Revalidate init even if the caller believes it matched. The only possible
    # second request is derived from the validated private workspace.
    _validate_initialize(output['stdout'])
    if output['stderr']:
        raise RuntimeError('verified initialization required before session')

    def check_tree():
        if (_native_tree_snapshot(cg,child,identity,runtime_key)!=tree
                or any(_pidfd_exited(fd,0) for fd in handles)):
            raise RuntimeError('native tree changed during session exchange')
        _final_resources(cg)

    check_tree()
    wire=_wire(staged_requests(str(work))[1])
    if time.monotonic()>=deadline or child.stdin.write(wire)!=len(wire):
        raise RuntimeError('session request failed or deadline exceeded')
    captured=_capture(child,deadline,2,
        MAX_OUTPUT-max(len(output['stdout']),len(output['stderr'])))
    try:
        if captured['stderr']:
            raise ValueError('unexpected native session stderr')
        sid=validate_native_session(output['stdout'],captured['stdout'])['session_id']
        check_tree()
    except (ValueError,TypeError,KeyError,RecursionError,RuntimeError,OSError):
        print('EAA_NATIVE_SESSION_DIAGNOSTIC='+json.dumps(
            _post_capture_status(child,cg,identity,captured)),flush=True)
        raise
    return sid,captured


def run_native_initialize():
    return _run_native(False)


def run_native_session():
    return _run_native(True)


def _run_native(create_session):
    require_native_guest(create_session)  # before filesystem, cgroup, or child mutation
    _check_private_runtime()
    base=Path('/sys/fs/cgroup')
    if not {'memory','pids'} <= set((base/'cgroup.subtree_control').read_text().split()):
        raise RuntimeError('required controllers unavailable')
    root=Path('/tmp')/('eaa-acp-'+uuid.uuid4().hex[:16])
    root.mkdir(mode=0o700)
    try:
        runtime,work,env=_prepare(root,create_session)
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
            requests=staged_requests(str(work))
            request=requests[0]  # initialize first; never prompt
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
            session_output=None
            session_id=None
            if create_session:
                if not matched or output['stderr']:
                    raise RuntimeError('verified initialization required before session')
                session_id,session_output=_exchange_session(
                    child,cg,identity,runtime_key,tree,handles,output,work,start+DEADLINE_S)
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
        return {'scope':'native_offline_session_only' if create_session else 'native_offline_initialize_only',
                'decision':'HOLD','initialize_identity_matched':matched,
                'session_created':bool(session_id) if create_session else False,
                'session_id':session_id,'tool_permissions_verified':False,
                'prompt_sent':False,
                'session_stdout_b64':base64.b64encode(session_output['stdout']).decode('ascii') if session_output else None,
                'dispatch_allowed':False,'release_evidence':False,
                'provider_requests_verified':False,'request_count':2 if create_session else 1,
                'acp_control_request_count':2 if create_session else 1,
                'provider_request_budget':project_request_budget(request_limit=1),'elapsed_s':elapsed,
                'peak_cgroup_bytes':final_peak,'runtime_sha256':RUNTIME_SHA256,'owned_cleanup':True,
                'process_tree':tree,'pidfd_exit_verified':True,
                'stdout_b64':base64.b64encode(output['stdout']).decode('ascii'),
                'stderr_b64':base64.b64encode(output['stderr']).decode('ascii')}
    finally:
        # Only the randomly named, controller-created disposable guest tree.
        shutil.rmtree(root)


class NativeControllerTests(unittest.TestCase):
    def test_missing_native_opt_in_stops_before_guest_or_runtime(self):
        with patched_environment({NATIVE_OPT_IN:''}), patch(__name__+'.require_guest') as guard, patch(__name__+'._check_private_runtime') as runtime:
            with self.assertRaises(RuntimeError):
                run_native_initialize()
            guard.assert_not_called()
            runtime.assert_not_called()

    def test_session_requires_separate_exclusive_opt_in(self):
        for env in ({NATIVE_OPT_IN:NATIVE_MARKER,SESSION_OPT_IN:''},
                    {NATIVE_OPT_IN:NATIVE_MARKER,SESSION_OPT_IN:SESSION_MARKER},
                    {NATIVE_OPT_IN:'',SESSION_OPT_IN:'wrong'}):
            with patched_environment(env), patch(__name__+'.require_guest') as guard:
                with self.assertRaises(RuntimeError):
                    run_native_session()
                guard.assert_not_called()
        with patched_environment({NATIVE_OPT_IN:'',SESSION_OPT_IN:SESSION_MARKER}), \
                patch(__name__+'.require_guest',side_effect=RuntimeError('guard')) as guard:
            with self.assertRaisesRegex(RuntimeError,'guard'):
                run_native_session()
            guard.assert_called_once_with()

    def test_native_session_configuration_is_closed_and_single_choice(self):
        cfg=_session_config()
        self.assertEqual(cfg['model'],MODEL)
        self.assertEqual(cfg['default_agent'],ROLE)
        self.assertEqual(set(cfg['providers']),{'fixture-local'})
        self.assertEqual(set(cfg['providers']['fixture-local']['models']),{'fixture-model'})
        self.assertEqual(cfg['providers']['fixture-local']['settings']['baseURL'],'http://127.0.0.1:1/v1')
        self.assertEqual(cfg['permissions'],[{'action':'*','resource':'*','effect':'deny'}])
        self.assertEqual({name for name,agent in cfg['agents'].items() if not agent.get('disabled')},{ROLE})
        self.assertIn({'action':'tool.use','resource':'*','effect':'deny'},cfg['policies'])
        self.assertIn({'action':'mcp.use','resource':'*','effect':'deny'},cfg['policies'])
        self.assertEqual(cfg['update'],'disable')
        self.assertFalse(cfg['warming'])
        self.assertFalse(cfg['compaction']['auto'])

    def test_session_exchange_checks_prior_response_and_tree_before_write(self):
        from unittest.mock import Mock
        from tools.ai_forge.tests.test_eaa_opencode_native import _fixture_frames
        init,session=map(_wire,_fixture_frames())
        child=Mock()
        wire=_wire(staged_requests('/tmp/eaa-acp-0123456789abcdef/work')[1])
        tree={42:{}}
        output={'stdout':init,'stderr':b''}
        args=(child,None,None,None,tree,[10],output,
              '/tmp/eaa-acp-0123456789abcdef/work',time.monotonic()+10)
        child.stdin.write.return_value=len(wire)
        with patch(__name__+'._native_tree_snapshot',return_value=tree), \
                patch(__name__+'._pidfd_exited',return_value=False), \
                patch(__name__+'._final_resources'), \
                patch(__name__+'._capture',return_value={'stdout':session,'stderr':b''}) as capture:
            self.assertEqual(_exchange_session(*args)[0],'ses_fixture')
            child.stdin.write.assert_called_once_with(wire)
            self.assertEqual(capture.call_args.args[2],2)
        for before in ({'stdout':b'bad','stderr':b''},{'stdout':init,'stderr':b'error'}):
            child.reset_mock()
            with self.assertRaises((ValueError,RuntimeError)):
                _exchange_session(*args[:6],before,*args[7:])
            child.stdin.write.assert_not_called()
        child.reset_mock()
        with patch(__name__+'._native_tree_snapshot',return_value={43:{}}), self.assertRaises(RuntimeError):
            _exchange_session(*args)
        child.stdin.write.assert_not_called()
        with patch(__name__+'._native_tree_snapshot',return_value=tree), \
                patch(__name__+'._pidfd_exited',return_value=True), self.assertRaises(RuntimeError):
            _exchange_session(*args)
        child.stdin.write.assert_not_called()

    def test_wrong_guest_stops_before_runtime_or_worker(self):
        with patched_environment({NATIVE_OPT_IN:NATIVE_MARKER}), patch(__name__+'.require_guest',side_effect=RuntimeError('guard')), patch(__name__+'._check_private_runtime') as runtime, patch.object(subprocess,'Popen') as launch:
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

    def test_diagnostic_mount_flags_are_exact_bounded_and_non_authorizing(self):
        root='/tmp/eaa-acp-0123456789abcdef'
        row0=b'10 1 8:1 / / rw,relatime - ext4 /dev/vda rw\n'
        row1=b'20 10 0:42 / /tmp rw,noexec - tmpfs tmpfs rw\n'
        row2=('30 20 8:1 /fixture '+root+' rw,relatime - ext4 /dev/vda rw\n').encode()
        row3=('40 30 8:1 /fixture/sub '+root+'/tmp ro,noexec - ext4 /dev/vda rw\n').encode()
        good=project_diagnostic_mount_flags(row0+row1+row2+row3,root)
        self.assertEqual(good['status'],'MOUNT_FLAGS_ONLY')
        self.assertEqual(good['mount_flags'],{'private_root':{'exec_by_mount_flags':True,'write_by_mount_flags':True},
            'private_tmp':{'exec_by_mount_flags':False,'write_by_mount_flags':False},
            'system_tmp':{'exec_by_mount_flags':False,'write_by_mount_flags':True}})
        self.assertFalse(good['path_identity_verified']); self.assertFalse(good['native_execution_verified']); self.assertFalse(good['dispatch_allowed'])
        devices={'private_root':'8:1','private_tmp':'8:1','system_tmp':'0:42'}
        self.assertEqual(project_diagnostic_mount_flags(row0+row1+row2+row3,root,devices),good)
        # All paths still use the same device IDs, but selected mount ancestry
        # skips a more general visible prefix. Never guess which mount is live.
        skipped_parent = (row0+row1+row2+row3.replace(b'40 30',b'40 20'))
        self.assertEqual(project_diagnostic_mount_flags(skipped_parent,root,devices)['status'],'UNKNOWN')
        same_device_tmp = row1.replace(b'0:42',b'8:1')
        same_devices = dict(devices,system_tmp='8:1')
        skipped_tmp = row0+same_device_tmp+row2.replace(b'30 20',b'30 10')+row3
        result=project_diagnostic_mount_flags(skipped_tmp,root,same_devices)
        self.assertEqual(result['status'],'UNKNOWN')
        self.assertFalse(result['dispatch_allowed'])
        devices['private_tmp']='0:42'
        self.assertEqual(project_diagnostic_mount_flags(row0+row1+row2+row3,root,devices)['status'],'UNKNOWN')
        self.assertNotIn(root,json.dumps(good)); self.assertNotIn('/dev/vda',json.dumps(good))
        # Mount prefix boundary, and valid encoded unrelated mount path.
        siblings=b'50 20 8:1 /fixture /tmp/other\\040name rw - ext4 /dev/vda rw\n'
        siblings+=('60 20 8:1 /fixture '+root+'-other ro,noexec - ext4 /dev/vda ro\n').encode()
        self.assertEqual(project_diagnostic_mount_flags(row0+row1+row2+row3+siblings,root),good)
        self.assertEqual(project_diagnostic_mount_flags(row0+row1,root)['mount_flags']['private_tmp'],good['mount_flags']['system_tmp'])
        # Read-only superblock cannot be made writable by a per-mount rw flag.
        self.assertFalse(project_diagnostic_mount_flags(row0.replace(b'/dev/vda rw',b'/dev/vda ro'),root)['mount_flags']['private_tmp']['write_by_mount_flags'])
        for bad in (None,b'',row0[:-1], row0+b'\n', row0+b'x'*(1024*1024),row0.replace(b'rw,relatime',b'rw,ro'),
                    row0.replace(b'rw,relatime',b'rw,exec,noexec'),row0.replace(b'8:1',b'bad'),row0.replace(b'/dev/vda',b'\xff'),
                    row0+row1+row1,row0+row1+row2+row2.replace(b'30 20',b'31 30'),row0+row2,
                    row0+row1+row2.replace(b'30 20',b'30 999'),row1,row0+row1.replace(b'/tmp ',b'/tmp\\999 '),
                    row0+row1.replace(b'/tmp ',b'/tmp/../tmp '),row0+row1.replace(b'20 10',b'20 20')):
            with self.subTest(kind=type(bad).__name__):
                unknown=project_diagnostic_mount_flags(bad,root)
                self.assertEqual(unknown['status'],'UNKNOWN')
                self.assertTrue(all(v is None for fields in unknown['mount_flags'].values() for v in fields.values()))
                self.assertFalse(unknown['dispatch_allowed'])
        for bad_path in ('/tmp','/tmp/eaa-acp-0123456789abcdef/../other','/tmp/eaa-acp-denied-0123456789abcdef',None):
            self.assertEqual(project_diagnostic_mount_flags(row0,bad_path)['status'],'UNKNOWN')

    def test_mount_diagnostic_entry_guard_and_shared_environment_no_launch(self):
        root='/tmp/eaa-acp-0123456789abcdef'
        planned=_fixture_environment(Path(root))
        self.assertEqual(planned['TMPDIR'],str(Path(root)/'tmp'))
        self.assertNotIn('BUN_TMPDIR',planned)
        with (patched_environment({},clear=True),patch(__name__+'._observe_existing_mount_diagnostic') as observe,
              patch.object(subprocess,'Popen') as launch,patch.object(Path,'mkdir') as mkdir,
              patch('builtins.print')):
            self.assertEqual(mount_diagnostic_main(['--mount-diagnostic-only',root]),1)
            observe.assert_not_called(); launch.assert_not_called(); mkdir.assert_not_called()
        for conflict in (NATIVE_OPT_IN,SESSION_OPT_IN,OFFER_OPT_IN,DENY_TEXT_OPT_IN,'AIOS_EAA_NATIVE_WRITE_SCOPE','AIOS_EAA_OPENCODE_FIXTURE'):
            with (patched_environment({MOUNT_DIAGNOSTIC_OPT_IN:MOUNT_DIAGNOSTIC_MARKER,conflict:'yes'},clear=True),
                  patch(__name__+'._observe_existing_mount_diagnostic') as observe,patch('builtins.print')):
                self.assertEqual(mount_diagnostic_main(['--mount-diagnostic-only',root]),1)
                observe.assert_not_called()
        result={'status':'MOUNT_FLAGS_ONLY','dispatch_allowed':False,'native_execution_verified':False}
        with (patch(__name__+'._require_mount_diagnostic_guest') as guard,
              patch(__name__+'._observe_existing_mount_diagnostic',return_value=result) as observe,
              patch.object(subprocess,'Popen') as launch,patch.object(Path,'mkdir') as mkdir,patch('builtins.print') as report):
            self.assertEqual(mount_diagnostic_main(['--mount-diagnostic-only',root]),0)
            guard.assert_called_once_with();observe.assert_called_once_with(root)
            launch.assert_not_called();mkdir.assert_not_called()
            self.assertEqual(json.loads(report.call_args.args[0])['decision'],'HOLD')
            self.assertNotIn(root,report.call_args.args[0])

    def test_mount_diagnostic_observer_retains_paths_and_rejects_replacement(self):
        from types import SimpleNamespace
        from io import BytesIO
        root='/tmp/eaa-acp-0123456789abcdef'
        mounts=b'10 1 8:1 / / rw - ext4 /dev/vda rw\n'
        def info(i):
            mode=(0o755,0o1777,0o711,0o700)[i]
            return SimpleNamespace(st_mode=stat.S_IFDIR|mode,st_dev=8,st_ino=100+i,st_uid=UID if i==3 else 0,st_gid=UID if i==3 else 0)
        names=('/', 'tmp', root.rsplit('/',1)[1], 'tmp')
        def named(name,**kw):
            i=kw.get('dir_fd',9)-9
            self.assertEqual(name,names[i]);self.assertFalse(kw['follow_symlinks'])
            return info(i)
        with (patch.object(os,'O_DIRECTORY',1,create=True),patch.object(os,'O_NOFOLLOW',2,create=True),
              patch.object(os,'O_CLOEXEC',4,create=True),patch.object(os,'major',return_value=8,create=True),
              patch.object(os,'minor',return_value=1,create=True),patch.object(os,'open',side_effect=[10,11,12,13]) as opened,
              patch.object(os,'fstat',side_effect=lambda fd: info(fd-10)),patch.object(os,'stat',side_effect=named),
              patch.object(os,'close') as closed,patch('builtins.open',side_effect=[BytesIO(mounts),BytesIO(mounts)]),
              patch.object(subprocess,'Popen') as launch):
            result=_observe_existing_mount_diagnostic(root)
            self.assertEqual(result['status'],'MOUNT_FLAGS_ONLY')
            self.assertTrue(result['path_identity_verified'])
            self.assertFalse(result['planned_environment']['worker_environment_observed'])
            self.assertEqual([x.args[0] for x in opened.call_args_list],list(names))
            self.assertEqual([x.args[0] for x in closed.call_args_list],[13,12,11,10]);launch.assert_not_called()
        with (patch.object(os,'O_DIRECTORY',1,create=True),patch.object(os,'O_NOFOLLOW',2,create=True),
              patch.object(os,'O_CLOEXEC',4,create=True),patch.object(os,'open',side_effect=[10,11,12,13]),
              patch.object(os,'fstat',side_effect=lambda fd: info(fd-10)),patch.object(os,'stat',return_value=info(3)),
              patch.object(os,'close') as closed,patch('builtins.open') as mounts_read):
            with self.assertRaises(RuntimeError):_observe_existing_mount_diagnostic(root)
            mounts_read.assert_not_called();self.assertEqual([x.args[0] for x in closed.call_args_list],[13,12,11,10])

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


@unittest.skipUnless(os.environ.get(SESSION_OPT_IN)==SESSION_MARKER,
                     'requires separately authorized offline native session')
class NativeSessionFixture(unittest.TestCase):
    def test_native_session_no_prompt(self):
        receipt=run_native_session()
        print('\nEAA_NATIVE_SESSION='+json.dumps(receipt),flush=True)
        self.assertTrue(receipt['session_created'])
        self.assertFalse(receipt['prompt_sent'])
        self.assertFalse(receipt['tool_permissions_verified'])
        self.assertEqual(receipt['request_count'],2)
        self.assertEqual(receipt['acp_control_request_count'],2)
        self.assertIsNone(receipt['provider_request_budget']['observed_provider_attempts'])


if __name__ == '__main__':
    raise SystemExit(mount_diagnostic_main(sys.argv[1:]))
