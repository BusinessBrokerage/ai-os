"""Zero-inference native retention control; never model fit or dispatch evidence."""
from scripts.ci_test_env import patched_environment
import json
import os
from pathlib import Path
import re
import select
import stat
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

from tools.ai_forge.tests.test_governor_lifecycle import _require_isolated_guest

OPT_IN = 'AIOS_EAA_F11_RETENTION'
MARKER = 'ONE_OFFLINE_RETENTION_CONTROL_NO_MODEL'
INSTANCE = 'AIOS_GOVERNOR_LIFECYCLE_INSTANCE'
CAP = 1800 * 1024 * 1024
UID = 65534
PIDS = 16
DEADLINE_S = 15
SLEEP = Path('/usr/bin/sleep')
PYTHON = Path('/usr/bin/python3')
MAX_FRAME = 128
ACK = b'A\n'
# Fixed source comes from the reviewed Git blob; no command or code is supplied
# through the pipe. Wrapper waits after reaping only its own fixed child.
WRAPPER = '''import os, subprocess, sys
assert os.getuid()==65534 and os.getgid()==65534
child=subprocess.Popen(['/usr/bin/sleep','3'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
os.write(1,('READY %d %d\\n'%(os.getpid(),child.pid)).encode('ascii'))
rc=child.wait(timeout=8)
os.write(1,('DONE %d\\n'%rc).encode('ascii'))
assert rc==0 and sys.stdin.buffer.read(3)==b'A\\n'
'''
FIELDS = ('LoadState', 'ActiveState', 'SubState', 'ControlGroup', 'MainPID',
          'ExecMainCode', 'ExecMainStatus', 'Result')


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def require_control_guest():
    require(os.environ.get(OPT_IN) == MARKER, 'separate control-only opt-in required')
    _require_isolated_guest()  # exact NoCloud, offline, two disks, 1 GiB guest
    instance = os.environ.get(INSTANCE, '')
    require(re.fullmatch(r'governor-lifecycle-[0-9a-f]{40}', instance),
            'exact reviewed commit instance required')
    return 'governor-f11-retention-' + instance[-40:][:12] + '.service'


def command(unit):
    require(re.fullmatch(r'governor-f11-retention-[0-9a-f]{12}\.service', unit),
            'invalid fixed unit')
    return ['systemd-run', '--unit='+unit, '--wait', '--pipe',
            '--property=User=nobody', '--property=Group=nogroup',
            '--property=RemainAfterExit=no', '--property=KillMode=control-group',
            '--property=MemoryMax=1800M', '--property=MemorySwapMax=0',
            '--property=MemoryAccounting=yes', '--property=TasksMax=16',
            '--property=CPUQuota=200%', '--property=RuntimeMaxSec=90',
            '--property=PrivateNetwork=yes', '--property=PrivateDevices=yes',
            '--property=ProtectSystem=strict', '--property=ProtectHome=yes',
            '--property=NoNewPrivileges=yes', '--property=CapabilityBoundingSet=',
            '--property=RestrictSUIDSGID=yes', '--property=LimitFSIZE=1048576',
            '--property=WorkingDirectory=/tmp', '--', '/usr/bin/python3', '-I', '-B', '-c', WRAPPER]


def read_bounded(path, limit=8192):
    with Path(path).open('rb') as f:
        data = f.read(limit+1)
    require(len(data) <= limit, 'observation too large')
    return data.decode('utf-8', 'strict').strip()


def parse_fields(data):
    require(type(data) is bytes and len(data) <= 2048, 'unit output bound')
    rows = [line.split('=', 1) for line in data.decode('utf-8', 'strict').splitlines()]
    require(all(len(row) == 2 for row in rows), 'invalid unit field')
    result = dict(rows)
    require(len(rows) == len(result) and set(result) == set(FIELDS), 'unit fields')
    return result


def unit_state(unit):
    args = ['systemctl', '--no-pager', 'show', unit]
    for key in FIELDS:
        args.extend(('-p', key))
    # Fixed trusted systemctl fields; never runtime/model output.
    proc = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=4)
    result = parse_fields(proc.stdout)
    require(proc.returncode == 0 or result['LoadState'] == 'not-found', 'unit show failure')
    return result


def counters(text):
    rows = [line.split() for line in text.splitlines()]
    require(all(len(row) == 2 and re.fullmatch(r'[0-9]+', row[1]) for row in rows),
            'invalid resource counter')
    result = {key: int(value) for key, value in rows}
    require(len(result) == len(rows), 'duplicate resource counter')
    return result


def check_caps(cg):
    require(read_bounded(cg/'memory.max') == str(CAP)
            and read_bounded(cg/'memory.swap.max') == '0'
            and read_bounded(cg/'pids.max') == str(PIDS), 'cgroup caps')


def check_events(memory, pids):
    require(all(memory.get(key) == 0 for key in ('oom', 'oom_kill', 'max'))
            and pids.get('max') == 0, 'unverified or breached resource counters')


def members(cg):
    value = read_bounded(cg/'cgroup.procs')
    require(not value or re.fullmatch(r'[0-9]+(?:\n[0-9]+)*', value), 'invalid cgroup members')
    return set(map(int, value.splitlines()))


def running_state(state, expected_group, pid):
    require(state['ActiveState']=='active' and state['SubState']=='running'
            and state['MainPID']==str(pid) and state['ControlGroup']==expected_group,
            'active wrapper unit identity not established')


def final_observation(cg, state, expected_group, wrapper_pid):
    # The fixed supervisor keeps the unit alive until the controller acknowledges.
    # Counters are final for the reaped fixed child, including wrapper overhead;
    # they are NOT sampled after the wrapper's own exit.
    running_state(state, expected_group, wrapper_pid)
    require(cg.is_dir(), 'retained cgroup disappeared')
    require(members(cg)=={wrapper_pid}
            and counters(read_bounded(cg/'cgroup.events')).get('populated')==1,
            'unexpected remaining processes after fixed child exit')
    check_caps(cg)
    peak = int(read_bounded(cg/'memory.peak'))
    memory = counters(read_bounded(cg/'memory.events'))
    pids = counters(read_bounded(cg/'pids.events'))
    check_events(memory, pids)
    require(0 < peak <= CAP, 'invalid final memory peak')
    return {'memory_peak_bytes': peak, 'memory_events': memory, 'pids_events': pids}


def parse_ready(frame):
    require(type(frame) is bytes and len(frame)<=MAX_FRAME, 'invalid READY bound')
    match=re.fullmatch(rb'READY ([0-9]{1,10}) ([0-9]{1,10})\n',frame)
    require(match is not None, 'invalid READY frame')
    wrapper_pid, worker_pid=map(int,match.groups())
    require(1<wrapper_pid<2**31 and 1<worker_pid<2**31 and wrapper_pid!=worker_pid,
            'invalid READY PID identities')
    return wrapper_pid, worker_pid


def read_frame(stream, deadline):
    fd=stream.fileno(); poll=select.poll(); poll.register(fd,select.POLLIN)
    output=bytearray()
    while len(output)<MAX_FRAME:
        left=deadline-time.monotonic()
        require(left>0,'wrapper protocol deadline')
        events=poll.poll(max(1,int(left*1000)))
        require(events and not any(mask & (select.POLLERR|select.POLLNVAL) for _,mask in events),
                'wrapper pipe unavailable')
        byte=os.read(fd,1)
        require(bool(byte),'wrapper frame EOF')
        output.extend(byte)
        if byte==b'\n': return bytes(output)
    raise RuntimeError('wrapper frame exceeds bound')


def require_pipe_eof(stream,deadline):
    fd=stream.fileno(); poll=select.poll(); poll.register(fd,select.POLLIN)
    left=deadline-time.monotonic(); require(left>0,'wrapper EOF deadline')
    events=poll.poll(max(1,int(left*1000)))
    require(events and not any(mask & (select.POLLERR|select.POLLNVAL) for _,mask in events),
            'wrapper EOF unavailable')
    require(os.read(fd,1)==b'','unexpected trailing wrapper bytes')


def acknowledge(stream):
    require(stream.write(ACK)==len(ACK),'partial wrapper acknowledgment')
    stream.flush()
    stream.close()  # wrapper accepts exactly ACK+EOF, no trailing bytes


def pidfd_exited(fd):
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    events = poll.poll(0)
    require(not any(mask & (select.POLLERR | select.POLLNVAL) for _, mask in events),
            'invalid pidfd event')
    return any(mask & select.POLLIN for _, mask in events)


def check_worker(pid, image, parent=None):
    require(pid > 1, 'invalid worker PID')
    proc = Path('/proc')/str(pid)
    info = (proc/'exe').stat()
    require((info.st_dev, info.st_ino)==image, 'worker executable identity')
    status = dict(line.split(':', 1) for line in read_bounded(proc/'status').splitlines() if ':' in line)
    require(status.get('Uid', '').split()==[str(UID)]*4
            and status.get('Gid', '').split()==[str(UID)]*4
            and status.get('NoNewPrivs', '').strip()=='1'
            and int(status.get('CapEff', '1').strip(), 16)==0, 'worker privilege identity')
    if parent is not None:
        require(status.get('PPid','').strip()==str(parent),'fixed worker parent identity')


def unit_absent(state,cg,handles):
    """Only a fully observed absent unit and both exited PIDFDs permit skip."""
    return (state.get('LoadState')=='not-found' and state.get('ActiveState')=='inactive'
            and state.get('MainPID')=='0' and state.get('ControlGroup')==''
            and not cg.exists() and len(handles)==2
            and all(pidfd_exited(fd) for fd in handles))


def stop_owned_unit(unit,cg,handles):
    # The unique unit was verified absent before launch. If absence cannot be
    # established, still try stopping this exact controller-owned unit.
    try:
        already_absent=unit_absent(unit_state(unit),cg,handles)
    except (RuntimeError,OSError,ValueError,subprocess.SubprocessError):
        already_absent=False
    if already_absent:
        return
    result=subprocess.run(['systemctl','stop',unit],stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL,timeout=6,check=False)
    if result.returncode==0:
        return
    # Transient units can disappear between the precheck and exact stop call.
    # Exit 5 is acceptable ONLY with fresh independent absence + exit evidence.
    require(result.returncode==5 and unit_absent(unit_state(unit),cg,handles),
            'control unit stop failed; absence unverified')


def preserve_cleanup_failure(primary,cleanup):
    if primary is None:
        raise cleanup
    # A previous protocol error is the primary failure, never masked by a
    # subsequent stop/reap error. Python traceback retains this bounded note.
    primary.add_note('control cleanup unverified: '+type(cleanup).__name__+': '+str(cleanup)[:250])


def run_control():
    unit = require_control_guest()  # BEFORE any service or process action
    root = Path('/sys/fs/cgroup')
    expected_group = '/system.slice/'+unit
    cg = root/'system.slice'/unit
    initial = unit_state(unit)
    require(initial['LoadState']=='not-found' and initial['MainPID']=='0'
            and not initial['ControlGroup'] and not cg.exists(), 'unit already exists')
    def image_identity(path):
        info=path.resolve(strict=True).stat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_mode & 0o022 == 0,
                'unsafe fixed control executable')
        return info.st_dev,info.st_ino
    wrapper_image=image_identity(PYTHON)
    worker_image=image_identity(SLEEP)
    child=None
    handles=[]
    final=None
    acknowledged=False
    start=time.monotonic(); deadline=start+DEADLINE_S
    try:
        child=subprocess.Popen(command(unit),stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL,bufsize=0)
        wrapper_pid,worker_pid=parse_ready(read_frame(child.stdout,deadline))
        state=unit_state(unit); running_state(state,expected_group,wrapper_pid)
        require(members(cg)=={wrapper_pid,worker_pid},'unexpected initial control processes')
        check_caps(cg)
        check_events(counters(read_bounded(cg/'memory.events')),counters(read_bounded(cg/'pids.events')))
        check_worker(wrapper_pid,wrapper_image)
        check_worker(worker_pid,worker_image,parent=wrapper_pid)
        handles.append(os.pidfd_open(wrapper_pid,0)); handles.append(os.pidfd_open(worker_pid,0))
        check_worker(wrapper_pid,wrapper_image)
        check_worker(worker_pid,worker_image,parent=wrapper_pid)
        require(members(cg)=={wrapper_pid,worker_pid} and not any(pidfd_exited(fd) for fd in handles),
                'control identities changed during pin')
        require(read_frame(child.stdout,deadline)==b'DONE 0\n','invalid fixed child completion')
        require(pidfd_exited(handles[1]) and not pidfd_exited(handles[0]),'reaped child or retained wrapper unverified')
        check_worker(wrapper_pid,wrapper_image)
        final=final_observation(cg,unit_state(unit),expected_group,wrapper_pid)
        acknowledge(child.stdin); acknowledged=True
        # No other bytes permitted after ACK; wait only until the original deadline.
        child.wait(timeout=max(0.1,deadline-time.monotonic()))
        require(child.returncode==0,'wrapper exit unverified')
        require_pipe_eof(child.stdout,deadline)
    finally:
        primary=sys.exc_info()[1]
        if child is not None:
            try:
                try:
                    if child.stdin is not None and not child.stdin.closed: child.stdin.close()
                    stop_owned_unit(unit,cg,handles)
                finally:
                    try:
                        if child.poll() is None:
                            try: child.wait(timeout=6)
                            except subprocess.TimeoutExpired:
                                child.kill(); child.wait(timeout=5)
                        until=time.monotonic()+3
                        while cg.exists() and time.monotonic()<until:
                            require(not members(cg),'remaining control processes')
                            time.sleep(.05)
                        require(not cg.exists(),'control cgroup remains')
                        stopped=unit_state(unit)
                        require(stopped['ActiveState']=='inactive' and stopped['MainPID']=='0',
                                'control unit not stopped')
                        require(all(pidfd_exited(fd) for fd in handles),'control process still alive')
                    finally:
                        for fd in handles: os.close(fd)
                        for stream in (child.stdin,child.stdout):
                            if stream is not None and not stream.closed: stream.close()
            except BaseException as cleanup:
                preserve_cleanup_failure(primary,cleanup)
    require(final is not None and acknowledged and len(handles)==2 and child.returncode==0,
            'final retention evidence incomplete')
    return {'scope':'one_offline_systemd_retention_control_no_model',
            'retention_verified':True,'model_invocations':0,'fit_verified':False,
            'memory_cap_bytes':CAP,'final_resource_evidence':final,
            'counter_scope':'after_fixed_child_reaped_before_wrapper_ack',
            'wrapper_acknowledged':True,'child_pidfd_exit_verified':True,
            'owned_cleanup':True,'decision':'HOLD','dispatch_allowed':False,
            'release_evidence':False,'elapsed_s':time.monotonic()-start}


class F11RetentionControlTests(unittest.TestCase):
    def test_fixed_command(self):
        args = command('governor-f11-retention-0123456789ab.service')
        self.assertEqual(args[-6:], ['--', '/usr/bin/python3', '-I', '-B', '-c', WRAPPER])
        self.assertIn("['/usr/bin/sleep','3']",WRAPPER)
        for item in ('RemainAfterExit=no','MemoryMax=1800M','MemorySwapMax=0',
                     'TasksMax=16','NoNewPrivileges=yes','PrivateNetwork=yes'):
            self.assertIn('--property='+item, args)
        with self.assertRaises(RuntimeError):
            command('unrelated.service')

    def test_counter_fail_closed(self):
        check_events({'oom':0,'oom_kill':0,'max':0},{'max':0})
        for bad in ({'oom':0,'oom_kill':0,'max':1}, {'oom':0,'oom_kill':1,'max':0},
                    {'oom':0,'max':0}):
            with self.assertRaises(RuntimeError):
                check_events(bad, {'max':0})
        with self.assertRaises(RuntimeError):
            check_events({'oom':0,'oom_kill':0,'max':0}, {'max':1})
        with self.assertRaises(RuntimeError):
            counters('max 0\nmax 1')

    def test_unit_fields_exact(self):
        good = ('\n'.join(key+'=0' for key in FIELDS)).encode()
        self.assertEqual(set(parse_fields(good)), set(FIELDS))
        for bad in (good+b'\nMainPID=1', good+b'\nunknown=1', b'x'*2049, b'MainPID=0'):
            with self.assertRaises(RuntimeError):
                parse_fields(bad)

    def test_disappearing_cgroup_is_hold(self):
        state = {'ActiveState':'active','SubState':'running','MainPID':'123',
                 'ControlGroup':'/system.slice/control.service'}
        with patch.object(Path, 'is_dir', return_value=False), self.assertRaisesRegex(RuntimeError,'disappeared'):
            final_observation(Path('/sys/fs/cgroup/system.slice/control.service'),state,state['ControlGroup'],123)

    def test_ready_frame_fail_closed(self):
        self.assertEqual(parse_ready(b'READY 123 124\n'),(123,124))
        for bad in (b'READY 123 123\n',b'READY 1 124\n',b'READY 123 2147483648\n',
                    b'READY 123 124\nEXTRA',b'READY x 124\n',b'x'*129):
            with self.assertRaises(RuntimeError): parse_ready(bad)

    def test_frame_bound_and_eof(self):
        from unittest.mock import Mock
        stream=Mock(); stream.fileno.return_value=7
        poller=Mock(); poller.poll.return_value=[(7,1)]
        with patch.object(select,'poll',return_value=poller,create=True), \
                patch.object(select,'POLLIN',1,create=True), \
                patch.object(select,'POLLERR',8,create=True), \
                patch.object(select,'POLLNVAL',32,create=True):
            with patch.object(os,'read',return_value=b'X') as read:
                with self.assertRaisesRegex(RuntimeError,'exceeds bound'):
                    read_frame(stream,time.monotonic()+2)
                self.assertEqual(read.call_count,MAX_FRAME)
            with patch.object(os,'read',return_value=b''):
                with self.assertRaisesRegex(RuntimeError,'frame EOF'):
                    read_frame(stream,time.monotonic()+2)
            with patch.object(os,'read',return_value=b'X'):
                with self.assertRaisesRegex(RuntimeError,'trailing'):
                    require_pipe_eof(stream,time.monotonic()+2)
            with patch.object(os,'read',return_value=b''):
                require_pipe_eof(stream,time.monotonic()+2)

    def test_acknowledgment_exact(self):
        from unittest.mock import Mock
        stream=Mock(); stream.write.return_value=2
        acknowledge(stream)
        stream.write.assert_called_once_with(b'A\n'); stream.close.assert_called_once_with()
        stream=Mock(); stream.write.return_value=1
        with self.assertRaises(RuntimeError): acknowledge(stream)
        stream.close.assert_not_called()

    def test_active_identity_required(self):
        correct={'ActiveState':'active','SubState':'running','MainPID':'123','ControlGroup':'/system.slice/control.service'}
        running_state(correct,correct['ControlGroup'],123)
        for key in correct:
            bad=dict(correct); bad[key]='invalid'
            with self.assertRaises(RuntimeError): running_state(bad,correct['ControlGroup'],123)

    def test_stop_skips_only_proven_absence(self):
        state={'LoadState':'not-found','ActiveState':'inactive','MainPID':'0','ControlGroup':''}
        cg=Path('/sys/fs/cgroup/system.slice/control.service')
        with patch(__name__+'.unit_state',return_value=state), \
                patch.object(Path,'exists',return_value=False), \
                patch(__name__+'.pidfd_exited',return_value=True), \
                patch.object(subprocess,'run') as stop:
            stop_owned_unit('control.service',cg,[10,11])
            stop.assert_not_called()
            for handles in ([],[10]):
                self.assertFalse(unit_absent(state,cg,handles))
        with patch.object(Path,'exists',return_value=True), \
                patch(__name__+'.pidfd_exited',return_value=True):
            self.assertFalse(unit_absent(state,cg,[10,11]))
        with patch.object(Path,'exists',return_value=False), \
                patch(__name__+'.pidfd_exited',side_effect=[True,False]):
            self.assertFalse(unit_absent(state,cg,[10,11]))
        for key in state:
            wrong=dict(state); wrong[key]='unexpected'
            with patch.object(Path,'exists',return_value=False), \
                    patch(__name__+'.pidfd_exited',return_value=True):
                self.assertFalse(unit_absent(wrong,cg,[10,11]))

    def test_stop_exit_five_requires_fresh_proof(self):
        absent={'LoadState':'not-found','ActiveState':'inactive','MainPID':'0','ControlGroup':''}
        running={'LoadState':'loaded','ActiveState':'active','MainPID':'123','ControlGroup':'/system.slice/control.service'}
        cg=Path('/sys/fs/cgroup/system.slice/control.service')
        from types import SimpleNamespace
        for rc,after,ok in ((0,running,True),(5,absent,True),(5,running,False),(1,absent,False)):
            with self.subTest(rc=rc,after=after):
                with patch(__name__+'.unit_state',side_effect=[running,after]), \
                        patch.object(Path,'exists',return_value=False), \
                        patch(__name__+'.pidfd_exited',return_value=True), \
                        patch.object(subprocess,'run',return_value=SimpleNamespace(returncode=rc)) as stop:
                    if ok: stop_owned_unit('control.service',cg,[10,11])
                    else:
                        with self.assertRaises(RuntimeError): stop_owned_unit('control.service',cg,[10,11])
                    stop.assert_called_once()
        with patch(__name__+'.unit_state',side_effect=[running,absent]), \
                patch.object(Path,'exists',return_value=False), \
                patch.object(subprocess,'run',return_value=SimpleNamespace(returncode=5)):
            with self.assertRaises(RuntimeError): stop_owned_unit('control.service',cg,[10])

    def test_cleanup_error_preserves_primary(self):
        primary=RuntimeError('protocol failure')
        cleanup=RuntimeError('stop failure')
        with self.assertRaisesRegex(RuntimeError,'protocol failure') as caught:
            try:
                raise primary
            finally:
                try: raise cleanup
                except RuntimeError as err: preserve_cleanup_failure(primary,err)
        self.assertIs(caught.exception,primary)
        self.assertIn('stop failure',primary.__notes__[0])
        with self.assertRaisesRegex(RuntimeError,'stop failure'):
            preserve_cleanup_failure(None,cleanup)

    def test_default_gate_no_subprocess(self):
        with patched_environment({}, clear=True), patch.object(subprocess,'Popen') as launch:
            with self.assertRaises(RuntimeError):
                run_control()
            launch.assert_not_called()


@unittest.skipUnless(os.environ.get(OPT_IN)==MARKER, 'explicit isolated retention control only')
class NativeF11RetentionControl(unittest.TestCase):
    def test_native_control(self):
        receipt = run_control()
        print('EAA_F11_RETENTION='+json.dumps(receipt,sort_keys=True),flush=True)
        self.assertTrue(receipt['retention_verified'])
        self.assertEqual(receipt['model_invocations'], 0)
        self.assertFalse(receipt['fit_verified'])
        self.assertFalse(receipt['dispatch_allowed'])
