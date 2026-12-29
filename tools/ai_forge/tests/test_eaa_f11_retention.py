"""Zero-inference native retention control; never model fit or dispatch evidence."""
import json
import os
from pathlib import Path
import re
import select
import stat
import subprocess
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
            '--property=RemainAfterExit=yes', '--property=KillMode=control-group',
            '--property=MemoryMax=1800M', '--property=MemorySwapMax=0',
            '--property=MemoryAccounting=yes', '--property=TasksMax=16',
            '--property=CPUQuota=200%', '--property=RuntimeMaxSec=90',
            '--property=PrivateNetwork=yes', '--property=PrivateDevices=yes',
            '--property=ProtectSystem=strict', '--property=ProtectHome=yes',
            '--property=NoNewPrivileges=yes', '--property=CapabilityBoundingSet=',
            '--property=RestrictSUIDSGID=yes', '--property=LimitFSIZE=1048576',
            '--property=WorkingDirectory=/tmp', '--', '/usr/bin/sleep', '3']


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


def final_observation(cg, state, expected_group):
    require(state['ActiveState']=='active' and state['SubState']=='exited'
            and state['MainPID']=='0' and state['ControlGroup']==expected_group
            and state['ExecMainCode']=='1' and state['ExecMainStatus']=='0'
            and state['Result']=='success', 'retained successful unit not established')
    require(cg.is_dir(), 'retained cgroup disappeared')
    require(not members(cg) and counters(read_bounded(cg/'cgroup.events')).get('populated')==0,
            'cgroup not empty after worker exit')
    check_caps(cg)
    peak = int(read_bounded(cg/'memory.peak'))
    memory = counters(read_bounded(cg/'memory.events'))
    pids = counters(read_bounded(cg/'pids.events'))
    check_events(memory, pids)
    require(0 < peak <= CAP, 'invalid final memory peak')
    return {'memory_peak_bytes': peak, 'memory_events': memory, 'pids_events': pids}


def pidfd_exited(fd):
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    events = poll.poll(0)
    require(not any(mask & (select.POLLERR | select.POLLNVAL) for _, mask in events),
            'invalid pidfd event')
    return any(mask & select.POLLIN for _, mask in events)


def check_worker(pid, cg, image):
    require(pid > 1 and members(cg)=={pid}, 'unexpected worker membership')
    proc = Path('/proc')/str(pid)
    info = (proc/'exe').stat()
    require((info.st_dev, info.st_ino)==image, 'worker executable identity')
    status = dict(line.split(':', 1) for line in read_bounded(proc/'status').splitlines() if ':' in line)
    require(status.get('Uid', '').split()==[str(UID)]*4
            and status.get('Gid', '').split()==[str(UID)]*4
            and status.get('NoNewPrivs', '').strip()=='1'
            and int(status.get('CapEff', '1').strip(), 16)==0, 'worker privilege identity')


def run_control():
    unit = require_control_guest()  # BEFORE any service or process action
    root = Path('/sys/fs/cgroup')
    expected_group = '/system.slice/'+unit
    cg = root/'system.slice'/unit
    initial = unit_state(unit)
    require(initial['LoadState']=='not-found' and initial['MainPID']=='0'
            and not initial['ControlGroup'] and not cg.exists(), 'unit already exists')
    info = SLEEP.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_mode & 0o022 == 0,
            'unsafe fixed control executable')
    image = (info.st_dev, info.st_ino)
    child = None
    pidfd = None
    observed_pid = None
    final = None
    start = time.monotonic()
    try:
        child = subprocess.Popen(command(unit), stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        while True:
            require(time.monotonic()-start < DEADLINE_S, 'control deadline')
            state = unit_state(unit)
            if state['ActiveState']=='active' and state['SubState']=='exited':
                break
            require(state['ActiveState'] not in ('failed', 'deactivating')
                    and child.poll() is None, 'control ended unexpectedly')
            if cg.exists() and state['ActiveState']=='active' and state['SubState']=='running':
                require(state['ControlGroup']==expected_group, 'active control-group mismatch')
                check_caps(cg)
                check_events(counters(read_bounded(cg/'memory.events')),
                             counters(read_bounded(cg/'pids.events')))
                pid = int(state['MainPID'])
                check_worker(pid, cg, image)
                if pidfd is None:
                    pidfd = os.pidfd_open(pid, 0)
                    observed_pid = pid
                    check_worker(pid, cg, image)
                require(pid==observed_pid and not pidfd_exited(pidfd), 'worker identity changed')
            time.sleep(.15)
        require(pidfd is not None and pidfd_exited(pidfd), 'worker exit not pinned')
        final = final_observation(cg, state, expected_group)
    finally:
        if child is not None:
            try:
                subprocess.run(['systemctl', 'stop', unit], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=6, check=True)
            finally:
                try:
                    if child.poll() is None:
                        try:
                            child.wait(timeout=6)
                        except subprocess.TimeoutExpired:
                            child.kill()
                            child.wait(timeout=5)
                    until = time.monotonic()+3
                    while cg.exists() and time.monotonic()<until:
                        require(not members(cg), 'remaining control processes')
                        time.sleep(.05)
                    require(not cg.exists(), 'control cgroup remains')
                    stopped = unit_state(unit)
                    require(stopped['ActiveState']=='inactive' and stopped['MainPID']=='0',
                            'control unit not stopped')
                    if pidfd is not None:
                        require(pidfd_exited(pidfd), 'control worker still alive')
                finally:
                    if pidfd is not None:
                        os.close(pidfd)
    require(final is not None and child.returncode==0, 'final retention evidence incomplete')
    return {'scope':'one_offline_systemd_retention_control_no_model',
            'retention_verified':True, 'model_invocations':0, 'fit_verified':False,
            'memory_cap_bytes':CAP, 'final_resource_evidence':final,
            'owned_cleanup':True, 'decision':'HOLD', 'dispatch_allowed':False,
            'release_evidence':False, 'elapsed_s':time.monotonic()-start}


class F11RetentionControlTests(unittest.TestCase):
    def test_fixed_command(self):
        args = command('governor-f11-retention-0123456789ab.service')
        self.assertEqual(args[-3:], ['--', '/usr/bin/sleep', '3'])
        for item in ('RemainAfterExit=yes','MemoryMax=1800M','MemorySwapMax=0',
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
        state = {'ActiveState':'active','SubState':'exited','MainPID':'0',
                 'ExecMainCode':'1','ExecMainStatus':'0','Result':'success',
                 'ControlGroup':'/system.slice/control.service'}
        with patch.object(Path, 'is_dir', return_value=False), self.assertRaisesRegex(RuntimeError,'disappeared'):
            final_observation(Path('/sys/fs/cgroup/system.slice/control.service'),state,state['ControlGroup'])

    def test_default_gate_no_subprocess(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(subprocess,'Popen') as launch:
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
