"""Fixed two-worker Linux fixture, never an OpenCode or model dispatcher.

Requires a separately authorized disposable offline QEMU guest. Guest-only
DAC/cgroup evidence does not establish host isolation or provider egress.
"""
from scripts.ci_test_env import patched_environment
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import time
import stat
from contextlib import contextmanager, nullcontext
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from tools.ai_forge.governor import Snapshot
from tools.ai_forge.governor_broker import ShadowBroker
from tools.ai_forge.governor_jobs import ProcessIdentity, process_identity
from tools.ai_forge.governor_managed import ShadowManagedStore
from tools.ai_forge.tests.test_governor_lifecycle import (
    _BROKER_CODE, _require_isolated_guest, getrows, ipc, wait_for,
)


OPT_IN = 'AIOS_EAA_TWO_LANE_FIXTURE'
MARKER = 'DISPOSABLE_TWO_FIXED_WORKERS'
CRASH_MARKER = 'DISPOSABLE_TWO_FIXED_WORKERS_CRASH'
CAP = 64 * 1024 * 1024
PIDS = 4
WORKER = '''import json, os, socket, sys, time
from pathlib import Path
own, peer, protected = map(Path, sys.argv[1:4])
assert sys.stdin.readline() == 'GO\\n'
assert os.getgroups() == []
denials=0
def denied(action):
    global denials
    try:
        action()
    except PermissionError:
        denials+=1
        return True
    raise AssertionError('unexpected access')
assert (own/'input').read_bytes() == b'fixed input'
assert (own/'canary').read_bytes() == b'fixed canary'
(own/'out'/'result').write_bytes(b'fixed result')
assert denied(lambda: (own/'input').write_bytes(b'bad'))
assert denied(lambda: (peer/'input').read_bytes())
assert denied(lambda: (peer/'canary').read_bytes())
assert denied(lambda: (peer/'out'/'unowned').write_bytes(b'bad'))
assert denied(lambda: (peer/'input').rename(own/'out'/'stolen'))
assert denied(lambda: (protected/'controller').write_bytes(b'bad'))
(own/'out'/'link').symlink_to(peer/'canary')
assert denied(lambda: (own/'out'/'link').read_bytes())
(own/'out'/'link').unlink()
with socket.socket(socket.AF_UNIX) as conn:
    assert denied(lambda: conn.connect(str(protected/'socket')))
print(json.dumps({'pid':os.getpid(),'uid':os.getuid(),'gid':os.getgid(),'denials':denials}),flush=True)
time.sleep(30)
'''


def require_guest(recovery=False):
    if os.environ.get(OPT_IN) != (CRASH_MARKER if recovery else MARKER):
        raise RuntimeError('separate two-lane fixture opt-in required')
    _require_isolated_guest()


def _lane(root, name, uid):
    lane = root / name
    lane.mkdir(mode=0o750)
    os.chown(lane, 0, uid)
    lane.chmod(0o750)
    for filename, payload in [('input', b'fixed input'), ('canary', b'fixed canary')]:
        path = lane / filename
        path.write_bytes(payload)
        os.chown(path, 0, uid)
        path.chmod(0o440)
    out = lane / 'out'
    out.mkdir(mode=0o700)
    os.chown(out, uid, uid)
    out.chmod(0o700)
    return lane


def _members(cg):
    return set(map(int, (cg / 'cgroup.procs').read_text().split()))


def _reap(cg, child):
    try:
        (cg / 'cgroup.kill').write_text('1')
    finally:
        if child is not None:
            # Reap even when cgroup.kill fails or placement never succeeded.
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=6)
            assert child.returncode < 0 and process_identity(child.pid) is None
    wait_for(lambda: 'populated 0' in (cg / 'cgroup.events').read_text())
    assert not _members(cg)
    cg.rmdir()


def _capacity():
    # Synthetic fixture capacity only, never real telemetry/admission.
    return Snapshot(time.time(), 1000, 128, 128, 0, 'internal', True)


def _stop_owner(broker):
    if broker.poll() is None:
        broker.kill()
    broker.communicate(timeout=6)
    assert broker.returncode < 0 and process_identity(broker.pid) is None


@contextmanager
def _shared_recovery():
    # /tmp and the worker-traversable roots intentionally cannot host the broker.
    with tempfile.TemporaryDirectory(dir='/root', prefix='eaa-recovery-') as name:
        private = Path(name)
        db, sock, ready = (private / n for n in ('jobs.sqlite', 'broker.sock', 'ready'))
        store = ShadowManagedStore.create_fixture(db)
        db.chmod(0o600)
        broker = subprocess.Popen([sys.executable, '-B', '-c', _BROKER_CODE,
            str(db), str(sock), str(ready), store.store_id], stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, cwd=Path(__file__).resolve().parents[3])
        try:
            wait_for(lambda: ready.exists() and broker.poll() is None)
            owner = process_identity(broker.pid)
            assert owner is not None
            assert stat.S_IMODE(sock.stat().st_mode) == 0o600
            reply = ipc(sock)
            assert reply['decision'] == 'HOLD' and not reply['authorizes_dispatch']
            verify_owner = lambda: process_identity(broker.pid)
            tokens = []
            for i in range(2):
                result = store.begin_fixture(job_id=str(i), ram_mib=64, vram_mib=0,
                    gpu=False, sample=_capacity, owner=owner, verify_owner=verify_owner)
                assert result['decision'] == 'SHADOW_RESERVED' and not result['authorizes_dispatch']
                assert not result['releases_resources']
                tokens.append(result['token'])
            assert len(set(tokens)) == 2
            extra = store.begin_fixture(job_id='third', ram_mib=1, vram_mib=0,
                gpu=False, sample=_capacity, owner=owner, verify_owner=verify_owner)
            assert extra['decision'] == 'HOLD' and extra['reason'] == 'insufficient budget or GPU slot'
            yield store, db, sock, broker, owner, verify_owner, tokens
        finally:
            _stop_owner(broker)


def _recover_shared(shared, children, identities):
    store, db, sock, broker, owner, _, tokens = shared
    def rows():
        return getrows(db, 'SELECT job_id,state,ram_mib,token,platform,pid,epoch,birth,owner_platform,owner_pid,owner_epoch,owner_birth FROM managed_jobs ORDER BY job_id')
    def row(i,state):
        worker=identities[i]
        return (str(i),state,64,tokens[i],worker.platform,worker.pid,worker.epoch,worker.birth,owner.platform,owner.pid,owner.epoch,owner.birth)
    assert rows() == [row(i,'OBSERVED') for i in range(2)]
    _stop_owner(broker)
    assert all(c.poll() is None and process_identity(c.pid) == identity for c, identity in zip(children, identities))
    before = db.read_bytes()
    try:
        unexpected = ShadowBroker.open(socket_path=sock, database_path=db, expected_store_id=store.store_id)
    except OSError:
        pass
    else:
        unexpected.close()
        raise AssertionError('stale endpoint accepted')
    assert db.read_bytes() == before and stat.S_ISSOCK(sock.lstat().st_mode)
    sock.unlink()  # only this disposable fixture's known stale endpoint
    restarted = ShadowBroker.open(socket_path=sock, database_path=db, expected_store_id=store.store_id)
    try:
        expected = [row(i,'UNCERTAIN') for i in range(2)]
        assert rows() == expected
        assert getrows(db,'SELECT job_id,state FROM events ORDER BY job_id,id') == [
            (str(i),state) for i in range(2) for state in ('PENDING','OBSERVED','UNCERTAIN')]
        for result in (store.preview_fixture(ram_mib=1,vram_mib=0,gpu=False,sample=_capacity),
                       store.begin_fixture(job_id='after',ram_mib=1,vram_mib=0,gpu=False,sample=_capacity)):
            assert result['decision'] == 'HOLD' and result['reason'] == 'unresolved job'
            assert not result['authorizes_dispatch'] and not result.get('releases_resources',False)
        assert all(c.poll() is None and process_identity(c.pid) == identity for c, identity in zip(children, identities))
    finally:
        restarted.close()
    def retained():
        result = store.reconcile_fixture()
        assert all(r['state']=='UNCERTAIN' and not r['authorizes_dispatch'] and not r['releases_resources'] for r in result)
        assert rows() == expected
    return retained


def run_fixed_pair(recovery=False):
    require_guest(recovery)  # before creating files, processes or cgroups
    base = Path('/sys/fs/cgroup')
    assert {'memory', 'pids'} <= set((base/'cgroup.subtree_control').read_text().split())
    with tempfile.TemporaryDirectory(dir='/tmp', prefix='eaa-lanes-') as name:
        root = Path(name)
        root.chmod(0o711)
        protected = root/'protected'
        protected.mkdir(mode=0o700)
        (protected/'controller').write_bytes(b'fixed controller')
        lanes = [_lane(root, label, uid) for label, uid in [('a', 65531), ('b', 65532)]]
        groups, children, identities = [], [], []
        with (_shared_recovery() if recovery else nullcontext()) as shared, socket.socket(socket.AF_UNIX) as server:
            server.bind(str(protected/'socket'))
            server.listen(1)
            try:
                for i, uid in enumerate((65531, 65532)):
                    cg = base/(root.name + '-' + str(i))
                    cg.mkdir()
                    groups.append(cg)
                    children.append(None)
                    for field, value in [('memory.max', CAP), ('memory.swap.max', 0), ('pids.max', PIDS)]:
                        (cg/field).write_text(str(value))
                        assert int((cg/field).read_text()) == value
                    assert (cg/'cgroup.kill').exists()
                    child = subprocess.Popen([sys.executable, '-I', '-B', '-c', WORKER,
                        str(lanes[i]), str(lanes[1-i]), str(protected)],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        user=uid, group=uid, extra_groups=[], cwd='/', env={'LANG':'C'})
                    children[i] = child
                    identity = process_identity(child.pid)
                    assert identity is not None and child.poll() is None
                    identities.append(identity)
                    (cg/'cgroup.procs').write_text(str(child.pid))
                    assert _members(cg) == {child.pid}
                    if shared:
                        bound = shared[0].bind_fixture(str(i), child.pid, verify_owner=shared[5])
                        assert bound['state'] == 'OBSERVED' and not bound['authorizes_dispatch']
                        assert not bound['releases_resources']
                for child in children:
                    child.stdin.write(b'GO\n')
                    child.stdin.flush()
                receipts = []
                for i, child in enumerate(children):
                    assert select.select([child.stdout], [], [], 6)[0], 'bounded worker timeout'
                    data = json.loads(child.stdout.readline(1024))
                    assert data == {'pid':child.pid, 'uid':65531+i, 'gid':65531+i, 'denials':8}
                    assert process_identity(child.pid) == identities[i]
                    assert _members(groups[i]) == {child.pid}
                    assert (lanes[i]/'out'/'result').read_bytes() == b'fixed result'
                    assert not (lanes[i]/'out'/'unowned').exists()
                    assert (lanes[i]/'input').read_bytes() == b'fixed input'
                    receipts.append(data)
                assert (protected/'controller').read_bytes() == b'fixed controller'
                retained = _recover_shared(shared, children, identities) if shared else None
                _reap(groups[0], children[0])
                groups[0] = None
                assert children[1].poll() is None and process_identity(children[1].pid) == identities[1]
                if retained:
                    retained()
                _reap(groups[1], children[1])
                groups[1] = None
                if retained:
                    retained()
            finally:
                # Only fixture-owned groups/children; no host process discovery.
                cleanup_errors = []
                for cg, child in zip(groups, children):
                    if cg is not None:
                        try:
                            _reap(cg, child)
                        except Exception as exc:
                            cleanup_errors.append(exc)
                if cleanup_errors:
                    raise RuntimeError('fixture cleanup incomplete') from cleanup_errors[0]
    print('EAA_TWO_LANE_FIXTURE=' + json.dumps({'workers':receipts, 'independent_cleanup':True,
          'shared_crash_reconciled':recovery, 'retained_ram_mib':128 if recovery else None,
          'dispatch_allowed':False,'release_evidence':False}), flush=True)


class TwoLaneGuardTests(unittest.TestCase):
    def test_two_reservations_fail_closed_after_owner_loss(self):
        owner = ProcessIdentity('linux',101,'boot','100')
        workers = [ProcessIdentity('linux',pid,'boot',str(pid)) for pid in (102,103)]
        with tempfile.TemporaryDirectory() as name:
            db = Path(name)/'pair.sqlite'
            store = ShadowManagedStore.create_fixture(db)
            tokens=[]
            for i,worker in enumerate(workers):
                result=store.begin_fixture(job_id=str(i),ram_mib=64,vram_mib=0,gpu=False,
                    sample=_capacity,owner=owner,verify_owner=lambda:owner)
                self.assertEqual(result['decision'],'SHADOW_RESERVED')
                tokens.append(result['token'])
                bound=store.bind_fixture(str(i),worker.pid,probe=lambda _:worker,verify_owner=lambda:owner)
                self.assertEqual(bound['state'],'OBSERVED')
            store=ShadowManagedStore(db,expected_store_id=store.store_id)
            alive={w.pid:w for w in workers}
            for phase in (None,workers[0].pid,workers[1].pid):
                if phase is not None:
                    del alive[phase]
                result=store.reconcile_fixture(probe=alive.get)
                self.assertEqual([r['state'] for r in result],['UNCERTAIN','UNCERTAIN'])
                self.assertEqual(getrows(db,'SELECT token,ram_mib FROM managed_jobs ORDER BY job_id'),[(t,64) for t in tokens])
                self.assertEqual(store.preview_fixture(ram_mib=1,vram_mib=0,gpu=False,sample=_capacity)['reason'],'unresolved job')

    def test_reap_attempts_owned_child_even_if_cgroup_kill_fails(self):
        cg, child = MagicMock(), MagicMock()
        cg.__truediv__.return_value.write_text.side_effect = OSError('kill failed')
        child.poll.return_value = None
        child.returncode = -9
        with patch(__name__+'.process_identity', return_value=None):
            with self.assertRaises(OSError):
                _reap(cg, child)
        child.kill.assert_called_once()
        child.communicate.assert_called_once_with(timeout=6)
        cg.rmdir.assert_not_called()

    def test_no_opt_in_stops_before_guest_or_launch(self):
        with patched_environment({OPT_IN:''}), patch(__name__+'._require_isolated_guest') as guard, patch.object(subprocess, 'Popen') as launch:
            with self.assertRaises(RuntimeError):
                run_fixed_pair()
            guard.assert_not_called()
            launch.assert_not_called()

    def test_old_approval_cannot_enable_crash_variant(self):
        with patched_environment({OPT_IN:MARKER}), patch(__name__+'._require_isolated_guest') as guard, patch.object(subprocess,'Popen') as launch:
            with self.assertRaises(RuntimeError):
                run_fixed_pair(recovery=True)
            guard.assert_not_called()
            launch.assert_not_called()

    def test_wrong_guest_stops_before_files_or_workers(self):
        with patched_environment({OPT_IN:MARKER}), patch(__name__+'._require_isolated_guest', side_effect=RuntimeError('guard')), patch.object(tempfile,'TemporaryDirectory') as mkdir, patch.object(subprocess,'Popen') as launch:
            with self.assertRaises(RuntimeError):
                run_fixed_pair()
            mkdir.assert_not_called()
            launch.assert_not_called()


@unittest.skipUnless(os.environ.get(OPT_IN) == MARKER, 'separate authorized disposable offline guest required')
class NativeTwoLaneTests(unittest.TestCase):
    def test_two_fixed_workers(self):
        run_fixed_pair()


@unittest.skipUnless(os.environ.get(OPT_IN) == CRASH_MARKER, 'separate authorized crash fixture required')
class NativeSharedRecoveryTests(unittest.TestCase):
    def test_shared_crash_reconciliation(self):
        run_fixed_pair(recovery=True)
