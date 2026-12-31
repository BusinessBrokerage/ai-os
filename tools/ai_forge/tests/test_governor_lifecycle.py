"""Separately authorized disposable offline Linux lifecycle fixture.

Guest observations protect against accidental execution; they do not attest
host isolation. The reviewed offline VM configuration is a prerequisite.
"""
from scripts.ci_test_env import patched_environment
import hashlib
import json
import os
import re
import select
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

from tools.ai_forge.governor import Snapshot, live_snapshot
from tools.ai_forge.governor_broker import ShadowBroker
from tools.ai_forge.governor_jobs import process_identity
from tools.ai_forge.governor_managed import ShadowManagedStore

_OPT_IN = "AIOS_GOVERNOR_LIFECYCLE_FIXTURE"
_MARKER = "DISPOSABLE_QEMU_OFFLINE"
_INSTANCE = "AIOS_GOVERNOR_LIFECYCLE_INSTANCE"
_LOCAL_FILESYSTEMS = frozenset({
    "ext4", "vfat", "tmpfs", "devtmpfs", "proc", "sysfs", "cgroup2",
    "securityfs", "pstore", "efivarfs", "bpf", "debugfs", "tracefs",
    "mqueue", "hugetlbfs", "configfs", "fusectl", "autofs", "ramfs",
    "squashfs", "devpts", "binfmt_misc",
})


def _check_guest(facts, expected_instance):
    if not re.fullmatch(r"governor-lifecycle-[0-9a-f]{7,40}", expected_instance or ""):
        raise RuntimeError("fixture instance pin required")
    checks = {
        "QEMU identity": facts.get("vendor") == "QEMU"
        and str(facts.get("product", "")).startswith("Standard PC"),
        "fixture identity": facts.get("hostname") == "governor-fixture"
        and facts.get("cloud_name") in ("nocloud", "unknown")
        and facts.get("cloud_platform") == "nocloud"
        and facts.get("cloud_subplatform") == "config-disk (/dev/vdb)"
        and facts.get("instance") == expected_instance,
        "CPU limit": facts.get("cpu_count") == 2,
        "RAM limit": type(facts.get("ram_kib")) is int
        and 0 < facts["ram_kib"] <= 1048576,
        "offline network": facts.get("network") == {"lo"},
        "no GPU": facts.get("gpu_absent") is True,
        "local mounts": facts.get("local_mounts") is True,
        "disposable disks": facts.get("disks") == {"vda", "vdb"}
        and facts.get("root_on_vda") is True
        and facts.get("seed_readonly") is True,
    }
    for name, valid in checks.items():
        if not valid:
            raise RuntimeError("lifecycle fixture guard failed: " + name)


def _local_mounts(mounts):
    return bool(mounts) and all(f in _LOCAL_FILESYSTEMS for _, f, _ in mounts)


def _root_on_vda(mounts, resolve):
    """Match the kernel root device, not its mount source alias."""
    roots = [(fs, dev) for mount, fs, dev in mounts if mount == "/"]
    if len(roots) != 1:
        return False
    fs, dev = roots[0]
    if fs != "ext4" or not re.fullmatch(r"[0-9]+:[0-9]+", dev):
        return False
    try:
        root_device = resolve(Path("/sys/dev/block") / dev)
        vda = resolve(Path("/sys/block/vda"))
        return (vda.name == "vda" and root_device.parent == vda
                and re.fullmatch(r"vda[1-9][0-9]*", root_device.name) is not None)
    except (OSError, RuntimeError):
        return False


def _observe_guest():
    def read(path):
        return Path(path).read_text().strip()

    metadata = json.loads(read("/run/cloud-init/instance-data.json"))["v1"]
    mem_total = re.search(r"^MemTotal:\s+(\d+) kB$", read("/proc/meminfo"), re.M)
    mounts = []
    for line in read("/proc/self/mountinfo").splitlines():
        left, right = line.split(" - ", 1)
        fields, fs = left.split(), right.split()
        mounts.append((fields[4], fs[0], fields[2]))
    pci_classes = [p.read_text().strip() for p in Path("/sys/bus/pci/devices").glob("*/class")]
    if not pci_classes or not all(re.fullmatch(r"0x[0-9a-fA-F]{6}", c) for c in pci_classes):
        raise RuntimeError("PCI observation unavailable")
    disks = {p.name for p in Path("/sys/block").iterdir()
             if not re.fullmatch(r"loop\d+", p.name)}
    seed_labels = [p for p in Path("/dev/disk/by-label").iterdir()
                   if p.name.lower() == "cidata"]
    seed_readonly = (len(seed_labels) == 1
                     and seed_labels[0].resolve(strict=True) == Path("/dev/vdb")
                     and stat.S_ISBLK(Path("/dev/vdb").stat().st_mode)
                     and read("/sys/block/vdb/ro") == "1")
    return {
        "vendor": read("/sys/class/dmi/id/sys_vendor"),
        "product": read("/sys/class/dmi/id/product_name"),
        "hostname": socket.gethostname(),
        "cloud_name": metadata.get("cloud_name"),
        "cloud_platform": metadata.get("platform"),
        "cloud_subplatform": metadata.get("subplatform"),
        "instance": metadata["instance_id"],
        "cpu_count": os.cpu_count(),
        "ram_kib": int(mem_total.group(1)) if mem_total else None,
        "network": {p.name for p in Path("/sys/class/net").iterdir()},
        "gpu_absent": not Path("/dev/dri").exists()
        and not list(Path("/dev").glob("nvidia*"))
        and not any(c.lower().startswith("0x03") for c in pci_classes),
        "local_mounts": _local_mounts(mounts),
        "disks": disks,
        "root_on_vda": _root_on_vda(mounts, lambda path: path.resolve(strict=True)),
        "seed_readonly": seed_readonly,
    }


def _require_isolated_guest():
    if os.environ.get(_OPT_IN) != _MARKER:
        raise RuntimeError("explicit disposable fixture opt-in required")
    if not __debug__ or not sys.platform.startswith("linux") or (
        getattr(os, "geteuid", lambda: -1)() != 0
    ) or not hasattr(socket, "SO_PEERCRED"):
        raise RuntimeError("unoptimized root Linux with peer credentials required")
    _check_guest(_observe_guest(), os.environ.get(_INSTANCE))


_BROKER_CODE = """import sys,time
from pathlib import Path
from tools.ai_forge.governor_broker import ShadowBroker
db,sock,ready=map(Path,sys.argv[1:4])
b=ShadowBroker.open(socket_path=sock,database_path=db,expected_store_id=sys.argv[4])
ready.touch()
b.serve_once()
time.sleep(30)
"""

_WORKER_CODE = """import sys,os,time,hashlib,json
assert sys.stdin.readline().strip()=='GO'
data=bytearray(8*1024*1024)
for i in range(0,len(data),4096): data[i]=7
child=os.fork()
if child==0:
    time.sleep(25)
    os._exit(0)
print(json.dumps({'pid':os.getpid(),'child':child,'digest':hashlib.sha256(data).hexdigest()}),flush=True)
time.sleep(25)
"""

def wait_for(predicate, seconds=8):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise RuntimeError('bounded observation timed out')

def report(name, value):
    print('LIFECYCLE_' + name + '=' + json.dumps(value), flush=True)

def getrows(db, sql):
    with closing(sqlite3.connect(db)) as c:
        return c.execute(sql).fetchall()

def ipc(sock):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(4)
        conn.connect(str(sock))
        conn.sendall(b'{"method":"shadow_reserve","job_id":"forbidden","ram_mib":1,"vram_mib":0,"gpu":false}\n')
        return json.loads(conn.recv(4096))


def _run_lifecycle_fixture():
    _require_isolated_guest()
    report('LIVE', asdict(live_snapshot()))
    assert live_snapshot().active_jobs_known is False
    base = Path('/sys/fs/cgroup')
    assert {'memory', 'pids'} <= set((base / 'cgroup.subtree_control').read_text().split()), 'required cgroup controllers unavailable'
    with tempfile.TemporaryDirectory(dir='/root', prefix='governor-lifecycle-') as name:
        d = Path(name)
        db = d / 'state.sqlite'
        sock = d / 'broker.sock'
        ready = d / 'ready'
        store = ShadowManagedStore.create_fixture(db)
        db.chmod(0o600)
        cg = base / ('governor-lifecycle-' + d.name.rsplit('-', 1)[-1])
        cg.mkdir()
        broker = worker = None
        own_group = True
        try:
            cap = 64 * 1024 * 1024
            (cg / 'memory.max').write_text(str(cap))
            (cg / 'pids.max').write_text('4')
            (cg / 'memory.swap.max').write_text('0')
            assert int((cg / 'memory.max').read_text()) == cap and int((cg / 'pids.max').read_text()) == 4 and (int((cg / 'memory.swap.max').read_text()) == 0)
            assert (cg / 'cgroup.kill').exists() and (cg / 'memory.peak').exists()
            report('LIMITS', {'memory_max': cap, 'pids_max': 4, 'swap_max': 0})
            broker_code = _BROKER_CODE
            broker = subprocess.Popen([sys.executable, '-B', '-c', broker_code, str(db), str(sock), str(ready), store.store_id], stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=Path(__file__).resolve().parents[3])
            wait_for(lambda: ready.exists() and broker.poll() is None)
            assert stat.S_IMODE(sock.stat().st_mode) == 0o600 and stat.S_IMODE(db.stat().st_mode) == 0o600
            owner = process_identity(broker.pid)
            assert owner is not None
            check_owner = lambda: process_identity(broker.pid)
            before = db.read_bytes()
            reply = ipc(sock)
            assert reply['decision'] == 'HOLD' and (not reply['authorizes_dispatch']) and (not reply['releases_resources'])
            assert db.read_bytes() == before
            report('IPC', reply)
            try:
                unexpected = ShadowBroker.open(socket_path=d / 'alternate.sock', database_path=db, expected_store_id=store.store_id)
            except BlockingIOError:
                pass
            else:
                unexpected.close()
                raise AssertionError('competing broker acquired lock')
            assert not (d / 'alternate.sock').exists()
            # Synthetic capacity only, not host or guest telemetry.
            snap = lambda: Snapshot(time.time(), 1000, 100, 100, 0, 'internal', True)
            barrier = threading.Barrier(2)

            def reserve(i):
                barrier.wait(timeout=4)
                return (str(i), ShadowManagedStore(db, expected_store_id=store.store_id).begin_fixture(job_id=str(i), ram_mib=64, vram_mib=0, gpu=False, sample=snap, owner=owner, verify_owner=check_owner))
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(reserve, range(2)))
            assert sorted((r['decision'] for _, r in results)) == ['HOLD', 'SHADOW_RESERVED']
            assert all((not r['authorizes_dispatch'] for _, r in results))
            job, res = next(((i, r) for i, r in results if r['decision'] == 'SHADOW_RESERVED'))
            assert getrows(db, 'SELECT state,ram_mib FROM managed_jobs') == [('PENDING', 64)]
            report('CONTENTION', {'decisions': [r['decision'] for _, r in results], 'rows': 1, 'synthetic_free_mib': 100, 'reserved_mib': 64})
            # Fixed, separately authorized child; no reservation authorizes dispatch.
            worker_code = _WORKER_CODE
            worker = subprocess.Popen([sys.executable, '-I', '-B', '-c', worker_code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, user=65534, group=65534, extra_groups=[], cwd='/')
            identity = process_identity(worker.pid)
            assert identity is not None
            (cg / 'cgroup.procs').write_text(str(worker.pid))
            assert set(map(int, (cg / 'cgroup.procs').read_text().split())) == {worker.pid}
            bound = store.bind_fixture(job, worker.pid, verify_owner=check_owner)
            assert bound['state'] == 'OBSERVED' and (not bound['authorizes_dispatch'])
            worker.stdin.write(b'GO\n')
            worker.stdin.flush()
            assert select.select([worker.stdout], [], [], 6)[0], 'synthetic worker timeout'
            receipt = json.loads(worker.stdout.readline())
            expected = bytearray(8 * 1024 * 1024)
            for i in range(0, len(expected), 4096):
                expected[i] = 7
            assert receipt['digest'] == hashlib.sha256(expected).hexdigest() and receipt['pid'] == worker.pid
            descendant = process_identity(receipt['child'])
            assert descendant is not None
            assert process_identity(worker.pid) == identity
            assert set(map(int, (cg / 'cgroup.procs').read_text().split())) == {worker.pid, descendant.pid}
            assert int((cg / 'pids.current').read_text()) == 2
            current = int((cg / 'memory.current').read_text())
            peak = int((cg / 'memory.peak').read_text())
            assert 0 < current <= peak <= cap
            events = dict((line.split() for line in (cg / 'memory.events').read_text().splitlines()))
            assert events['oom'] == '0' and events['oom_kill'] == '0'
            report('WORKLOAD', {'sha256': receipt['digest'], 'identity': asdict(identity), 'descendant': asdict(descendant), 'memory_current_bytes': current, 'memory_peak_bytes': peak, 'pids_current': 2, 'oom_events': events})
            broker.kill()
            broker.communicate(timeout=5)
            assert broker.returncode < 0 and process_identity(owner.pid) is None
            assert process_identity(worker.pid) == identity
            before = db.read_bytes()
            try:
                unexpected = ShadowBroker.open(socket_path=sock, database_path=db, expected_store_id=store.store_id)
            except OSError:
                pass
            else:
                unexpected.close()
                raise AssertionError('stale endpoint accepted')
            assert db.read_bytes() == before
            assert stat.S_ISSOCK(sock.lstat().st_mode)
            sock.unlink()
            restarted = ShadowBroker.open(socket_path=sock, database_path=db, expected_store_id=store.store_id)
            try:
                assert getrows(db, 'SELECT state,ram_mib,token FROM managed_jobs') == [('UNCERTAIN', 64, res['token'])]
                assert getrows(db, 'SELECT state FROM events ORDER BY id') == [('PENDING',), ('OBSERVED',), ('UNCERTAIN',)]
                assert store.begin_fixture(job_id='after', ram_mib=1, vram_mib=0, gpu=False, sample=snap)['reason'] == 'unresolved job'
                assert store.preview_fixture(ram_mib=1, vram_mib=0, gpu=False, sample=snap)['reason'] == 'unresolved job'
                report('RECOVERY', {'state': 'UNCERTAIN', 'retained_mib': 64, 'worker_still_alive': True, 'release': False, 'dispatch': False})
                (cg / 'cgroup.kill').write_text('1')
                worker.communicate(timeout=5)
                assert worker.returncode < 0
                wait_for(lambda: 'populated 0' in (cg / 'cgroup.events').read_text())
                assert not (cg / 'cgroup.procs').read_text().strip()
                assert process_identity(identity.pid) is None and process_identity(descendant.pid) is None
                assert store.reconcile_fixture()[0]['state'] == 'UNCERTAIN'
                assert getrows(db, 'SELECT state,ram_mib,token FROM managed_jobs') == [('UNCERTAIN', 64, res['token'])]
                report('CLEANUP', {'populated': 0, 'worker_exit': worker.returncode, 'reservation_retained': True})
            finally:
                restarted.close()
        finally:
            try:
                if own_group and 'populated 1' in (cg / 'cgroup.events').read_text():
                    (cg / 'cgroup.kill').write_text('1')
                if worker and worker.poll() is None:
                    worker.kill()
                if worker:
                    worker.communicate(timeout=5)
            finally:
                if broker and broker.poll() is None:
                    broker.kill()
                    broker.communicate(timeout=5)
                if own_group:
                    wait_for(lambda: 'populated 0' in (cg / 'cgroup.events').read_text())
                    cg.rmdir()
    print('LIFECYCLE_PASS', flush=True)


class LifecycleGuardTests(unittest.TestCase):
    def setUp(self):
        self.instance = "governor-lifecycle-c28d737"
        self.facts = {
            "vendor": "QEMU", "product": "Standard PC (fixture)",
            "hostname": "governor-fixture", "cloud_name": "nocloud",
            "cloud_platform": "nocloud", "cloud_subplatform": "config-disk (/dev/vdb)",
            "instance": self.instance, "cpu_count": 2, "ram_kib": 980000,
            "network": {"lo"}, "gpu_absent": True, "local_mounts": True,
            "disks": {"vda", "vdb"}, "root_on_vda": True, "seed_readonly": True,
        }

    def test_exact_fixture_facts_accepted(self):
        _check_guest(self.facts, self.instance)

    def test_observed_nocloud_metadata_requires_exact_platform_and_seed(self):
        facts = {**self.facts, "cloud_name": "unknown"}
        _check_guest(facts, self.instance)
        for changes in ({"cloud_platform": "unknown"},
                        {"cloud_subplatform": "config-disk (/dev/vdc)"},
                        {"cloud_subplatform": "seed-dir (/var/lib/cloud/seed/nocloud)"},
                        {"seed_readonly": False}):
            with self.subTest(changes=changes):
                with self.assertRaises(RuntimeError):
                    _check_guest({**facts, **changes}, self.instance)

    def test_kernel_root_device_identity(self):
        vda = Path("/sys/devices/fixture/block/vda")
        links = {Path("/sys/dev/block/253:1"): vda / "vda1",
                 Path("/sys/block/vda"): vda}
        def resolve(path):
            if path not in links:
                raise FileNotFoundError(path)
            return links[path]
        self.assertTrue(_root_on_vda([("/", "ext4", "253:1")], resolve))
        for mounts in ([("/", "ext4", "253:17")], [("/", "ext4", "../vda1")],
                       [("/", "xfs", "253:1")],
                       [("/", "ext4", "253:1"), ("/", "ext4", "253:1")], []):
            with self.subTest(mounts=mounts):
                self.assertFalse(_root_on_vda(mounts, resolve))
        for other in (vda.parent / "vdb" / "vda1", vda, vda / "unrelated"):
            links[Path("/sys/dev/block/253:1")] = other
            self.assertFalse(_root_on_vda([("/", "ext4", "253:1")], resolve))

    def test_binfmt_misc_local_but_shared_mounts_denied(self):
        mounts = [("/", "ext4", "253:1"), ("/proc/sys/fs/binfmt_misc", "binfmt_misc", "0:42")]
        self.assertTrue(_local_mounts(mounts))
        for fs in ("9p", "virtiofs", "nfs", "cifs", "fuse.sshfs", "unknown"):
            self.assertFalse(_local_mounts(mounts + [("/shared", fs, "0:43")]))
        self.assertFalse(_local_mounts([]))

    def test_observed_legacy_devices_still_denied(self):
        for extra in ("sr0", "fd0"):
            with self.assertRaises(RuntimeError):
                _check_guest({**self.facts, "disks": {"vda", "vdb", extra}}, self.instance)

    def test_each_missing_or_wrong_fact_fails(self):
        for key in self.facts:
            for replacement in (None, "unexpected"):
                with self.subTest(key=key, replacement=replacement):
                    with self.assertRaises(RuntimeError):
                        _check_guest({**self.facts, key: replacement}, self.instance)

    def test_limit_and_extra_device_rejections(self):
        for changes in ({"ram_kib": 1048577}, {"ram_kib": 0}, {"cpu_count": 3},
                        {"network": {"lo", "eth0"}}, {"disks": {"vda", "vdb", "vdc"}}):
            with self.subTest(changes=changes):
                with self.assertRaises(RuntimeError):
                    _check_guest({**self.facts, **changes}, self.instance)

    def test_instance_pin_required(self):
        for pin in (None, "", "governor-lifecycle-abcdef0", "governor-lifecycle-"):
            with self.subTest(pin=pin):
                with self.assertRaises(RuntimeError):
                    _check_guest(self.facts, pin)

    def test_no_opt_in_stops_before_observation(self):
        with patched_environment({_OPT_IN: ""}), patch(__name__ + "._observe_guest") as observe:
            with self.assertRaises(RuntimeError):
                _run_lifecycle_fixture()
            observe.assert_not_called()

    def test_opt_in_invalid_guest_stops_before_mutation(self):
        facts = {**self.facts, "network": {"lo", "eth0"}}
        with (
            patched_environment({_OPT_IN: _MARKER, _INSTANCE: self.instance}),
            patch.object(sys, "platform", "linux"),
            patch.object(os, "geteuid", return_value=0, create=True),
            patch.object(socket, "SO_PEERCRED", 17, create=True),
            patch(__name__ + "._observe_guest", return_value=facts),
            patch(__name__ + ".live_snapshot") as sample,
            patch(__name__ + ".subprocess.Popen") as launch,
            patch(__name__ + ".tempfile.TemporaryDirectory") as mkdir,
        ):
            with self.assertRaises(RuntimeError):
                _run_lifecycle_fixture()
            sample.assert_not_called()
            launch.assert_not_called()
            mkdir.assert_not_called()

    def test_opt_in_wrong_platform_stops_before_observation(self):
        with patched_environment({_OPT_IN: _MARKER}), patch.object(sys, "platform", "win32"), patch(__name__ + "._observe_guest") as observe:
            with self.assertRaises(RuntimeError):
                _run_lifecycle_fixture()
            observe.assert_not_called()


@unittest.skipUnless(os.environ.get(_OPT_IN) == _MARKER,
                     "requires separately authorized disposable offline QEMU guest")
class LinuxLifecycleFixtureTests(unittest.TestCase):
    def test_synthetic_lifecycle(self):
        _run_lifecycle_fixture()
