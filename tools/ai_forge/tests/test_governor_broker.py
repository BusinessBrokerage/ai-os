import json
import os
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path
from contextlib import ExitStack, closing
from types import SimpleNamespace
from unittest.mock import Mock, patch

from tools.ai_forge.governor import Snapshot
from tools.ai_forge.governor_broker import ShadowBroker, _acquire_database_lock, _validate_metadata
from tools.ai_forge.governor_managed import ShadowManagedStore
from tools.ai_forge.governor_ipc import _peer_credentials, handle_shadow_connection


ISOLATED_LINUX_ROOT = (sys.platform.startswith("linux")
                       and getattr(os, "geteuid", lambda: -1)() == 0
                       and hasattr(socket, "SO_PEERCRED")
                       and os.environ.get("AIOS_GOVERNOR_LINUX_FIXTURE") == "1")
LINUX_FIXTURE_REASON = "requires explicitly opted-in isolated root Linux fixture"


def _info(mode, uid=0, links=1):
    return SimpleNamespace(st_mode=mode, st_uid=uid, st_nlink=links)


class BrokerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = self.root / "broker.sqlite"
        self.store = ShadowManagedStore.create_fixture(self.db)
        self.sock = self.root / "broker.sock"

    def test_locked_file_matches_pinned_store(self):
        from tools.ai_forge.governor_broker import _verify_locked_store
        with self.db.open("rb") as handle:
            _verify_locked_store(self.store, handle)

    def test_controller_pin_and_locked_file_mismatch_rejected(self):
        other = self.root / "other.sqlite"
        replacement = ShadowManagedStore.create_fixture(other)
        for pin, locked_path, exception in (
            (replacement.store_id, self.db, sqlite3.DatabaseError),
            (self.store.store_id, other, PermissionError),
        ):
            with self.subTest(pin_matches=pin == self.store.store_id), ExitStack() as stack:
                handle = stack.enter_context(locked_path.open("rb"))
                stack.enter_context(patch("tools.ai_forge.governor_broker.sys.platform", "linux"))
                stack.enter_context(patch("tools.ai_forge.governor_broker.os.geteuid", return_value=0, create=True))
                stack.enter_context(patch.object(socket, "SO_PEERCRED", 17, create=True))
                stack.enter_context(patch("tools.ai_forge.governor_broker._validate_directory"))
                stack.enter_context(patch("tools.ai_forge.governor_broker._validate_database"))
                stack.enter_context(patch("tools.ai_forge.governor_broker._acquire_database_lock",
                                          return_value=handle))
                create_socket = stack.enter_context(patch("tools.ai_forge.governor_broker.socket.socket"))
                with self.assertRaises(exception):
                    ShadowBroker.open(socket_path=self.sock, database_path=self.db,
                                      expected_store_id=pin)
                create_socket.assert_not_called()
                self.assertTrue(handle.closed)

    def test_missing_controller_pin_rejected_before_path_access(self):
        with patch("tools.ai_forge.governor_broker.sys.platform", "linux"), \
             patch("tools.ai_forge.governor_broker.os.geteuid", return_value=0, create=True), \
             patch.object(socket, "SO_PEERCRED", 17, create=True), \
             patch("tools.ai_forge.governor_broker._validate_directory") as validate:
            with self.assertRaises(ValueError):
                ShadowBroker.open(socket_path=self.sock, database_path=self.db,
                                  expected_store_id=None)
            validate.assert_not_called()

    def test_metadata_rejects_untrusted_paths(self):
        _validate_metadata(_info(stat.S_IFDIR | 0o700), directory=True, private=True)
        _validate_metadata(_info(stat.S_IFREG | 0o600), directory=False, private=True)
        for info, directory, private in (
            (_info(stat.S_IFLNK | 0o700), True, True),
            (_info(stat.S_IFDIR | 0o777), True, True),
            (_info(stat.S_IFDIR | 0o775), True, False),
            (_info(stat.S_IFREG | 0o644), False, True),
            (_info(stat.S_IFREG | 0o600, uid=1000), False, True),
            (_info(stat.S_IFREG | 0o600, links=2), False, True),
        ):
            with self.assertRaises(PermissionError):
                _validate_metadata(info, directory=directory, private=private)

    def test_unsupported_platform_fails_before_access(self):
        with patch("tools.ai_forge.governor_broker.sys.platform", "win32"), \
             patch("tools.ai_forge.governor_broker._validate_database") as validate:
            with self.assertRaises(RuntimeError):
                ShadowBroker.open(socket_path=self.sock, database_path=self.db, expected_store_id=self.store.store_id)
            validate.assert_not_called()

    def test_missing_database_does_not_bind_or_recreate(self):
        missing = self.root / "missing.sqlite"
        with patch("tools.ai_forge.governor_broker.sys.platform", "linux"), \
             patch("tools.ai_forge.governor_broker.os.geteuid", return_value=0, create=True), \
             patch.object(socket, "SO_PEERCRED", 17, create=True), \
             patch("tools.ai_forge.governor_broker._validate_directory"):
            with self.assertRaises(FileNotFoundError):
                ShadowBroker.open(socket_path=self.sock, database_path=missing, expected_store_id=self.store.store_id)
        self.assertFalse(missing.exists())
        self.assertFalse(self.sock.exists())

    def test_bad_store_fails_before_socket_creation(self):
        broken = self.root / "broken.sqlite"
        broken.write_bytes(b"not a sqlite database")
        wrong_version = self.root / "wrong.sqlite"
        with closing(sqlite3.connect(wrong_version)) as db:
            db.execute("PRAGMA user_version=9")
        for path in (broken, wrong_version):
            with self.subTest(path=path.name), ExitStack() as stack:
                stack.enter_context(patch("tools.ai_forge.governor_broker.sys.platform", "linux"))
                stack.enter_context(patch("tools.ai_forge.governor_broker.os.geteuid", return_value=0, create=True))
                stack.enter_context(patch.object(socket, "SO_PEERCRED", 17, create=True))
                stack.enter_context(patch("tools.ai_forge.governor_broker._validate_directory"))
                stack.enter_context(patch("tools.ai_forge.governor_broker._validate_database"))
                lock = stack.enter_context(patch("tools.ai_forge.governor_broker._acquire_database_lock"))
                stack.enter_context(patch("tools.ai_forge.governor_broker._verify_locked_store"))
                create_socket = stack.enter_context(patch("tools.ai_forge.governor_broker.socket.socket"))
                with self.assertRaises(sqlite3.DatabaseError):
                    ShadowBroker.open(socket_path=self.sock, database_path=path, expected_store_id=self.store.store_id)
                create_socket.assert_not_called()
                lock.return_value.close.assert_called_once()
        self.assertEqual(broken.read_bytes(), b"not a sqlite database")

    def test_insecure_state_rejected_before_socket_creation(self):
        with ExitStack() as stack:
            stack.enter_context(patch("tools.ai_forge.governor_broker.sys.platform", "linux"))
            stack.enter_context(patch("tools.ai_forge.governor_broker.os.geteuid", return_value=0, create=True))
            stack.enter_context(patch.object(socket, "SO_PEERCRED", 17, create=True))
            stack.enter_context(patch("tools.ai_forge.governor_broker._validate_directory"))
            stack.enter_context(patch("tools.ai_forge.governor_broker._validate_database",
                                      side_effect=PermissionError("untrusted state")))
            create_socket = stack.enter_context(patch("tools.ai_forge.governor_broker.socket.socket"))
            with self.assertRaises(PermissionError):
                ShadowBroker.open(socket_path=self.sock, database_path=self.db, expected_store_id=self.store.store_id)
            create_socket.assert_not_called()

    def test_reconciliation_failure_prevents_listening_and_releases_lock(self):
        with ExitStack() as stack:
            stack.enter_context(patch("tools.ai_forge.governor_broker.sys.platform", "linux"))
            stack.enter_context(patch("tools.ai_forge.governor_broker.os.geteuid", return_value=0, create=True))
            stack.enter_context(patch.object(socket, "SO_PEERCRED", 17, create=True))
            stack.enter_context(patch("tools.ai_forge.governor_broker._validate_directory"))
            stack.enter_context(patch("tools.ai_forge.governor_broker._validate_database"))
            lock = stack.enter_context(patch("tools.ai_forge.governor_broker._acquire_database_lock"))
            stack.enter_context(patch("tools.ai_forge.governor_broker._verify_locked_store"))
            stack.enter_context(patch("tools.ai_forge.governor_broker.ShadowManagedStore.reconcile_fixture",
                                      side_effect=sqlite3.DatabaseError("reconciliation failed")))
            stack.enter_context(patch.object(socket, "AF_UNIX", 1, create=True))
            stack.enter_context(patch("tools.ai_forge.governor_broker.os.chmod"))
            create_socket = stack.enter_context(patch("tools.ai_forge.governor_broker.socket.socket"))
            with self.assertRaises(sqlite3.DatabaseError):
                ShadowBroker.open(socket_path=self.sock, database_path=self.db, expected_store_id=self.store.store_id)
            create_socket.return_value.listen.assert_not_called()
            create_socket.return_value.close.assert_called_once()
            lock.return_value.close.assert_called_once()

    def test_missing_creation_event_prevents_listening_without_reconciliation(self):
        snap = lambda: Snapshot(time.time(), 11000, 3000, 3000, 1000, "internal", True)
        self.store.begin_fixture(job_id="pending", ram_mib=100, vram_mib=0, gpu=False, sample=snap)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("DELETE FROM events")
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
        with ExitStack() as stack:
            stack.enter_context(patch("tools.ai_forge.governor_broker.sys.platform", "linux"))
            stack.enter_context(patch("tools.ai_forge.governor_broker.os.geteuid", return_value=0, create=True))
            stack.enter_context(patch.object(socket, "SO_PEERCRED", 17, create=True))
            stack.enter_context(patch.object(socket, "AF_UNIX", 1, create=True))
            stack.enter_context(patch("tools.ai_forge.governor_broker._validate_directory"))
            stack.enter_context(patch("tools.ai_forge.governor_broker._validate_database"))
            lock = stack.enter_context(patch("tools.ai_forge.governor_broker._acquire_database_lock"))
            stack.enter_context(patch("tools.ai_forge.governor_broker._verify_locked_store"))
            stack.enter_context(patch("tools.ai_forge.governor_broker.os.chmod"))
            create_socket = stack.enter_context(patch("tools.ai_forge.governor_broker.socket.socket"))
            with self.assertRaisesRegex(sqlite3.DatabaseError, "inconsistent managed-job journal"):
                ShadowBroker.open(socket_path=self.sock, database_path=self.db, expected_store_id=self.store.store_id)
            create_socket.return_value.listen.assert_not_called()
            create_socket.return_value.close.assert_called_once()
            lock.return_value.close.assert_called_once()
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT state FROM managed_jobs").fetchall(), [("PENDING",)])
            self.assertEqual(db.execute("SELECT * FROM events").fetchall(), [])

    def test_orphan_event_prevents_socket_creation(self):
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("INSERT INTO events(job_id,state,reason,ts) VALUES('missing','PENDING','fixture',0)")
        with ExitStack() as stack:
            stack.enter_context(patch("tools.ai_forge.governor_broker.sys.platform", "linux"))
            stack.enter_context(patch("tools.ai_forge.governor_broker.os.geteuid", return_value=0, create=True))
            stack.enter_context(patch.object(socket, "SO_PEERCRED", 17, create=True))
            stack.enter_context(patch("tools.ai_forge.governor_broker._validate_directory"))
            stack.enter_context(patch("tools.ai_forge.governor_broker._validate_database"))
            lock = stack.enter_context(patch("tools.ai_forge.governor_broker._acquire_database_lock"))
            stack.enter_context(patch("tools.ai_forge.governor_broker._verify_locked_store"))
            create_socket = stack.enter_context(patch("tools.ai_forge.governor_broker.socket.socket"))
            with self.assertRaisesRegex(RuntimeError, "relationship failure"):
                ShadowBroker.open(socket_path=self.sock, database_path=self.db, expected_store_id=self.store.store_id)
            create_socket.assert_not_called()
            lock.return_value.close.assert_called_once()

    def test_socket_permission_failure_closes_listener(self):
        listener = Mock()
        with ExitStack() as stack:
            stack.enter_context(patch("tools.ai_forge.governor_broker.sys.platform", "linux"))
            stack.enter_context(patch("tools.ai_forge.governor_broker.os.geteuid", return_value=0, create=True))
            stack.enter_context(patch.object(socket, "SO_PEERCRED", 17, create=True))
            stack.enter_context(patch.object(socket, "AF_UNIX", 1, create=True))
            stack.enter_context(patch("tools.ai_forge.governor_broker._validate_directory"))
            stack.enter_context(patch("tools.ai_forge.governor_broker._validate_database"))
            lock = stack.enter_context(patch("tools.ai_forge.governor_broker._acquire_database_lock"))
            stack.enter_context(patch("tools.ai_forge.governor_broker._verify_locked_store"))
            stack.enter_context(patch("tools.ai_forge.governor_broker.socket.socket", return_value=listener))
            stack.enter_context(patch("tools.ai_forge.governor_broker.os.chmod", side_effect=OSError("denied")))
            with self.assertRaises(OSError):
                ShadowBroker.open(socket_path=self.sock, database_path=self.db, expected_store_id=self.store.store_id)
        listener.close.assert_called_once()
        listener.listen.assert_not_called()
        lock.return_value.close.assert_called_once()

    def test_contended_database_lock_blocks_startup_before_store_access(self):
        with ExitStack() as stack:
            stack.enter_context(patch("tools.ai_forge.governor_broker.sys.platform", "linux"))
            stack.enter_context(patch("tools.ai_forge.governor_broker.os.geteuid", return_value=0, create=True))
            stack.enter_context(patch.object(socket, "SO_PEERCRED", 17, create=True))
            stack.enter_context(patch("tools.ai_forge.governor_broker._validate_directory"))
            stack.enter_context(patch("tools.ai_forge.governor_broker._validate_database"))
            stack.enter_context(patch("tools.ai_forge.governor_broker._acquire_database_lock",
                                      side_effect=BlockingIOError("already held")))
            connect = stack.enter_context(patch("tools.ai_forge.governor_broker.ShadowManagedStore._connect"))
            reconcile = stack.enter_context(patch("tools.ai_forge.governor_broker.ShadowManagedStore.reconcile_fixture"))
            create_socket = stack.enter_context(patch("tools.ai_forge.governor_broker.socket.socket"))
            with self.assertRaises(BlockingIOError):
                ShadowBroker.open(socket_path=self.sock, database_path=self.db, expected_store_id=self.store.store_id)
            connect.assert_not_called()
            reconcile.assert_not_called()
            create_socket.assert_not_called()

    def test_lock_acquisition_errors_close_handle(self):
        handle = Mock()
        handle.fileno.return_value = 42
        opened = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1, st_dev=7, st_ino=8)
        changed = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1, st_dev=7, st_ino=9)
        fcntl = SimpleNamespace(LOCK_EX=2, LOCK_NB=4, flock=Mock())
        with patch.dict(sys.modules, {"fcntl": fcntl}), \
             patch("builtins.open", return_value=handle), \
             patch("tools.ai_forge.governor_broker.os.fstat", return_value=opened), \
             patch("tools.ai_forge.governor_broker.Path.lstat", return_value=changed):
            fcntl.flock.side_effect = BlockingIOError("held")
            with self.assertRaises(BlockingIOError):
                _acquire_database_lock(self.db)
            handle.close.assert_called_once()
            handle.close.reset_mock()
            fcntl.flock.side_effect = None
            with self.assertRaisesRegex(PermissionError, "inode changed"):
                _acquire_database_lock(self.db)
            handle.close.assert_called_once()
            fcntl.flock.assert_called_with(42, 6)

    def test_failed_bind_leaves_pending_job_untouched(self):
        snap = lambda: Snapshot(time.time(), 11000, 3000, 3000, 1000, "internal", True)
        self.store.begin_fixture(job_id="pending", ram_mib=100, vram_mib=0, gpu=False, sample=snap)
        listener = Mock()
        listener.bind.side_effect = OSError("address in use")
        with ExitStack() as stack:
            stack.enter_context(patch("tools.ai_forge.governor_broker.sys.platform", "linux"))
            stack.enter_context(patch("tools.ai_forge.governor_broker.os.geteuid", return_value=0, create=True))
            stack.enter_context(patch.object(socket, "SO_PEERCRED", 17, create=True))
            stack.enter_context(patch.object(socket, "AF_UNIX", 1, create=True))
            stack.enter_context(patch("tools.ai_forge.governor_broker._validate_directory"))
            stack.enter_context(patch("tools.ai_forge.governor_broker._validate_database"))
            lock = stack.enter_context(patch("tools.ai_forge.governor_broker._acquire_database_lock"))
            stack.enter_context(patch("tools.ai_forge.governor_broker._verify_locked_store"))
            stack.enter_context(patch("tools.ai_forge.governor_broker.socket.socket", return_value=listener))
            with self.assertRaises(OSError):
                ShadowBroker.open(socket_path=self.sock, database_path=self.db, expected_store_id=self.store.store_id)
        listener.close.assert_called_once()
        listener.listen.assert_not_called()
        lock.return_value.close.assert_called_once()
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT state FROM managed_jobs").fetchall(), [("PENDING",)])
            self.assertEqual(db.execute("SELECT state FROM events").fetchall(), [("PENDING",)])

    def test_listener_shadow_ipc_and_restart_fails_closed(self):
        snap = lambda: Snapshot(time.time(), 11000, 3000, 3000, 1000, "internal", True)
        prior = self.store.begin_fixture(job_id="prior", ram_mib=1500, vram_mib=0, gpu=False, sample=snap)
        self.assertEqual(prior["decision"], "SHADOW_RESERVED")
        client, server = socket.socketpair()
        listener, stale_listener, restart_listener = Mock(), Mock(), Mock()
        first_lock, stale_lock, restart_lock = Mock(), Mock(), Mock()
        listener.accept.return_value = (server, None)
        stale_listener.bind.side_effect = OSError("address in use")
        # Windows fixture only: path/credential checks are individually tested;
        # patching them is not Linux security evidence.
        with patch("tools.ai_forge.governor_broker.sys.platform", "linux"), \
             patch("tools.ai_forge.governor_broker.os.geteuid", return_value=0, create=True), \
             patch.object(socket, "SO_PEERCRED", 17, create=True), \
             patch.object(socket, "AF_UNIX", 1, create=True), \
             patch("tools.ai_forge.governor_broker.socket.socket", side_effect=[listener, stale_listener, restart_listener]), \
             patch("tools.ai_forge.governor_broker.os.chmod"), \
             patch("tools.ai_forge.governor_broker._validate_directory"), \
             patch("tools.ai_forge.governor_broker._validate_database"), \
             patch("tools.ai_forge.governor_broker._acquire_database_lock", side_effect=[first_lock, stale_lock, restart_lock]), \
             patch("tools.ai_forge.governor_broker._verify_locked_store"), \
             patch("tools.ai_forge.governor_broker.live_snapshot", side_effect=snap) as sample, \
             patch("tools.ai_forge.governor_ipc._peer_credentials", return_value=(42, 0, 0)):
            broker = ShadowBroker.open(socket_path=self.sock, database_path=self.db, expected_store_id=self.store.store_id)
            first_lock.close.assert_not_called()
            thread = threading.Thread(target=broker.serve_once)
            thread.start()
            with client:
                client.settimeout(3)
                request = dict(method="shadow_reserve", job_id="new", ram_mib=100, vram_mib=0, gpu=False)
                client.sendall(json.dumps(request).encode() + b"\n")
                result = json.loads(client.recv(4096))
            thread.join(3)
            self.assertFalse(thread.is_alive())
            self.assertEqual(result["decision"], "HOLD")
            self.assertEqual(result["reason"], "listener is preview-only")
            self.assertFalse(result["authorizes_dispatch"])
            self.assertFalse(result["releases_resources"])
            sample.assert_not_called()
            with closing(sqlite3.connect(self.db)) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM managed_jobs").fetchone()[0], 1)
            broker.close()
            first_lock.close.assert_called_once()
            with self.assertRaises(OSError):
                ShadowBroker.open(socket_path=self.sock, database_path=self.db, expected_store_id=self.store.store_id)
            stale_lock.close.assert_called_once()
            restarted = ShadowBroker.open(socket_path=self.sock, database_path=self.db, expected_store_id=self.store.store_id)
            restarted.close()
            restart_lock.close.assert_called_once()
            self.assertEqual(self.store.begin_fixture(job_id="after", ram_mib=1500, vram_mib=0,
                                                    gpu=False, sample=snap)["decision"], "HOLD")
            with closing(sqlite3.connect(self.db)) as db:
                self.assertEqual(db.execute("SELECT state,ram_mib FROM managed_jobs WHERE job_id='prior'").fetchone(),
                                 ("UNCERTAIN", 1500))

    @unittest.skipUnless(ISOLATED_LINUX_ROOT, LINUX_FIXTURE_REASON)
    def test_linux_real_socket_peer_and_restart(self):
        with tempfile.TemporaryDirectory(dir="/root") as root:
            directory = Path(root)
            os.chmod(directory, 0o700)
            database, endpoint = directory / "state.sqlite", directory / "broker.sock"
            store = ShadowManagedStore.create_fixture(database)
            os.chmod(database, 0o600)
            snap = lambda: Snapshot(time.time(), 11000, 3000, 3000, 1000, "internal", True)
            store.begin_fixture(job_id="prior", ram_mib=1500, vram_mib=0, gpu=False, sample=snap)
            broker = ShadowBroker.open(socket_path=endpoint, database_path=database, expected_store_id=store.store_id)
            self.addCleanup(broker.close)
            alternate = directory / "alternate.sock"
            with self.assertRaises(BlockingIOError):
                ShadowBroker.open(socket_path=alternate, database_path=database, expected_store_id=store.store_id)
            self.assertFalse(alternate.exists())
            worker = threading.Thread(target=broker.serve_once)
            worker.start()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(3)
                client.connect(str(endpoint))
                request = dict(method="shadow_reserve", job_id="ticket", ram_mib=1500, vram_mib=0, gpu=False)
                client.sendall(json.dumps(request).encode() + b"\n")
                result = json.loads(client.recv(4096))
            worker.join(3)
            self.assertFalse(worker.is_alive())
            self.assertEqual(result["decision"], "HOLD")
            self.assertFalse(result["authorizes_dispatch"])
            self.assertEqual(stat.S_IMODE(endpoint.lstat().st_mode), 0o600)
            broker.close()
            with self.assertRaises(OSError):
                ShadowBroker.open(socket_path=endpoint, database_path=database, expected_store_id=store.store_id)
            endpoint.unlink()
            restarted = ShadowBroker.open(socket_path=endpoint, database_path=database, expected_store_id=store.store_id)
            restarted.close()
            self.assertEqual(store.begin_fixture(job_id="later", ram_mib=1500, vram_mib=0,
                                               gpu=False, sample=snap)["decision"], "HOLD")


    @unittest.skipUnless(ISOLATED_LINUX_ROOT, LINUX_FIXTURE_REASON)
    def test_linux_distinct_uid_denied_by_socket_permissions_and_peer_auth(self):
        # Never change production socket permissions. The abstract listener is a
        # separate kernel-only fixture to exercise peer auth independently of DAC.
        with tempfile.TemporaryDirectory(dir="/root") as root:
            directory = Path(root)
            database, endpoint = directory / "state.sqlite", directory / "broker.sock"
            store = ShadowManagedStore.create_fixture(database)
            os.chmod(database, 0o600)
            broker = ShadowBroker.open(socket_path=endpoint, database_path=database, expected_store_id=store.store_id)
            try:
                self.assertEqual(stat.S_IMODE(endpoint.lstat().st_mode), 0o600)
                denied = subprocess.run([sys.executable, "-I", "-B", "-c", """
import socket, sys
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
    conn.settimeout(3)
    try:
        conn.connect(sys.argv[1])
    except PermissionError:
        sys.exit(0)
    sys.exit(1)
""", str(endpoint)], user=65534, group=65534, extra_groups=[], cwd="/",
                                        capture_output=True, timeout=5)
                self.assertEqual(denied.returncode, 0, denied.stderr)
                before = database.read_bytes()
                sample = Mock(side_effect=AssertionError("unauthorized peer reached sampler"))
                address = "aios-governor-fixture-" + uuid.uuid4().hex
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                    listener.bind("\0" + address)
                    listener.listen(1)
                    listener.settimeout(5)
                    child = subprocess.Popen([sys.executable, "-I", "-B", "-c", """
import json, socket, sys
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
    conn.settimeout(3)
    conn.connect(chr(0) + sys.argv[1])
    try:
        conn.sendall(json.dumps(dict(method='shadow_preview', ram_mib=1,
                                    vram_mib=0, gpu=False)).encode() + bytes([10]))
        assert conn.recv(4096) == b''
    except (BrokenPipeError, ConnectionResetError):
        pass
""", address], user=65534, group=65534, extra_groups=[], cwd="/",
                                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    try:
                        conn, _ = listener.accept()
                        with conn:
                            self.assertEqual(_peer_credentials(conn), (child.pid, 65534, 65534))
                            handle_shadow_connection(conn, allowed_uids=frozenset({0}),
                                                     store=store, sample=sample)
                        _, err = child.communicate(timeout=5)
                        self.assertEqual(child.returncode, 0, err)
                    finally:
                        if child.poll() is None:
                            child.kill()
                        child.communicate(timeout=5)
                sample.assert_not_called()
                self.assertEqual(database.read_bytes(), before)
            finally:
                broker.close()

    @unittest.skipUnless(ISOLATED_LINUX_ROOT, LINUX_FIXTURE_REASON)
    def test_linux_abrupt_broker_exit_preserves_uncertain_budget(self):
        with tempfile.TemporaryDirectory(dir="/root") as root:
            directory = Path(root)
            database, endpoint = directory / "state.sqlite", directory / "broker.sock"
            ready = directory / "ready"
            store = ShadowManagedStore.create_fixture(database)
            os.chmod(database, 0o600)
            snap = lambda: Snapshot(time.time(), 11000, 3000, 3000, 1000, "internal", True)
            prior = store.begin_fixture(job_id="prior", ram_mib=1500, vram_mib=0,
                                        gpu=False, sample=snap)
            self.assertEqual(prior["decision"], "SHADOW_RESERVED")
            child = subprocess.Popen([sys.executable, "-B", "-c", """
import os, sys, time
from pathlib import Path
from tools.ai_forge.governor_broker import ShadowBroker
from tools.ai_forge.governor_managed import ShadowManagedStore
path, endpoint, ready = map(Path, sys.argv[1:4])
store_id = sys.argv[4]
assert ShadowManagedStore(path, expected_store_id=store_id).bind_fixture('prior', os.getpid())['state'] == 'OBSERVED'
broker = ShadowBroker.open(socket_path=endpoint, database_path=path, expected_store_id=store_id)
ready.touch(exist_ok=False)
time.sleep(20)
""", str(database), str(endpoint), str(ready), store.store_id],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                deadline = time.monotonic() + 8
                while not ready.exists() and child.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue(ready.exists() and child.poll() is None, "fixture broker did not start")
                with closing(sqlite3.connect(database)) as db:
                    self.assertEqual(db.execute("SELECT state,pid FROM managed_jobs").fetchall(),
                                     [("OBSERVED", child.pid)])
                alternate = directory / "alternate.sock"
                with self.assertRaises(BlockingIOError):
                    ShadowBroker.open(socket_path=alternate, database_path=database, expected_store_id=store.store_id)
                self.assertFalse(alternate.exists())
                child.kill()  # only this spawned disposable fixture process
                child.communicate(timeout=5)
                self.assertLess(child.returncode, 0)
                self.assertTrue(stat.S_ISSOCK(endpoint.lstat().st_mode))
                with self.assertRaises(OSError):
                    ShadowBroker.open(socket_path=endpoint, database_path=database, expected_store_id=store.store_id)
                with closing(sqlite3.connect(database)) as db:
                    self.assertEqual(db.execute("SELECT state FROM managed_jobs").fetchall(), [("OBSERVED",)])
                endpoint.unlink()  # own fixture socket, after confirmed child exit
                restarted = ShadowBroker.open(socket_path=endpoint, database_path=database, expected_store_id=store.store_id)
                try:
                    self.assertEqual(store.begin_fixture(job_id="later", ram_mib=1500,
                                                         vram_mib=0, gpu=False, sample=snap)["decision"], "HOLD")
                    with closing(sqlite3.connect(database)) as db:
                        self.assertEqual(db.execute("SELECT state,ram_mib,token FROM managed_jobs").fetchall(),
                                         [("UNCERTAIN", 1500, prior["token"])])
                        self.assertEqual(db.execute("SELECT state FROM events ORDER BY id").fetchall(),
                                         [("PENDING",), ("OBSERVED",), ("UNCERTAIN",)])
                finally:
                    restarted.close()
            finally:
                if child.poll() is None:
                    child.kill()
                child.communicate(timeout=5)


if __name__ == "__main__":
    unittest.main()
