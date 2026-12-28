import json
import hashlib
import socket
import sys
import tempfile
import threading
import time
import unittest
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch

from tools.ai_forge.governor import Snapshot
from tools.ai_forge.governor_ipc import _peer_credentials, handle_shadow_connection
from tools.ai_forge.governor_managed import ShadowManagedStore


class ShadowIpcTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = ShadowManagedStore.create_fixture(Path(self.tmp.name) / "ipc.sqlite")
        self.sample = Mock(side_effect=lambda: Snapshot(time.time(), 11000, 3000, 3000, 1000, "internal", True))

    def exchange(self, raw, *, uid=1000):
        client, server = socket.socketpair()
        def serve():
            with server, patch("tools.ai_forge.governor_ipc._peer_credentials", return_value=(42, uid, uid)):
                handle_shadow_connection(server, allowed_uids=frozenset({1000}), store=self.store,
                                         sample=self.sample, allow_fixture_reserve=True)
        thread = threading.Thread(target=serve)
        thread.start()
        with client:
            client.settimeout(3)
            client.sendall(raw)
            client.shutdown(socket.SHUT_WR)
            try:
                data = client.recv(4096)
            except ConnectionResetError:
                data = b""
        thread.join(3)
        self.assertFalse(thread.is_alive())
        return data

    def test_denies_unauthorized_before_read(self):
        conn = Mock()
        with patch("tools.ai_forge.governor_ipc._peer_credentials", return_value=(42, 2000, 2000)):
            handle_shadow_connection(conn, allowed_uids=frozenset({1000}), store=self.store, sample=self.sample)
        conn.recv.assert_not_called()
        self.sample.assert_not_called()

    def test_kernel_credential_failure_never_reads(self):
        conn = Mock()
        with patch("tools.ai_forge.governor_ipc._peer_credentials", side_effect=PermissionError()):
            handle_shadow_connection(conn, allowed_uids=frozenset({1000}), store=self.store, sample=self.sample)
        conn.recv.assert_not_called()

    def test_default_handler_cannot_reserve_even_with_complete_telemetry(self):
        conn = Mock()
        conn.recv.return_value = b'{"method":"shadow_reserve","job_id":"x","ram_mib":1,"vram_mib":0,"gpu":false}\n'
        before = hashlib.sha256(self.store.path.read_bytes()).hexdigest()
        with patch("tools.ai_forge.governor_ipc._peer_credentials", return_value=(42, 1000, 1000)):
            handle_shadow_connection(conn, allowed_uids=frozenset({1000}), store=self.store, sample=self.sample)
        result = json.loads(conn.sendall.call_args.args[0])
        self.assertEqual(result["decision"], "HOLD")
        self.assertFalse(result["authorizes_dispatch"])
        self.assertFalse(result["releases_resources"])
        self.sample.assert_not_called()
        self.assertEqual(hashlib.sha256(self.store.path.read_bytes()).hexdigest(), before)

    def test_expired_frame_never_reaches_sampler(self):
        conn = Mock()
        conn.recv.side_effect = [b'{"method":"shadow_preview",', b'"ram_mib":1,"vram_mib":0,"gpu":false}\n']
        with patch("tools.ai_forge.governor_ipc._peer_credentials", return_value=(42, 1000, 1000)), \
             patch("time.monotonic", side_effect=[0.0, 0.1, 0.6, 0.7, 1.1]):
            handle_shadow_connection(conn, allowed_uids=frozenset({1000}), store=self.store, sample=self.sample)
        self.sample.assert_not_called()
        conn.sendall.assert_not_called()

    def test_deeply_nested_json_never_crashes_handler(self):
        conn = Mock()
        raw = b'{"method":"shadow_preview","ram_mib":' + b'[' * 1900 + b'0' + b']' * 1900 + b'}\n'
        conn.recv.side_effect = [raw[i:i+1024] for i in range(0, len(raw), 1024)]
        with patch("tools.ai_forge.governor_ipc._peer_credentials", return_value=(42, 1000, 1000)):
            handle_shadow_connection(conn, allowed_uids=frozenset({1000}), store=self.store, sample=self.sample)
        conn.sendall.assert_not_called()
        self.sample.assert_not_called()

    def test_oversized_numeric_value_never_crashes_handler(self):
        raw = b'{"method":"shadow_preview","ram_mib":' + b'9' * 400 + b',"vram_mib":0,"gpu":false}\n'
        conn = Mock()
        conn.recv.return_value = raw
        with patch("tools.ai_forge.governor_ipc._peer_credentials", return_value=(42, 1000, 1000)):
            handle_shadow_connection(conn, allowed_uids=frozenset({1000}), store=self.store, sample=self.sample)
        conn.sendall.assert_not_called()
        self.sample.assert_not_called()

    def test_server_owned_sample_and_no_dispatch(self):
        request = dict(method="shadow_reserve", job_id="ticket", ram_mib=100, vram_mib=0, gpu=False)
        result = json.loads(self.exchange(json.dumps(request).encode() + b"\n"))
        self.assertEqual(result["decision"], "SHADOW_RESERVED")
        self.assertFalse(result["authorizes_dispatch"])
        self.sample.assert_called_once()
        with closing(sqlite3.connect(self.store.path)) as db:
            self.assertEqual(db.execute("SELECT job_id,state,ram_mib FROM managed_jobs").fetchall(),
                             [("1000:ticket", "PENDING", 100)])
        self.assertEqual(json.loads(self.exchange(json.dumps(request).encode() + b"\n"))["decision"], "HOLD")

    def test_client_telemetry_release_and_ambiguous_frames_rejected(self):
        base = b'{"method":"shadow_reserve","job_id":"x","ram_mib":1,"vram_mib":0,"gpu":false'
        for raw in (base + b',"active_jobs_known":true}\n',
                    base + b',"ram_mib":2}\n',
                    b'{"method":"release","token":"x"}\n',
                    b"x" * 4097 + b"\n",
                    base + b'}\n{}\n'):
            self.assertEqual(self.exchange(raw), b"")
        self.sample.assert_not_called()

    def test_incomplete_server_jobs_fail_closed(self):
        self.sample.side_effect = None
        self.sample.return_value = Snapshot(time.time(), 11000, 3000, 3000, 1000, "internal", False)
        request = dict(method="shadow_reserve", job_id="ticket", ram_mib=100, vram_mib=0, gpu=False)
        result = json.loads(self.exchange(json.dumps(request).encode() + b"\n"))
        self.assertEqual(result["decision"], "HOLD")
        self.assertFalse(result["authorizes_dispatch"])
        with closing(sqlite3.connect(self.store.path)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM managed_jobs").fetchone()[0], 0)

    def test_shadow_preview_never_changes_store(self):
        request = dict(method="shadow_preview", ram_mib=100, vram_mib=0, gpu=False)
        before = hashlib.sha256(self.store.path.read_bytes()).hexdigest()
        result = json.loads(self.exchange(json.dumps(request).encode() + b"\n"))
        self.assertEqual(result["decision"], "WOULD_FIT")
        self.assertFalse(result["authorizes_dispatch"])
        self.assertFalse(result["releases_resources"])
        self.assertEqual(hashlib.sha256(self.store.path.read_bytes()).hexdigest(), before)
        with closing(sqlite3.connect(self.store.path)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM managed_jobs").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)

    def test_shadow_preview_incomplete_telemetry_holds_without_write(self):
        self.sample.side_effect = None
        self.sample.return_value = Snapshot(time.time(), 11000, 3000, 3000, 1000, "internal", False)
        request = dict(method="shadow_preview", ram_mib=100, vram_mib=0, gpu=False)
        before = hashlib.sha256(self.store.path.read_bytes()).hexdigest()
        result = json.loads(self.exchange(json.dumps(request).encode() + b"\n"))
        self.assertEqual(result["decision"], "HOLD")
        self.assertFalse(result["authorizes_dispatch"])
        self.assertEqual(hashlib.sha256(self.store.path.read_bytes()).hexdigest(), before)

    def test_six_concurrent_shadow_ipc_clients_share_one_budget(self):
        gate = threading.Barrier(6)
        def client(index):
            user, server = socket.socketpair()
            def serve():
                with server:
                    handle_shadow_connection(server, allowed_uids=frozenset({1000}),
                                             store=self.store, sample=self.sample, allow_fixture_reserve=True)
            worker = threading.Thread(target=serve)
            worker.start()
            with user:
                user.settimeout(10)
                gate.wait(timeout=5)
                payload = dict(method="shadow_reserve", job_id=f"job-{index}",
                               ram_mib=1500, vram_mib=0, gpu=False)
                user.sendall(json.dumps(payload).encode() + b"\n")
                result = json.loads(user.recv(4096))
            worker.join(10)
            if worker.is_alive():
                raise TimeoutError("shadow IPC worker did not finish")
            return result
        with patch("tools.ai_forge.governor_ipc._peer_credentials", return_value=(42, 1000, 1000)):
            with ThreadPoolExecutor(max_workers=6) as pool:
                results = list(pool.map(client, range(6)))
        self.assertEqual(sum(r["decision"] == "SHADOW_RESERVED" for r in results), 1)
        self.assertTrue(all(not r["authorizes_dispatch"] for r in results))
        with closing(sqlite3.connect(self.store.path)) as db:
            self.assertEqual(db.execute("SELECT state,ram_mib FROM managed_jobs").fetchall(),
                             [("PENDING", 1500)])
            self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)

    @unittest.skipUnless(sys.platform.startswith("linux") and hasattr(socket, "SO_PEERCRED"), "Linux SO_PEERCRED required")
    def test_real_linux_peer_credentials(self):
        import os
        left, right = socket.socketpair()
        with left, right:
            pid, uid, gid = _peer_credentials(left)
            self.assertEqual((pid, uid, gid), (os.getpid(), os.geteuid(), os.getegid()))


if __name__ == "__main__":
    unittest.main()
