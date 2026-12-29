import json
import hashlib
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import MagicMock, patch

from tools.ai_forge.governor_client import cli_main, preview
from tools.ai_forge.governor_broker import ShadowBroker
from tools.ai_forge.governor import Snapshot
from tools.ai_forge.governor_ipc import handle_shadow_connection
from tools.ai_forge.governor_managed import ShadowManagedStore


class ShadowClientTests(unittest.TestCase):
    def test_opt_out_and_invalid_never_open_socket(self):
        with patch("tools.ai_forge.governor_client.socket.socket") as make_socket:
            result = preview(enabled=False, ram_mib=100, vram_mib=0, gpu=False)
            self.assertEqual(result["decision"], "HOLD")
            self.assertFalse(result["authorizes_dispatch"])
            self.assertEqual(preview(enabled=True, ram_mib=float("nan"), vram_mib=0, gpu=False)["decision"], "HOLD")
            make_socket.assert_not_called()

    def test_oversized_numeric_request_never_opens_socket(self):
        with patch("tools.ai_forge.governor_client.socket.socket") as make_socket:
            for invalid in (10**1000, -(10**1000), 2**63, 1e308):
                for ram, vram in ((invalid, 0), (100, invalid)):
                    result = preview(enabled=True, ram_mib=ram, vram_mib=vram, gpu=True)
                    self.assertEqual(result["decision"], "HOLD")
                    self.assertFalse(result["authorizes_dispatch"])
            make_socket.assert_not_called()

    def test_unsupported_platform_returns_hold(self):
        with patch("tools.ai_forge.governor_client.sys.platform", "win32"), \
             patch("tools.ai_forge.governor_client.socket.socket") as make_socket:
            result = preview(enabled=True, ram_mib=100, vram_mib=0, gpu=False)
        self.assertEqual(result["decision"], "HOLD")
        make_socket.assert_not_called()

    def run_reply(self, raw, *, uid=0):
        conn = MagicMock()
        conn.__enter__.return_value = conn
        if isinstance(raw, list):
            conn.recv.side_effect = raw
        else:
            conn.recv.return_value = raw
        with ExitStack() as stack:
            stack.enter_context(patch("tools.ai_forge.governor_client.sys.platform", "linux"))
            stack.enter_context(patch.object(socket, "SO_PEERCRED", 17, create=True))
            stack.enter_context(patch.object(socket, "AF_UNIX", 1, create=True))
            stack.enter_context(patch("tools.ai_forge.governor_client._validate_endpoint"))
            stack.enter_context(patch("tools.ai_forge.governor_client._peer_credentials", return_value=(42, uid, uid)))
            stack.enter_context(patch("tools.ai_forge.governor_client.socket.socket", return_value=conn))
            result = preview(enabled=True, ram_mib=100, vram_mib=0, gpu=False)
        return result, conn

    def test_read_only_request_and_valid_response(self):
        reply = dict(mode="shadow_preview", decision="WOULD_FIT", reason="",
                     authorizes_dispatch=False, releases_resources=False)
        result, conn = self.run_reply(json.dumps(reply).encode() + b"\n")
        self.assertEqual(result, reply)
        request = json.loads(conn.sendall.call_args.args[0])
        self.assertEqual(request, dict(method="shadow_preview", ram_mib=100, vram_mib=0, gpu=False))

    def test_fragmented_response_within_deadline_is_advisory(self):
        reply = dict(mode="shadow_preview", decision="WOULD_FIT", reason="",
                     authorizes_dispatch=False, releases_resources=False)
        raw = json.dumps(reply).encode() + b"\n"
        with patch("time.monotonic", side_effect=[0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7]):
            result, conn = self.run_reply([raw[:20], raw[20:]])
        self.assertEqual(result, reply)
        self.assertEqual(conn.recv.call_count, 2)
        timeouts = [call.args[0] for call in conn.settimeout.call_args_list]
        self.assertEqual(len(timeouts), 4)
        self.assertTrue(all(a > b > 0 for a, b in zip(timeouts, timeouts[1:])))

    def test_fragmented_response_cannot_extend_deadline(self):
        reply = dict(mode="shadow_preview", decision="WOULD_FIT", reason="",
                     authorizes_dispatch=False, releases_resources=False)
        raw = json.dumps(reply).encode() + b"\n"
        with patch("time.monotonic",
                   side_effect=[0.0, 0.1, 0.2, 0.4, 0.8, 1.1]):
            result, conn = self.run_reply([raw[:20], raw[20:]])
        self.assertEqual(result["decision"], "HOLD")
        self.assertEqual(conn.recv.call_count, 1)

    def test_late_complete_response_fails_closed(self):
        raw = b'{"mode":"shadow_preview","decision":"WOULD_FIT","reason":"","authorizes_dispatch":false,"releases_resources":false}\n'
        with patch("time.monotonic",
                   side_effect=[0.0, 0.1, 0.2, 0.3, 1.1]):
            result, _conn = self.run_reply(raw)
        self.assertEqual(result["decision"], "HOLD")

    def test_deeply_nested_json_fails_closed(self):
        raw = b'{"reason":' + b"[" * 1800 + b"0" + b"]" * 1800 + b"}\n"
        original_limit = sys.getrecursionlimit()
        try:
            sys.setrecursionlimit(1000)
            result, _conn = self.run_reply(raw)
        finally:
            sys.setrecursionlimit(original_limit)
        self.assertEqual(result["decision"], "HOLD")
        self.assertFalse(result["authorizes_dispatch"])

    def test_untrusted_peer_never_receives_request(self):
        result, conn = self.run_reply(b"", uid=1000)
        self.assertEqual(result["decision"], "HOLD")
        conn.sendall.assert_not_called()

    def test_bad_response_fails_closed(self):
        for raw in (b"", b"not-json\n", b'{"mode":"shadow_preview","mode":"x"}\n',
                    b'{"mode":"shadow_preview","decision":"WOULD_FIT","reason":"",'
                    b'"authorizes_dispatch":true,"releases_resources":false}\n',
                    b"x" * 4097, b"{}\n{}\n"):
            with self.subTest(raw=raw[:30]):
                result, _conn = self.run_reply(raw)
                self.assertEqual(result["decision"], "HOLD")
                self.assertFalse(result["authorizes_dispatch"])

    def test_cli_opt_out_is_explicit_hold(self):
        with patch("tools.ai_forge.governor_client.socket.socket") as make_socket, redirect_stdout(StringIO()) as out:
            code = cli_main(["--ram-mib", "100", "--vram-mib", "0"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out.getvalue())["decision"], "HOLD")
        make_socket.assert_not_called()

    @unittest.skipUnless(
        sys.platform.startswith("linux") and getattr(os, "geteuid", lambda: -1)() == 0
        and hasattr(socket, "SO_PEERCRED") and os.environ.get("AIOS_GOVERNOR_LINUX_FIXTURE") == "1",
        "requires explicitly opted-in isolated root Linux fixture",
    )
    def test_linux_real_client_and_broker_hold_without_authoritative_inventory(self):
        # Only the endpoint location changes. The real kernel peer credentials,
        # socket metadata, broker sampler and SQLite read-only path stay intact.
        with tempfile.TemporaryDirectory(dir="/root") as root:
            directory = Path(root)
            database, endpoint = directory / "managed.sqlite", directory / "broker.sock"
            store = ShadowManagedStore.create_fixture(database)
            os.chmod(database, 0o600)
            broker = ShadowBroker.open(socket_path=endpoint, database_path=database, expected_store_id=store.store_id)
            try:
                broker.listener.settimeout(3)
                before = hashlib.sha256(store.path.read_bytes()).hexdigest()
                errors = []
                def serve():
                    try:
                        broker.serve_once()
                    except Exception as exc:
                        errors.append(exc)
                worker = threading.Thread(target=serve)
                worker.start()
                try:
                    with patch("tools.ai_forge.governor_client.SOCKET_PATH", endpoint):
                        result = preview(enabled=True, ram_mib=100, vram_mib=0, gpu=False)
                finally:
                    worker.join(4)
                self.assertFalse(worker.is_alive())
                self.assertEqual(errors, [])
                self.assertEqual(result, dict(
                    mode="shadow_preview", decision="HOLD", reason="telemetry unavailable or stale",
                    authorizes_dispatch=False, releases_resources=False,
                ))
                self.assertEqual(hashlib.sha256(store.path.read_bytes()).hexdigest(), before)
            finally:
                broker.close()

    def test_end_to_end_preview_does_not_change_store(self):
        with tempfile.TemporaryDirectory() as td:
            store = ShadowManagedStore.create_fixture(Path(td) / "managed.sqlite")
            before = hashlib.sha256(store.path.read_bytes()).hexdigest()
            client, server = socket.socketpair()
            class ConnectedSocket:
                def __enter__(self): return self
                def __exit__(self, *_args): client.close()
                def connect(self, _path): pass
                def __getattr__(self, name): return getattr(client, name)
            sample = lambda: Snapshot(time.time(), 11000, 3000, 3000, 1000, "internal", True)
            def serve():
                with server:
                    handle_shadow_connection(server, allowed_uids=frozenset({1000}), store=store, sample=sample)
            with ExitStack() as stack:
                stack.enter_context(patch("tools.ai_forge.governor_client.sys.platform", "linux"))
                stack.enter_context(patch.object(socket, "SO_PEERCRED", 17, create=True))
                stack.enter_context(patch.object(socket, "AF_UNIX", 1, create=True))
                stack.enter_context(patch("tools.ai_forge.governor_client._validate_endpoint"))
                stack.enter_context(patch("tools.ai_forge.governor_client._peer_credentials", return_value=(42, 0, 0)))
                stack.enter_context(patch("tools.ai_forge.governor_ipc._peer_credentials", return_value=(43, 1000, 1000)))
                stack.enter_context(patch("tools.ai_forge.governor_client.socket.socket", return_value=ConnectedSocket()))
                worker = threading.Thread(target=serve)
                worker.start()
                result = preview(enabled=True, ram_mib=100, vram_mib=0, gpu=False)
                worker.join(3)
            self.assertFalse(worker.is_alive())
            self.assertEqual(result["decision"], "WOULD_FIT")
            self.assertFalse(result["authorizes_dispatch"])
            self.assertEqual(hashlib.sha256(store.path.read_bytes()).hexdigest(), before)


if __name__ == "__main__":
    unittest.main()
