import ctypes
import os
import subprocess
import sys
import time
import unittest
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from tools.ai_forge.governor_jobs import windows_identity
from tools.ai_forge.governor_windows_fixture import (
    fixture_client, fixture_connected, fixture_name, fixture_peer, fixture_server,
    fixture_status_client, fixture_status_server, _Api, _read_message,
    _write_message, _REQUEST, _MAX_MESSAGE,
)


class WindowsPipeFixtureTests(unittest.TestCase):
    def test_reject_arbitrary_pipe_name(self):
        with self.assertRaises(ValueError):
            with fixture_server(r"\\.\pipe\production"):
                self.fail("unexpected production pipe")

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_first_instance_and_reopen(self):
        name = fixture_name()
        with fixture_server(name) as server:
            self.assertFalse(fixture_connected(server))
            with self.assertRaises(OSError):
                with fixture_server(name):
                    self.fail("unexpected competing instance")
        with fixture_server(name) as restarted:
            self.assertFalse(fixture_connected(restarted))

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_cross_process_pinned_peer_and_wrong_identity(self):
        name = fixture_name()
        parent = windows_identity(os.getpid())
        self.assertIsNotNone(parent)
        script = """import sys
from tools.ai_forge.governor_jobs import ProcessIdentity
from tools.ai_forge.governor_windows_fixture import fixture_client
name, pid, epoch, birth = sys.argv[1:]
with fixture_client(name, ProcessIdentity('windows', int(pid), epoch, birth)):
    sys.stdin.buffer.read(1)
"""
        with fixture_server(name) as server:
            child = subprocess.Popen(
                [sys.executable, "-B", "-c", script, name, str(parent.pid), parent.epoch, parent.birth],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                deadline = time.monotonic() + 5
                while not fixture_connected(server):
                    if child.poll() is not None or time.monotonic() >= deadline:
                        self.fail("fixture client did not connect")
                    time.sleep(0.02)
                expected = windows_identity(child.pid)
                self.assertIsNotNone(expected)
                self.assertEqual(fixture_peer(server, expected, server_end=True), expected)
                with self.assertRaises(PermissionError):
                    fixture_peer(server, parent, server_end=True)
                with self.assertRaises(PermissionError):
                    fixture_peer(server, replace(expected, birth="1"), server_end=True)
                _, errors = child.communicate(input=b"x", timeout=5)
                self.assertEqual(child.returncode, 0, errors.decode(errors="replace"))
            finally:
                if child.poll() is None:
                    child.kill()
                child.communicate(timeout=5)

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_abrupt_fixture_server_exit_and_restart(self):
        name = fixture_name()
        script = """import sys
from tools.ai_forge.governor_windows_fixture import fixture_server
with fixture_server(sys.argv[1]):
    sys.stdin.buffer.read(1)
"""
        child = subprocess.Popen(
            [sys.executable, "-B", "-c", script, name],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            expected = windows_identity(child.pid)
            self.assertIsNotNone(expected)
            deadline = time.monotonic() + 5
            while True:
                try:
                    with fixture_client(name, expected) as client:
                        child.kill()  # only this disposable fixture subprocess
                        child.wait(timeout=5)
                        self.assertIsNone(windows_identity(child.pid))
                        with self.assertRaises((PermissionError, OSError)):
                            fixture_peer(client, expected, server_end=False)
                    break
                except FileNotFoundError:
                    if child.poll() is not None or time.monotonic() >= deadline:
                        raise
                    time.sleep(0.02)
            with fixture_server(name) as restarted:
                self.assertFalse(fixture_connected(restarted))
        finally:
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=5)

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_client_rejects_wrong_pinned_server(self):
        name = fixture_name()
        parent = windows_identity(os.getpid())
        self.assertIsNotNone(parent)
        with fixture_server(name):
            with self.assertRaises(PermissionError):
                with fixture_client(name, replace(parent, birth="1")):
                    self.fail("unexpected client connection")


    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_native_status_round_trip_cross_process(self):
        name = fixture_name()
        parent = windows_identity(os.getpid())
        script = """import json, sys
from tools.ai_forge.governor_jobs import ProcessIdentity
from tools.ai_forge.governor_windows_fixture import fixture_status_client
name, pid, epoch, birth = sys.argv[1:]
print(json.dumps(fixture_status_client(name, ProcessIdentity("windows", int(pid), epoch, birth))))
"""
        with fixture_server(name) as server:
            child = subprocess.Popen(
                [sys.executable, "-B", "-c", script, name, str(parent.pid), parent.epoch, parent.birth],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                deadline = time.monotonic() + 5
                while not fixture_connected(server):
                    if child.poll() is not None or time.monotonic() >= deadline:
                        self.fail("fixture client did not connect")
                    time.sleep(0.01)
                fixture_status_server(server, windows_identity(child.pid))
                output, errors = child.communicate(timeout=5)
                self.assertEqual(child.returncode, 0, errors.decode(errors="replace"))
                import json
                self.assertEqual(json.loads(output), {
                    "decision": "HOLD", "reason": "fixture-only",
                    "authorizes_dispatch": False, "releases_resources": False,
                })
            finally:
                if child.poll() is None:
                    child.kill()
                child.communicate(timeout=5)

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_invalid_messages_no_reply(self):
        parent = windows_identity(os.getpid())
        for data in (
            b'{"method":"shadow_reserve"}\n',
            b'{"method":"fixture_status","method":"fixture_status"}\n',
            _REQUEST + b"{}\n",
            _REQUEST[:-1],
            b"\xff",
            b"x" * (_MAX_MESSAGE + 1),
        ):
            with self.subTest(data_length=len(data)):
                name = fixture_name()
                with fixture_server(name) as server, fixture_client(name, parent) as client:
                    self.assertTrue(fixture_connected(server))
                    api = _Api()
                    # Bypass the fixture writer only to exercise the kernel's
                    # actual oversized-message rejection path.
                    raw = ctypes.create_string_buffer(data)
                    count = ctypes.c_uint32()
                    api.check(api.WriteFile(client, raw, len(data), ctypes.byref(count), None))
                    self.assertEqual(count.value, len(data))
                    with self.assertRaises(ValueError):
                        fixture_status_server(server, parent)
                    with self.assertRaises(TimeoutError):
                        _read_message(api, client, time.monotonic() + 0.02)

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_silent_client_deadline_and_peer_reject_before_read(self):
        name = fixture_name()
        parent = windows_identity(os.getpid())
        with fixture_server(name) as server, fixture_client(name, parent):
            self.assertTrue(fixture_connected(server))
            with patch("tools.ai_forge.governor_windows_fixture._read_message") as read:
                with self.assertRaises(PermissionError):
                    fixture_status_server(server, replace(parent, birth="1"))
                read.assert_not_called()
            started = time.monotonic()
            with self.assertRaises(TimeoutError):
                fixture_status_server(server, parent)
            self.assertLess(time.monotonic() - started, 2.0)

    @unittest.skipUnless(os.name == "nt", "requires native Windows")
    def test_response_deadline_and_forged_authority(self):
        parent = windows_identity(os.getpid())
        for response in (None, b'{"decision":"WOULD_FIT","authorizes_dispatch":true}\n'):
            name = fixture_name()
            with self.subTest(response=response), fixture_server(name) as server:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    started = time.monotonic()
                    future = pool.submit(fixture_status_client, name, parent)
                    deadline = started + 0.8
                    while not fixture_connected(server):
                        if time.monotonic() >= deadline:
                            self.fail("fixture did not connect")
                        time.sleep(0.005)
                    api = _Api()
                    self.assertEqual(_read_message(api, server, deadline), _REQUEST)
                    if response is not None:
                        _write_message(api, server, response, deadline)
                    with self.assertRaises(TimeoutError if response is None else ValueError):
                        future.result(timeout=2)
                    self.assertLess(time.monotonic() - started, 2.0)


if __name__ == "__main__":
    unittest.main()
