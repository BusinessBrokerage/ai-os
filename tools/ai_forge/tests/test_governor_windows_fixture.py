import os
import subprocess
import sys
import time
import unittest
from dataclasses import replace

from tools.ai_forge.governor_jobs import windows_identity
from tools.ai_forge.governor_windows_fixture import (
    fixture_client, fixture_connected, fixture_name, fixture_peer, fixture_server,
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


if __name__ == "__main__":
    unittest.main()
