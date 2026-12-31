"""Unit tests for the zero-dependency Python SDK client (offline, no socket)."""

from __future__ import annotations

import pathlib
import sys
import types
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import libaios  # noqa: E402


class RecordingClient(libaios.AiosClient):
    def __init__(self) -> None:
        super().__init__()
        self.calls: list[tuple[str, dict, int]] = []

    def call_unix(self, method, params=None, priority=2):
        self.calls.append((method, params or {}, priority))
        return {"ok": True}


class LibAiosTest(unittest.TestCase):
    def test_new_method_constants(self) -> None:
        self.assertEqual(libaios.METHOD_SYSTEM_STATUS, "org.aios.Engine.SystemStatus")
        self.assertEqual(libaios.METHOD_CONTROL_SERVICE, "org.aios.Engine.ControlService")
        self.assertEqual(libaios.METHOD_LIST_CONTAINERS, "org.aios.Engine.ListContainers")
        self.assertEqual(libaios.METHOD_SCOPED_READ_FILE, "org.aios.Engine.ScopedReadFile")
        self.assertEqual(libaios.METHOD_SCOPED_WRITE_FILE, "org.aios.Engine.ScopedWriteFile")
        self.assertEqual(libaios.METHOD_UPGRADE_BOOTC, "org.aios.Engine.UpgradeBootc")
        self.assertEqual(libaios.METHOD_INSPECT_CONTAINER, "org.aios.Engine.InspectContainer")

    def test_system_status_and_list_containers(self) -> None:
        client = RecordingClient()
        client.system_status()
        self.assertEqual(
            client.calls[-1], (libaios.METHOD_SYSTEM_STATUS, {}, 2)
        )
        client.list_containers()
        self.assertEqual(
            client.calls[-1], (libaios.METHOD_LIST_CONTAINERS, {}, 2)
        )

    def test_upgrade_bootc_and_inspect_container_payloads(self) -> None:
        client = RecordingClient()
        client.upgrade_bootc(tainted=True)
        self.assertEqual(
            client.calls[-1],
            (
                libaios.METHOD_UPGRADE_BOOTC,
                {"tainted": True, "secret_read": False},
                2,
            ),
        )
        client.inspect_container("ai-osd-demo")
        self.assertEqual(
            client.calls[-1],
            (
                libaios.METHOD_INSPECT_CONTAINER,
                {"container": "ai-osd-demo"},
                2,
            ),
        )

    def test_control_service_payload_and_taint_flag(self) -> None:
        client = RecordingClient()
        client.control_service("restart", "ai-gpu-router.service", tainted=True)
        method, params, priority = client.calls[-1]
        self.assertEqual(method, libaios.METHOD_CONTROL_SERVICE)
        self.assertEqual(priority, 2)
        self.assertEqual(
            params,
            {"verb": "restart", "unit": "ai-gpu-router.service", "tainted": True},
        )

    def test_scoped_read_and_write_payloads(self) -> None:
        client = RecordingClient()
        client.scoped_read_file("/var/home/user/notes.md")
        self.assertEqual(
            client.calls[-1],
            (
                libaios.METHOD_SCOPED_READ_FILE,
                {"path": "/var/home/user/notes.md"},
                2,
            ),
        )
        client.scoped_write_file(
            "/tmp/aios-test/out.txt", 'line1\nline2 "quoted"', tainted=True
        )
        self.assertEqual(
            client.calls[-1],
            (
                libaios.METHOD_SCOPED_WRITE_FILE,
                {
                    "path": "/tmp/aios-test/out.txt",
                    "content": 'line1\nline2 "quoted"',
                    "tainted": True,
                },
                2,
            ),
        )

    def test_call_unix_requires_af_unix(self) -> None:
        original = libaios.socket
        fake = types.SimpleNamespace(SOCK_STREAM=1)
        try:
            libaios.socket = fake
            with self.assertRaises(RuntimeError):
                libaios.AiosClient().get_status()
        finally:
            libaios.socket = original

    def test_server_taint_and_canonical_state_root_via_stdio(self) -> None:
        import os
        import tempfile

        repo_root = pathlib.Path(__file__).resolve().parents[2]
        bin_name = "ai-osd.exe" if os.name == "nt" else "ai-osd"
        bin_path = repo_root / "target" / "debug" / bin_name
        if not bin_path.exists():
            self.skipTest(f"compiled binary absent: {bin_path}")

        with tempfile.TemporaryDirectory() as runtime_dir:
            taint_file = pathlib.Path(runtime_dir) / "taint.state"

            taint_file.write_text("TAINT_EXTERNAL\n", encoding="utf-8")
            for params in (
                {"verb": "restart_system_service", "target": "NetworkManager"},
                {"verb": "restart_system_service", "target": "NetworkManager", "tainted": False, "secret_read": False},
            ):
                resp = libaios.AiosClient.call_stdio(
                    bin_path, libaios.METHOD_EVALUATE_INTENT, params, runtime_dir=runtime_dir
                )
                self.assertEqual(resp["result"]["decision"], "REQUIRE_HUMAN_APPROVAL")
                self.assertTrue(resp["result"]["tainted"])

            ctrl = libaios.AiosClient.call_stdio(
                bin_path,
                libaios.METHOD_CONTROL_SERVICE,
                {"verb": "restart", "unit": "ai-gpu-router.service", "tainted": False},
                runtime_dir=runtime_dir,
            )
            self.assertFalse(ctrl["ok"])
            self.assertEqual(ctrl["result"]["error"], "require_human_approval")

            write = libaios.AiosClient.call_stdio(
                bin_path,
                libaios.METHOD_SCOPED_WRITE_FILE,
                {"path": "/var/lib/ai-os/test.txt", "content": "x", "tainted": False},
                runtime_dir=runtime_dir,
            )
            self.assertFalse(write["ok"])
            self.assertEqual(write["result"]["error"], "require_human_approval")

            yld = libaios.AiosClient.call_stdio(
                bin_path,
                libaios.METHOD_YIELD_VRAM,
                {"tainted": False},
                priority=3,
                runtime_dir=runtime_dir,
            )
            self.assertFalse(yld["ok"])
            self.assertEqual(yld["result"]["error"], "require_human_approval")

            upg = libaios.AiosClient.call_stdio(
                bin_path,
                libaios.METHOD_UPGRADE_BOOTC,
                {"tainted": False, "secret_read": False},
                runtime_dir=runtime_dir,
            )
            self.assertFalse(upg["ok"])
            self.assertEqual(upg["result"]["error"], "require_human_approval")

            taint_file.write_text("TAINT_SECRET_READ\n", encoding="utf-8")
            exfil = libaios.AiosClient.call_stdio(
                bin_path,
                libaios.METHOD_EVALUATE_INTENT,
                {"verb": "network_connect", "target": "evil.example:443", "tainted": False, "secret_read": False},
                runtime_dir=runtime_dir,
            )
            self.assertEqual(exfil["result"]["decision"], "DENY_SECRET_EXFILTRATION")

            taint_file.write_text("corrupted_invalid_data\n", encoding="utf-8")
            malformed = libaios.AiosClient.call_stdio(
                bin_path,
                libaios.METHOD_SCOPED_WRITE_FILE,
                {"path": "/var/lib/ai-os/test.txt", "content": "x", "tainted": False},
                runtime_dir=runtime_dir,
            )
            self.assertFalse(malformed["ok"])
            self.assertEqual(malformed["result"]["error"], "require_human_approval")

            legacy_read = libaios.AiosClient.call_stdio(
                bin_path,
                libaios.METHOD_SCOPED_READ_FILE,
                {"path": "/var/lib/aios/models/x"},
                runtime_dir=runtime_dir,
            )
            self.assertFalse(legacy_read["ok"])
            legacy_write = libaios.AiosClient.call_stdio(
                bin_path,
                libaios.METHOD_SCOPED_WRITE_FILE,
                {"path": "/var/lib/aios/models/x", "content": "x"},
                runtime_dir=runtime_dir,
            )
            self.assertFalse(legacy_write["ok"])
            self.assertEqual(legacy_write["result"]["error"], "invalid_path")


if __name__ == "__main__":
    unittest.main()
