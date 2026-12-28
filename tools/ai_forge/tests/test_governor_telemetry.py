import ctypes
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from tools.ai_forge.governor_telemetry import linux_display, linux_processes, windows_processes


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def card(self, card, vendor):
        path = self.root / card / "device"
        path.mkdir(parents=True)
        (path / "vendor").write_text(vendor, encoding="ascii")

    def connector(self, name, status):
        path = self.root / name
        path.mkdir()
        (path / "status").write_text(status, encoding="ascii")

    def test_display_internal_and_conservative_external(self):
        self.card("card0", "0x8086")
        self.card("card1", "0x10de")
        self.connector("card0-eDP-1", "connected")
        self.connector("card0-HDMI-A-1", "disconnected")
        self.connector("card1-DP-1", "disconnected")
        self.assertEqual(linux_display(self.root), "internal")
        (self.root / "card0-HDMI-A-1" / "status").write_text("connected", encoding="ascii")
        self.assertEqual(linux_display(self.root), "external")
        (self.root / "card0-HDMI-A-1" / "status").write_text("unknown", encoding="ascii")
        self.assertIsNone(linux_display(self.root))

    def test_display_missing_nvidia_or_unknown_connector_fails_closed(self):
        self.card("card0", "0x8086")
        self.connector("card0-eDP-1", "connected")
        self.assertIsNone(linux_display(self.root))
        self.card("card1", "0x10de")
        self.assertIsNone(linux_display(self.root))
        self.connector("card1-DP-1", "disconnected")
        self.connector("card1-Writeback-1", "disconnected")
        self.assertIsNone(linux_display(self.root))
        self.assertIsNone(linux_display(self.root / "missing"))

    def test_display_rejects_changing_sensor_snapshot(self):
        self.card("card0", "0x10de")
        self.connector("card0-DP-1", "disconnected")
        original = Path.read_text
        states = iter(["disconnected", "connected"])
        def changing(path, *args, **kwargs):
            return next(states) if path.name == "status" else original(path, *args, **kwargs)
        with patch.object(Path, "read_text", changing):
            self.assertIsNone(linux_display(self.root))

    def test_process_observations_do_not_claim_job_completeness(self):
        for pid, name in ((12, "cargo"), (20, "private-app"), (45, "python3")):
            path = self.root / str(pid)
            path.mkdir()
            (path / "comm").write_text(name, encoding="utf-8")
        result = linux_processes(self.root)
        self.assertTrue(result["scan_ok"])
        self.assertFalse(result["jobs_complete"])
        self.assertEqual(result["processes"], [{"pid": 12, "name": "cargo"}, {"pid": 45, "name": "python3"}])
        (self.root / "45" / "comm").unlink()
        result = linux_processes(self.root)
        self.assertFalse(result["scan_ok"])
        self.assertFalse(result["jobs_complete"])
        self.assertEqual(result["processes"], [])

    def test_windows_unsupported_fails_closed(self):
        with patch("tools.ai_forge.governor_telemetry.os.name", "posix"):
            self.assertEqual(windows_processes(), {"scan_ok": False, "jobs_complete": False, "processes": []})

    def test_windows_snapshot_handle_failure_is_not_empty_success(self):
        kernel = MagicMock()
        kernel.CreateToolhelp32Snapshot.return_value = ctypes.c_void_p(-1).value
        with patch("tools.ai_forge.governor_telemetry.os.name", "nt"), \
             patch("tools.ai_forge.governor_telemetry.ctypes.WinDLL", return_value=kernel, create=True):
            self.assertEqual(windows_processes(), {"scan_ok": False, "jobs_complete": False, "processes": []})
        kernel.CloseHandle.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows Toolhelp required")
    def test_real_windows_snapshot_includes_this_python(self):
        result = windows_processes()
        self.assertTrue(result["scan_ok"])
        self.assertFalse(result["jobs_complete"])
        self.assertIn(os.getpid(), [item["pid"] for item in result["processes"]])


if __name__ == "__main__":
    unittest.main()
