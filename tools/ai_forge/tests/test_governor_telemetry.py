import ctypes
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from tools.ai_forge.governor_telemetry import (
    _DisplayMode, _DisplayPath, _windows_active_paths, linux_display, linux_processes,
    windows_display, windows_processes, windows_candidate_census, _interesting, live_processes,
)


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

    def test_windows_display_external_only_and_ambiguity_fails_closed(self):
        embedded = (1, 0, 1, 11, 1, 1, 1)
        hdmi = (2, 0, 2, 5, 1, 1, 1)
        hmd = (3, 0, 3, 11, 1, 1, 0x21)
        for paths, expected in (((embedded,), None), ((embedded, hdmi), "external"),
                                ((hmd,), "external"), ((), None),
                                (((1, 0, 1, 17, 1, 1, 1),), None),
                                (((1, 0, 1, 5, 0, 1, 1),), None),
                                (((1, 0, 1, 5, 1, 0, 1),), None),
                                (((1, 0, 1, 5, 1, 1, 5),), None)):
            with self.subTest(paths=paths), patch("tools.ai_forge.governor_telemetry._windows_active_paths", return_value=paths):
                self.assertEqual(windows_display(), expected)
        with patch("tools.ai_forge.governor_telemetry._windows_active_paths", side_effect=[(embedded,), (hdmi,)]):
            self.assertIsNone(windows_display())
        with patch("tools.ai_forge.governor_telemetry._windows_active_paths", return_value=None):
            self.assertIsNone(windows_display())

    def test_windows_display_struct_sizes(self):
        self.assertEqual(ctypes.sizeof(_DisplayPath), 72)
        self.assertEqual(ctypes.sizeof(_DisplayMode), 64)

    def test_windows_display_buffer_race_retry_and_failure(self):
        user = MagicMock()
        def sizes(_flags, paths, modes):
            ctypes.cast(paths, ctypes.POINTER(ctypes.c_uint32))[0] = 1
            ctypes.cast(modes, ctypes.POINTER(ctypes.c_uint32))[0] = 1
            return 0
        attempts = []
        def query(_flags, _count, paths, _mcount, _modes, _topology):
            attempts.append(1)
            if len(attempts) == 1:
                return 122
            paths[0].target.technology = 5
            paths[0].target.available = 1
            paths[0].flags = 1
            return 0
        user.GetDisplayConfigBufferSizes.side_effect = sizes
        user.QueryDisplayConfig.side_effect = query
        with patch("tools.ai_forge.governor_telemetry.os.name", "nt"), \
             patch("tools.ai_forge.governor_telemetry.ctypes.WinDLL", return_value=user, create=True):
            result = _windows_active_paths()
        self.assertEqual(len(attempts), 2)
        self.assertEqual(result[0][3:6], (5, 1, 1))
        user.GetDisplayConfigBufferSizes.side_effect = None
        user.GetDisplayConfigBufferSizes.return_value = 5
        with patch("tools.ai_forge.governor_telemetry.os.name", "nt"), \
             patch("tools.ai_forge.governor_telemetry.ctypes.WinDLL", return_value=user, create=True):
            self.assertIsNone(_windows_active_paths())

    @unittest.skipUnless(os.name == "nt", "Windows display APIs required")
    def test_real_windows_display_is_bounded_and_advisory(self):
        paths = _windows_active_paths()
        if paths is not None:
            self.assertGreater(len(paths), 0)
            self.assertLessEqual(len(paths), 64)
        self.assertIn(windows_display(), ("external", None))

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


class WindowsCandidateCensusTests(unittest.TestCase):
    @staticmethod
    def scan(*rows):
        return {"scan_ok": True, "jobs_complete": False,
                "processes": [{"pid": pid, "name": name} for pid, name in rows]}

    @staticmethod
    def identity(pid, birth="123"):
        from tools.ai_forge.governor_jobs import ProcessIdentity
        return ProcessIdentity("windows", pid, "windows-filetime-v1", birth)

    def test_stable_census_is_only_an_advisory_identity_observation(self):
        scans = [self.scan((7, "ollama.exe"), (4, "python.exe")),
                 self.scan((4, "python.exe"), (7, "ollama.exe"))]
        with patch("tools.ai_forge.governor_telemetry.windows_processes", side_effect=scans), \
             patch("tools.ai_forge.governor_jobs.windows_identity", side_effect=self.identity) as identity:
            result = windows_candidate_census()
        self.assertEqual(identity.call_count, 4)
        self.assertTrue(result["candidate_stable"])
        self.assertTrue(result["scan_ok"])
        self.assertEqual([(row["pid"], row["birth"]) for row in result["processes"]],
                         [(4, "123"), (7, "123")])
        self.assertFalse(result["jobs_complete"])
        self.assertFalse(result["inventory_verified"])
        self.assertFalse(result["authorizes_dispatch"])
        self.assertEqual(result["decision"], "HOLD")

    def test_candidate_birth_change_or_missing_handle_fails_closed(self):
        for observations in ((self.identity(7), self.identity(7, "456")),
                             (self.identity(7), None), (None,),
                             (self.identity(8),)):
            with self.subTest(observations=observations), \
                 patch("tools.ai_forge.governor_telemetry.windows_processes",
                       return_value=self.scan((7, "ollama.exe"))), \
                 patch("tools.ai_forge.governor_jobs.windows_identity", side_effect=observations):
                result = windows_candidate_census()
            self.assertFalse(result["scan_ok"])
            self.assertFalse(result["candidate_stable"])
            self.assertEqual(result["processes"], [])
            self.assertEqual(result["decision"], "HOLD")

    def test_candidate_set_churn_fails_closed(self):
        one = self.scan((7, "ollama.exe"))
        two = self.scan((7, "ollama.exe"), (8, "node.exe"))
        for scans in ((one, two), (two, one), (one, self.scan((7, "node.exe")))):
            with self.subTest(scans=scans), \
                 patch("tools.ai_forge.governor_telemetry.windows_processes", side_effect=scans), \
                 patch("tools.ai_forge.governor_jobs.windows_identity", side_effect=self.identity):
                result = windows_candidate_census()
            self.assertEqual(result["processes"], [])
            self.assertFalse(result["candidate_stable"])

    def test_duplicate_pid_and_failed_scan_fail_before_identity_probe(self):
        for scan in (self.scan((7, "ollama.exe"), (7, "node.exe")),
                     {"scan_ok": False, "jobs_complete": False, "processes": []}):
            with self.subTest(scan=scan), \
                 patch("tools.ai_forge.governor_telemetry.windows_processes", return_value=scan), \
                 patch("tools.ai_forge.governor_jobs.windows_identity") as identity:
                result = windows_candidate_census()
            identity.assert_not_called()
            self.assertFalse(result["scan_ok"])


    def test_live_processes_routes_windows_through_advisory_census(self):
        with patch("tools.ai_forge.governor_telemetry.os.name", "nt"), \
             patch("tools.ai_forge.governor_telemetry.windows_processes",
                   return_value=self.scan((7, "ollama.exe"))), \
             patch("tools.ai_forge.governor_jobs.windows_identity", side_effect=self.identity):
            result = live_processes()
        self.assertTrue(result["scan_ok"])
        self.assertEqual(result["processes"][0]["birth"], "123")
        self.assertFalse(result["jobs_complete"])
        self.assertFalse(result["inventory_verified"])
        self.assertFalse(result["authorizes_dispatch"])
        self.assertEqual(result["decision"], "HOLD")

    def test_census_discards_evidence_when_scan_exceeds_deadline(self):
        with patch("tools.ai_forge.governor_telemetry.time.monotonic", side_effect=[0, 0, 5]), \
             patch("tools.ai_forge.governor_telemetry.windows_processes",
                   return_value=self.scan((7, "ollama.exe"))), \
             patch("tools.ai_forge.governor_jobs.windows_identity") as identity:
            result = windows_candidate_census()
        identity.assert_not_called()
        self.assertFalse(result["scan_ok"])
        self.assertEqual(result["processes"], [])
        self.assertEqual(result["decision"], "HOLD")

    def test_ollama_names_are_candidates_not_job_proof(self):
        for name in ("Ollama.exe", "ollama app.exe", "ollama_llama_server.exe", "llama-server.exe"):
            self.assertTrue(_interesting(name))
        self.assertFalse(_interesting("not-ollama.exe"))



if __name__ == "__main__":
    unittest.main()
