import os
import secrets
import socket
import time
import unittest
from dataclasses import asdict, replace
from unittest.mock import patch

from tools.ai_forge import governor_studio_collector as studio
from tools.ai_forge.governor_collectors import Pin, _decode, _json, _tag
from tools.ai_forge.governor_jobs import ProcessIdentity


class StudioCollectorTests(unittest.TestCase):
    def setUp(self):
        self.target = ProcessIdentity("windows", 101, "windows-filetime-v1", "123")
        self.pin = Pin(replace(self.target, pid=102), secrets.token_bytes(32))
        self.issued = time.time()
        self.data = dict(target=asdict(self.target), captured_at=self.issued,
                         active_jobs=0, sprint_running=False, complete=False)

    def signed(self, **changes):
        payload = _json({**self.data, **changes})
        return _tag(self.pin, studio._DOMAIN, "g", "c", payload) + payload

    def test_authenticated_adapter_cannot_supply_a_studio_report(self):
        frame = self.signed()
        result = studio._verify(frame, self.pin, self.target, "g", "c", self.issued)
        self.assertTrue(result["adapter_authenticated"])
        self.assertEqual(result["decision"], "HOLD")
        for key in ("complete", "report_accepted", "inventory_verified", "authorizes_dispatch", "releases_resources"):
            self.assertIs(result[key], False)
        with self.assertRaises(ValueError):
            _decode(frame, self.pin, "studio", "g", "c", self.issued)

    def test_rejects_replay_forgery_wrong_peer_and_false_completeness(self):
        frame = self.signed()
        for changed in (frame[:-1], b"", self.signed(complete=True), self.signed(active_jobs=True),
                        self.signed(captured_at=self.issued-1), self.signed(captured_at=self.issued+60),
                        self.signed(target=asdict(replace(self.target, birth="124")))):
            with self.assertRaises((ValueError, PermissionError)):
                studio._verify(changed, self.pin, self.target, "g", "c", self.issued)
        for pin, generation, challenge in ((self.pin, "new", "c"), (self.pin, "g", "new"),
                                            (replace(self.pin, key=secrets.token_bytes(32)), "g", "c"),
                                            (replace(self.pin, process=self.target), "g", "c")):
            with self.assertRaises(PermissionError):
                studio._verify(frame, pin, self.target, generation, challenge, self.issued)

    def test_known_job_states_and_incomplete_summaries(self):
        jobs = [{"id": str(i), "status": state} for i, state in enumerate(
            ("passed", "needs_linux_toolchain", "cancelled", "running"))]
        self.assertEqual(studio._summary({"jobs": jobs}, {"running": True}), (1, True))
        for rows in (None, [{}], jobs + jobs, [{"id": "1", "status": "unknown"}]):
            with self.assertRaises(ValueError):
                studio._summary({"jobs": rows}, {"running": False})
        with self.assertRaises(ValueError):
            studio._summary({"jobs": []}, {})

    def test_socket_must_match_exact_server_and_client_port(self):
        addr = int.from_bytes(socket.inet_aton("127.0.0.1"), "little")
        row = (5, addr, socket.htons(3000), addr, socket.htons(51000), 101, 0)
        with patch.object(studio, "windows_identity", return_value=self.target), \
                patch.object(studio, "_tcp_rows", return_value=[row]) as rows:
            studio._check_target(self.target, 51000)
            with self.assertRaises(PermissionError):
                studio._check_target(self.target, 51001)
            for bad in ([], [row, row], [(*row[:5], 999, 0)]):
                rows.return_value = bad
                with self.assertRaises(PermissionError):
                    studio._check_target(self.target, 51000)

    @unittest.skipUnless(os.name == "nt", "Windows process pin")
    def test_stale_process_rejected_before_key_provisioning(self):
        pin = replace(studio.windows_identity(os.getpid()), birth="1")
        with patch.object(studio.subprocess, "Popen") as spawn:
            result = studio.observe_studio(pin)
            spawn.assert_not_called()
        self.assertFalse(result["adapter_authenticated"])
        self.assertFalse(result["report_accepted"])
        self.assertNotIn("active_jobs", result)
