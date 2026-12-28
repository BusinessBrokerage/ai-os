import importlib.util
import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("gaming_yield", ROOT / "os/scripts/gaming_yield.py")
gaming = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gaming)


class GamingYield(unittest.TestCase):
    def test_cpu_limits_are_service_directives(self):
        import configparser
        unit = configparser.ConfigParser(interpolation=None)
        unit.read(ROOT / "os/systemd/ai-cpu-router.service", encoding="utf-8")
        self.assertEqual(unit["Service"]["MemoryMax"], "4G")
        self.assertEqual(unit["Service"]["MemoryHigh"], "3G")
        self.assertEqual(set(unit["Install"]), {"wantedby"})

    def test_preboot_yield_fixture(self):
        import subprocess
        import sys
        smoke = (ROOT / "scripts/smoke-linux.sh").read_text(encoding="utf-8")
        fixture = smoke.split("=== Installed yield helper:", 1)[1].split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        self.assertIn("/usr/libexec/ai-os/gaming_yield.py", fixture)
        fixture = fixture.replace("/usr/libexec/ai-os/gaming_yield.py", "os/scripts/gaming_yield.py")
        subprocess.run([sys.executable, "-B", "-c", fixture], cwd=ROOT, check=True, timeout=10)

    def test_inventory_and_json(self):
        with patch.object(gaming.http.client, "HTTPConnection") as connect:
            conn = connect.return_value
            conn.getresponse.return_value.status = 200
            conn.getresponse.return_value.read.return_value = json.dumps({"data": [
                {"id": 'q"1', "status": {"value": "loaded"}},
                {"id": "idle", "status": "unloaded"},
                {"id": "q2", "status": "loaded"},
            ]})
            gaming.unload()
            calls = conn.request.call_args_list
            self.assertEqual(calls[0].args[:2], ("GET", "/models"))
            self.assertEqual([json.loads(c.args[2])["model"] for c in calls[1:]], ['q"1', "q2"])
            for c in calls[1:]:
                self.assertEqual(c.args[:2], ("POST", "/models/unload"))
            self.assertLessEqual(connect.call_args.kwargs["timeout"], 0.5)

    def test_stop_and_recheck(self):
        with patch.object(gaming, "unload") as unload, patch.object(gaming, "clear") as clear, \
                patch.object(gaming, "_query_router_main_pid", return_value=("active", 101)), \
                patch.object(gaming.subprocess, "call", return_value=0) as service:
            clear.side_effect = [False, True, False, False]
            self.assertEqual(gaming.main("start"), 0)
            service.assert_called_once_with(["/usr/bin/systemctl", "stop", "ai-gpu-router.service"])
            self.assertEqual(gaming.main("start"), 1)
            unload.side_effect = TimeoutError()
            service.return_value = 1
            self.assertEqual(gaming.main("start"), 1)

    def test_gaming_yield_marker_lifecycle(self):
        import tempfile

        with tempfile.TemporaryDirectory() as rt_dir, \
                patch.object(gaming, "unload"), \
                patch.object(gaming, "clear", return_value=True), \
                patch.object(gaming, "_query_router_main_pid", return_value=("active", 101)), \
                patch.object(gaming.subprocess, "call", return_value=0):
            marker = Path(rt_dir) / "gaming_yield.active"
            self.assertEqual(gaming.main("start", runtime_dir=rt_dir), 0)
            self.assertTrue(marker.exists())
            self.assertEqual(gaming.main("end", runtime_dir=rt_dir), 0)
            self.assertFalse(marker.exists())

    def test_memory_evidence(self):
        with patch.object(gaming.subprocess, "check_output") as smi:
            smi.side_effect = ["101\n", "901, game, 2000\n101, /usr/bin/llama-server, 0\n"]
            self.assertTrue(gaming.clear())
            self.assertEqual(smi.call_args.args[0][0], "/usr/bin/nvidia-smi")
            smi.side_effect = ["101\n", "101, /usr/bin/llama-server, N/A\n"]
            self.assertFalse(gaming.clear())
            smi.side_effect = ["101\n", "101, /usr/bin/llama-server, 211\n", ""]
            self.assertTrue(gaming.clear())
            smi.side_effect = lambda cmd, **_: "101\n" if "MainPID" in cmd else "101, [N/A], 211\n"
            self.assertFalse(gaming.clear())
            # Failed MainPID lookup combined with unavailable process name must fail closed.
            def fail_pid_unknown_name(cmd, **_):
                if "MainPID" in cmd:
                    raise OSError("systemctl unavailable")
                return "101, [N/A], 211\n"
            smi.side_effect = fail_pid_unknown_name
            self.assertFalse(gaming.clear())
            # Known router PID preserved across stop verification must still fail closed on [N/A].
            smi.side_effect = lambda cmd, **_: "0\n" if "MainPID" in cmd else "101, [N/A], 211\n"
            self.assertFalse(gaming.clear(known_router_pid=101))
            # Malformed PID field must fail closed.
            smi.side_effect = lambda cmd, **_: "0\n" if "MainPID" in cmd else "badpid, /usr/bin/game, 211\n"
            self.assertFalse(gaming.clear())
            # Known MainPID=101 plus unidentified worker PID=102 with [N/A] name must fail closed.
            with patch.object(gaming, "_is_non_router_cgroup", return_value=False):
                smi.side_effect = lambda cmd, **_: "101\n" if "MainPID" in cmd else "102, [N/A], 1024\n"
                self.assertFalse(gaming.clear())
            smi.side_effect = FileNotFoundError()
            self.assertFalse(gaming.clear())

    def test_storage_and_hook_installed(self):
        image = (ROOT / "os/Containerfile").read_text(encoding="utf-8")
        self.assertIn("COPY os/scripts/gaming_yield.py /usr/libexec/ai-os/gaming_yield.py", image)
        self.assertIn("d /var/lib/ai-os/kv-cache 0700 root root", image)
        for name in ("kv-cache", "memory", "loras"):
            self.assertIn(f"h /var/lib/ai-os/{name} - - - - +C", image)

    @unittest.skipUnless(os.name == "posix", "requires POSIX bash")
    def test_accelerator_arguments_reach_qemu(self):
        import shutil
        import subprocess
        import tempfile
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("requires Linux bash")
        with tempfile.TemporaryDirectory() as work:
            fake = Path(work) / "qemu-system-x86_64"
            fake.write_text('#!/bin/sh\ncat >/dev/null\nprintf "%s\\n" "$@"\n')
            fake.chmod(0o755)
            output = subprocess.check_output(
                [bash, "-c", 'PATH="$PWD:$PATH" bash "$1"', "test", str(ROOT / "scripts/qemu-preflight.sh")],
                cwd=work, text=True,
            ).splitlines()
            self.assertEqual(output[1], "-accel")
            self.assertIn(output[2], ("kvm", "tcg"))
