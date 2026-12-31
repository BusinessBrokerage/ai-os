"""Verify Windows CI argument handling without recursively invoking validation."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name == "nt", "Windows PowerShell launcher")
class LocalCiTest(unittest.TestCase):
    def test_studio_prefix_and_exit_code(self):
        with tempfile.TemporaryDirectory(prefix="ci root ") as tmp:
            root = Path(tmp)
            scripts = root / "scripts"
            scripts.mkdir()
            (root / "studio" / "node_modules").mkdir(parents=True)
            launcher = scripts / "local-ci.ps1"
            shutil.copyfile(Path(__file__).with_name(launcher.name), launcher)
            (scripts / "validate.py").write_text("raise SystemExit(0)\n")
            (root / "npm.ps1").write_text("throw 'npm.ps1 must not run'\n")
            (root / "git.cmd").write_text("@echo off\nexit /b 0\n")
            (root / "npm.cmd").write_text(
                '@echo off\necho %~2\n'
                'if "%1 %3 %4" NEQ "--prefix run check" exit /b 9\nexit /b 17\n'
            )
            for args in ([], ["--fast"]):
                # Stub validate success, zero Git changes: native Python may
                # have fallen back to FULL. Studio must still run.
                with self.subTest(args=args):
                    result = subprocess.run(
                        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(launcher), *args],
                        env={**os.environ, "PATH": tmp + os.pathsep + os.environ["PATH"]},
                        capture_output=True, timeout=30, check=False,
                    )
                    self.assertEqual(result.returncode, 17, result.stderr)
                    self.assertNotIn(b"[LOCAL-CI-COMPLETE]", result.stdout)
                    self.assertTrue((root / "studio").samefile(result.stdout.decode().strip()))
            # Advice mode must never enter npm/worker verification.
            result = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(launcher), "--impact-plan"],
                env={**os.environ, "PATH": tmp + os.pathsep + os.environ["PATH"]},
                capture_output=True, timeout=30, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(result.stdout.strip())

    @unittest.skipUnless(shutil.which("node.exe"), "Node required for disposable worker test")
    def test_completion_marker_follows_studio_and_worker(self):
        for studio_present, worker_exit in ((True, 0), (False, 0), (True, 9)):
            with self.subTest(studio=studio_present, worker_exit=worker_exit):
                with tempfile.TemporaryDirectory(prefix="ci receipt ") as tmp:
                    root = Path(tmp)
                    scripts = root / "scripts"
                    scripts.mkdir()
                    launcher = scripts / "local-ci.ps1"
                    shutil.copyfile(Path(__file__).with_name(launcher.name), launcher)
                    (scripts / "validate.py").write_text(
                        'print("All required local checks passed.")\n', encoding="utf-8"
                    )
                    if studio_present:
                        (root / "studio" / "node_modules").mkdir(parents=True)
                    (root / "npm.cmd").write_text("@echo off\nexit /b 0\n", encoding="ascii")
                    worker = root / "cloud" / "worker" / "test" / "worker.test.mjs"
                    worker.parent.mkdir(parents=True)
                    worker.write_text(f"process.exit({worker_exit});\n", encoding="ascii")
                    result = subprocess.run(
                        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(launcher)],
                        env={**os.environ, "PATH": tmp + os.pathsep + os.environ["PATH"]},
                        capture_output=True, timeout=30, check=False,
                    )
                    output = result.stdout.decode(errors="replace")
                    self.assertIn("All required local checks passed.", output)
                    if worker_exit:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertNotIn("[LOCAL-CI-COMPLETE]", output)
                        self.assertNotIn("[LOCAL-CI-INCOMPLETE]", output)
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        marker = "[LOCAL-CI-COMPLETE]" if studio_present else "[LOCAL-CI-INCOMPLETE]"
                        self.assertIn(marker, output)
                        self.assertNotIn(
                            "[LOCAL-CI-INCOMPLETE]" if studio_present else "[LOCAL-CI-COMPLETE]", output
                        )
