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
            (root / "npm.cmd").write_text(
                '@echo off\necho %~2\n'
                'if "%1 %3 %4" NEQ "--prefix run check" exit /b 9\nexit /b 17\n'
            )
            result = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(launcher)],
                env={**os.environ, "PATH": tmp + os.pathsep + os.environ["PATH"]},
                capture_output=True, timeout=30, check=False,
            )
            self.assertEqual(result.returncode, 17, result.stderr)
            self.assertTrue((root / "studio").samefile(result.stdout.decode().strip()))
