"""Exact lifecycle build input tests; compile-only dedicated helper branch."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tools.ai_forge import w3b_lifecycle_build as build

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


class LifecycleBuildInputsTests(unittest.TestCase):
    def test_exact_pinned_resource_and_helper(self):
        raw = (FIXTURES / "windows_service_staging.ps1").read_bytes()
        helper = build.extract_precompiled_helper(raw)
        self.assertEqual(len(helper), build.HELPER_BYTES)
        self.assertEqual(hashlib.sha256(helper).hexdigest(), build.HELPER_SHA256)
        for rejected in (b"", raw + b"\n", raw[:-1], raw.replace(b"AiosGovernorStageNativeV1", b"OtherHelper"), bytearray(raw)):
            with self.assertRaises(ValueError):
                build.extract_precompiled_helper(rejected)

    def test_exact_manifest_bytes_and_distinct_artifacts(self):
        values = dict(run="1" * 32, bootstrap_sha256="2" * 64, actor_sha256="3" * 64,
                      controller_sha256="4" * 64, fixture_sha256="5" * 64)
        expected = ("AIOS_GOVERNOR_W3B_LIFECYCLE_V1\nrun " + "1" * 32 + "\nstage_control_sha256 " + "3" * 64 +
                    "\nlifecycle_control_sha256 " + "4" * 64 + "\nfixture_sha256 " + "5" * 64 +
                    "\nbootstrap_sha256 " + "2" * 64 + "\n").encode("ascii")
        self.assertEqual(build.manifest_bytes(**values), expected)
        for key, value in (("run", "0" * 32), ("run", "a" * 31 + "\n"), ("actor_sha256", "A" * 64),
                           ("actor_sha256", values["bootstrap_sha256"]), ("fixture_sha256", "0" * 64),
                           ("controller_sha256", None), ("bootstrap_sha256", "2" * 65)):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                build.manifest_bytes(**{**values, key: value})

    @unittest.skipUnless(os.name == "nt", "Windows Framework compiler required")
    def test_precompiled_stage_helper_branch_compiles_only(self):
        system = Path(os.environ["SystemRoot"])
        compiler = system / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
        gac = system / "Microsoft.NET" / "assembly" / "GAC_MSIL"
        names = ("System.Management.Automation", "Microsoft.PowerShell.Commands.Management",
                 "Microsoft.PowerShell.Security", "Microsoft.PowerShell.Commands.Utility")
        assemblies = [gac / n / "v4.0_3.0.0.0__31bf3856ad364e35" / (n + ".dll") for n in names]
        if not compiler.is_file() or not all(p.is_file() for p in assemblies):
            self.skipTest("Inbox Framework compiler/PowerShell references unavailable")
        resource = FIXTURES / "windows_service_staging.ps1"
        with tempfile.TemporaryDirectory(prefix="aios-w3b-lifecycle-helper-compile-") as temp:
            helper = Path(temp) / build.HELPER_NAME
            helper.write_bytes(build.extract_precompiled_helper(resource.read_bytes()))
            output = Path(temp) / "stage-helper.compile.dll"
            checked = subprocess.run([str(compiler), "/nologo", "/target:library", "/platform:x64", "/warnaserror+",
                                      "/define:AIOS_W3B_LIFECYCLE", f"/out:{output}",
                                      f"/resource:{resource},{build.RESOURCE_NAME}",
                                      *[f"/reference:{p}" for p in assemblies],
                                      str(FIXTURES / "windows_service_stage_host.cs"), str(helper)],
                                     cwd=temp, capture_output=True, text=True, timeout=30)
            self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
            self.assertTrue(output.is_file())
            # Never load the compiled library or invoke preflight/stage in CI.
