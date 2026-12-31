"""Compile-only native W3-B HOLD preparation; execute only pure C++ harness."""
from scripts.ci_test_env import patched_environment
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import unittest


def _timed_compiler_setup(stage, *args, **kwargs):
    """Optional timings only: never print paths, command args or environment."""
    if os.environ.get("AIOS_CI_MSVC_SETUP_TIMING") != "1":
        return subprocess.run(*args, **kwargs)
    started = time.perf_counter_ns()
    outcome = "error"
    try:
        result = subprocess.run(*args, **kwargs)
        outcome = "ok" if result.returncode == 0 else "nonzero"
        return result
    except subprocess.TimeoutExpired:
        outcome = "timeout"
        raise
    finally:
        elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
        # A diagnostic write failure must not mask the original result/error.
        try:
            print(f"AIOS_MSVC_SETUP stage={stage} outcome={outcome} elapsed_ms={elapsed_ms:.3f}",
                  flush=True)
        except (OSError, ValueError):
            pass


class CompilerSetupTimingTests(unittest.TestCase):
    def test_opt_in_and_failure_preserve_subprocess_result(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from unittest.mock import patch
        result = subprocess.CompletedProcess(["private-path"], 7, stdout="private-env")
        for enabled in ("0", "1"):
            with patched_environment({"AIOS_CI_MSVC_SETUP_TIMING": enabled}), \
                    patch.object(subprocess, "run", return_value=result) as invoke, \
                    redirect_stdout(StringIO()) as output:
                self.assertIs(_timed_compiler_setup("vswhere", ["private-path"], timeout=10), result)
            invoke.assert_called_once_with(["private-path"], timeout=10)
            self.assertNotIn("private", output.getvalue())
            if enabled == "1":
                self.assertRegex(output.getvalue(), r"^AIOS_MSVC_SETUP stage=vswhere outcome=nonzero elapsed_ms=[0-9.]+\n$")
            else:
                self.assertEqual(output.getvalue(), "")
        failure = subprocess.TimeoutExpired("private-path", 10)
        with patched_environment({"AIOS_CI_MSVC_SETUP_TIMING": "1"}), \
                patch.object(subprocess, "run", side_effect=failure), \
                redirect_stdout(StringIO()) as output:
            with self.assertRaises(subprocess.TimeoutExpired) as caught:
                _timed_compiler_setup("vcvars64", ["private-path"], timeout=10)
        self.assertIs(caught.exception, failure)
        self.assertIn("outcome=timeout", output.getvalue())
        self.assertNotIn("private", output.getvalue())


@unittest.skipUnless(os.name == "nt", "Windows MSVC x64 compiler required")
class W3BStartupTests(unittest.TestCase):
    def _compiler_environment(self):
        vswhere = (Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) /
                   "Microsoft Visual Studio" / "Installer" / "vswhere.exe")
        if not vswhere.is_file():
            self.skipTest("Visual Studio locator unavailable")
        found = _timed_compiler_setup("vswhere", [str(vswhere), "-latest", "-products", "*", "-requires",
                                "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property",
                                "installationPath"], capture_output=True, text=True, timeout=10)
        self.assertEqual(found.returncode, 0, "Visual Studio locator failed")
        install = found.stdout.strip()
        if not install:
            self.skipTest("MSVC x64 build tools unavailable")
        vcvars = Path(install) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
        if not vcvars.is_file():
            self.skipTest("MSVC x64 environment script unavailable")
        # Capture compiler's environment in memory only. Do not log its contents.
        cmd = Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe"
        initialized = _timed_compiler_setup("vcvars64", f'"{cmd}" /d /s /c ""{vcvars}" >nul && set"',
                                     executable=str(cmd), capture_output=True,
                                     text=True, timeout=20)
        self.assertEqual(initialized.returncode, 0, "MSVC x64 environment setup failed")
        env = {key.upper(): value for key, value in os.environ.items()}
        for line in initialized.stdout.splitlines():
            key, sep, value = line.partition("=")
            if sep and key:
                env[key.upper()] = value
        self.assertEqual(env.get("VSCMD_ARG_TGT_ARCH"), "x64", "MSVC target must be x64")
        compiler = shutil.which("cl.exe", path=env.get("PATH", env.get("Path", "")))
        if not compiler:
            self.skipTest("MSVC compiler unavailable after environment setup")
        return Path(compiler), env

    def test_native_hold_compile_and_pure_startup_contract(self):
        compiler, env = self._compiler_environment()
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        with tempfile.TemporaryDirectory(prefix="aios-w3b-startup-pure-") as temp:
            native = Path(temp) / "startup-bootstrap.compile.exe"
            pure = Path(temp) / "startup-contract.pure.exe"
            common = [str(compiler), "/nologo", "/std:c++17", "/W4", "/WX", "/EHsc",
                      "/MT", "/guard:cf"]
            link = ["/link", "/DEPENDENTLOADFLAG:0x800", "/DYNAMICBASE", "/NXCOMPAT", "/Brepro"]
            for source, output in (("windows_service_w3b_startup_native_draft.cpp", native),
                                   ("test_w3b_startup_contract.cpp", pure)):
                built = subprocess.run([*common, "/DUNICODE", "/D_UNICODE", str(fixtures / source),
                                        f"/Fe:{output}", *link], cwd=temp, env=env,
                                       capture_output=True, text=True, timeout=45)
                self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                self.assertTrue(output.is_file())
            # Never execute native bootstrap: it contains real bounded consent
            # channel code, not an ordinary parser/test entrypoint.
            result = subprocess.run([str(pure)], cwd=temp, capture_output=True,
                                    text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            dumpbin = compiler.with_name("dumpbin.exe")
            with self.subTest("direct PE import/load-control audit"):
                if not dumpbin.is_file():
                    self.skipTest("dumpbin unavailable; direct import audit not observed")
                audit = subprocess.run([str(dumpbin), "/headers", "/imports", "/loadconfig", str(native)],
                                       cwd=temp, env=env, capture_output=True, text=True, timeout=20)
                self.assertEqual(audit.returncode, 0, audit.stderr)
                output = audit.stdout
                imports = set(re.findall(r"^\s+([A-Za-z0-9._-]+\.dll)\s*$", output, re.I | re.M))
                self.assertEqual({name.lower() for name in imports}, {"advapi32.dll", "bcrypt.dll", "kernel32.dll"})
                for expected in ("8664 machine (x64)", "PE32+", "Dynamic base", "NX compatible",
                                 "Control Flow Guard", "0800 Dependent Load Flag", "CF instrumented",
                                 "BCryptGenRandom", "CreateNamedPipeW", "ConnectNamedPipe"):
                    self.assertIn(expected, output)
                self.assertRegex(output, r"0\s+\[\s*0\] RVA \[size\] of Delay Import Directory")
                self.assertRegex(output, r"0\s+\[\s*0\] RVA \[size\] of COM Descriptor Directory")
                for unavailable in ("CreateProcessW", "ResumeThread", "ShellExecuteExW"):
                    self.assertNotIn(unavailable, output)


if __name__ == "__main__":
    unittest.main()
