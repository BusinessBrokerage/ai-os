"""Verify Windows CI argument handling without recursively invoking validation."""
import os
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import sys
import ast


class EnvironmentIsolationTests(unittest.TestCase):
    def test_git_inherits_empty_and_nonempty_values_after_teardown(self):
        # Use a fresh interpreter so an empty entry reaches Windows intact.
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_CONFIG_")}
        env.update(GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="aios.empty",
                   GIT_CONFIG_VALUE_0="", GIT_CONFIG_KEY_1="aios.other",
                   GIT_CONFIG_VALUE_1="retained")
        code = """
import subprocess
from scripts.ci_test_env import patched_environment

def verify():
    for key, expected in (("aios.empty", ""), ("aios.other", "retained")):
        result = subprocess.check_output(["git", "config", "--get", key], text=True)
        if result.splitlines() != [expected]:
            raise RuntimeError("Git configuration changed")

verify()
for clear in (False, True):
    try:
        with patched_environment({"AIOS_STATE_DIR": "fixture"}, clear=clear):
            raise LookupError
    except LookupError:
        pass
    verify()
"""
        subprocess.run([sys.executable, "-B", "-c", code], env=env, check=True,
                       cwd=Path(__file__).resolve().parents[1])

    def test_no_whole_environment_reset_in_ci_suites(self):
        root = Path(__file__).resolve().parents[1]
        for suite in ("scripts", "benchmarks", "tools/ai_forge/tests"):
            for path in (root / suite).glob("test*.py"):
                source = path.read_bytes()
                if b"environ" not in source or b"dict" not in source:
                    continue
                tree = ast.parse(source, filename=str(path))
                for node in ast.walk(tree):
                    if not isinstance(node, ast.Call) or not node.args:
                        continue
                    if not (isinstance(node.func, ast.Attribute) and node.func.attr == "dict"
                            and ast.unparse(node.func.value).split(".")[-1] == "patch"):
                        continue
                    target = node.args[0]
                    if (ast.unparse(target) == "os.environ" or
                            getattr(target, "value", None) == "os.environ"):
                        self.fail(f"{path}:{node.lineno} use patched_environment")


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

    @unittest.skipUnless(shutil.which("node.exe"), "Node required for disposable worker test")
    def test_opt_in_stage_timing_preserves_exit_and_arguments(self):
        for validate_exit, studio_present, studio_exit, worker_exit, timing, advice in (
            (0, True, 0, 0, True, False),
            (0, False, 0, 0, True, False),
            (7, True, 0, 0, True, False),
            (0, True, 17, 0, True, False),
            (0, True, 0, 9, True, False),
            (0, True, 0, 0, False, False),
            (0, True, 0, 0, True, True),
        ):
            with self.subTest(validate_exit=validate_exit, studio_present=studio_present,
                              studio_exit=studio_exit, worker_exit=worker_exit,
                              timing=timing, advice=advice):
                with tempfile.TemporaryDirectory(prefix="ci timing ") as tmp:
                    root = Path(tmp)
                    scripts = root / "scripts"
                    scripts.mkdir()
                    launcher = scripts / "local-ci.ps1"
                    shutil.copyfile(Path(__file__).with_name(launcher.name), launcher)
                    (scripts / "validate.py").write_text(
                        'import sys\nprint("FORWARDED=" + repr(sys.argv[1:]))\n'
                        f'raise SystemExit({validate_exit})\n', encoding="utf-8")
                    if studio_present:
                        (root / "studio" / "node_modules").mkdir(parents=True)
                    (root / "npm.cmd").write_text(
                        f"@echo off\nexit /b {studio_exit}\n", encoding="ascii")
                    worker = root / "cloud" / "worker" / "test" / "worker.test.mjs"
                    worker.parent.mkdir(parents=True)
                    worker.write_text(f"process.exit({worker_exit});\n", encoding="ascii")
                    flags = ["--impact-plan"] if advice else []
                    if timing:
                        flags.insert(0, "--ci-stage-timing")
                    result = subprocess.run(
                        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(launcher), *flags],
                        env={**os.environ, "PATH": tmp + os.pathsep + os.environ["PATH"]},
                        capture_output=True, timeout=30, check=False,
                    )
                    # node --test normalizes a failing test child process to
                    # the test runner's exit (usually 1), not its raw exit(9).
                    # Measure the exact disposable runner control separately.
                    worker_runner_exit = 0
                    if worker_exit:
                        control = subprocess.run(
                            ["node.exe", "--test", str(worker)],
                            capture_output=True, timeout=10, check=False,
                        )
                        worker_runner_exit = control.returncode
                        self.assertNotEqual(worker_runner_exit, 0)
                    expected_exit = validate_exit or (studio_exit if studio_present else 0) or worker_runner_exit
                    self.assertEqual(result.returncode, expected_exit, result.stderr)
                    output = result.stdout.decode(errors="replace")
                    self.assertIn("FORWARDED=" + repr(["--impact-plan"] if advice else []), output)
                    lines = [line.removeprefix("[LOCAL-CI-TIMING] ")
                             for line in output.splitlines() if line.startswith("[LOCAL-CI-TIMING] ")]
                    if not timing or advice:
                        self.assertEqual(lines, [])
                        if advice:
                            self.assertNotIn("[LOCAL-CI-COMPLETE]", output)
                        continue
                    self.assertEqual(len(lines), 1)
                    receipt = json.loads(lines[0])
                    self.assertFalse(receipt["authorizes_dispatch"])
                    self.assertFalse(receipt["release_evidence"])
                    self.assertIsNone(receipt["queue_ticks"])
                    self.assertGreater(receipt["tick_frequency"], 0)
                    stages = receipt["stages"]
                    expected_ids = ["powershell.parse", "validate"]
                    if not validate_exit:
                        expected_ids.append("studio")
                        if not studio_exit or not studio_present:
                            expected_ids.append("worker")
                    self.assertEqual([s["id"] for s in stages], expected_ids)
                    last = 0
                    for stage in stages:
                        self.assertLessEqual(last, stage["start_ticks"])
                        self.assertLessEqual(stage["start_ticks"], stage["end_ticks"])
                        self.assertLessEqual(stage["end_ticks"], receipt["wall_ticks"])
                        last = stage["end_ticks"]
                    if expected_exit:
                        self.assertEqual(stages[-1]["outcome"], "failed")
                        self.assertEqual(stages[-1]["exit_code"], expected_exit)
                        self.assertNotIn("[LOCAL-CI-COMPLETE]", output)
                        self.assertNotIn("[LOCAL-CI-INCOMPLETE]", output)
                    else:
                        self.assertEqual([s["outcome"] for s in stages],
                                         ["ok", "ok", "ok" if studio_present else "skipped", "ok"])
                        marker = "[LOCAL-CI-COMPLETE]" if studio_present else "[LOCAL-CI-INCOMPLETE]"
                        self.assertIn(marker, output)
                        self.assertEqual(output.rstrip().splitlines()[-1],
                                         marker + (" studio=PASS worker=PASS" if studio_present else " studio=SKIP worker=PASS"))

    def test_timing_parse_failure_keeps_original_failure(self):
        for fail_emit in (False, True):
            with self.subTest(fail_emit=fail_emit), tempfile.TemporaryDirectory(prefix="ci parse ") as tmp:
                root = Path(tmp)
                launcher = root / "local-ci.ps1"
                text = Path(__file__).with_name(launcher.name).read_text(encoding="utf-8")
                if fail_emit:
                    text = "function ConvertTo-Json { throw 'TIMING_EMISSION_FAILED' }\n" + text
                launcher.write_text(text, encoding="utf-8")
                (root / "broken.ps1").write_text("if (", encoding="utf-8")
                (root / "validate.py").write_text('print("UNEXPECTED_VALIDATE")', encoding="utf-8")
                result = subprocess.run(
                    ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(launcher),
                     "--ci-stage-timing"], capture_output=True, timeout=30, check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                output = result.stdout.decode(errors="replace")
                error = result.stderr.decode(errors="replace")
                self.assertIn("broken.ps1", error)
                self.assertNotIn("TIMING_EMISSION_FAILED", error)
                self.assertNotIn("UNEXPECTED_VALIDATE", output)
                self.assertNotIn("[LOCAL-CI-COMPLETE]", output)
                lines = [line.removeprefix("[LOCAL-CI-TIMING] ")
                         for line in output.splitlines() if line.startswith("[LOCAL-CI-TIMING] ")]
                if fail_emit:
                    self.assertEqual(lines, [])
                else:
                    self.assertEqual(len(lines), 1)
                    receipt = json.loads(lines[0])
                    self.assertEqual(len(receipt["stages"]), 1)
                    self.assertEqual(receipt["stages"][0]["id"], "powershell.parse")
                    self.assertEqual(receipt["stages"][0]["outcome"], "failed")
                    self.assertIsNone(receipt["stages"][0]["exit_code"])

    def test_timing_emission_failure_preserves_native_exit(self):
        with tempfile.TemporaryDirectory(prefix="ci emit ") as tmp:
            root = Path(tmp)
            launcher = root / "local-ci.ps1"
            original = Path(__file__).with_name(launcher.name).read_text(encoding="utf-8")
            launcher.write_text("function ConvertTo-Json { throw 'TIMING_EMISSION_FAILED' }\n" + original,
                                encoding="utf-8")
            (root / "validate.py").write_text("raise SystemExit(7)\n", encoding="utf-8")
            result = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(launcher),
                 "--ci-stage-timing"], capture_output=True, timeout=30, check=False,
            )
            self.assertEqual(result.returncode, 7, result.stderr)
            self.assertNotIn(b"TIMING_EMISSION_FAILED", result.stderr)
            self.assertNotIn(b"[LOCAL-CI-COMPLETE]", result.stdout)
            self.assertNotIn(b"[LOCAL-CI-TIMING]", result.stdout)
