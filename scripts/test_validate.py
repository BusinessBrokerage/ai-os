"""Regression tests for the checks shared by Git hooks and Actions."""

import contextlib
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import validate


class ContainerfileChecks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "example.service").touch()
        (self.root / "two words").touch()

    def test_stage_sources_are_never_local_paths(self):
        text = """
            COPY --from=rust-builder /src/target/release/ai-osd /usr/bin/
            COPY --chown=0:0 --from=llama-builder relative/path /usr/bin/
            COPY --from=0 --chmod=755 ["/src/file", "/dst/"]
            COPY --parents=true --from 0 --link=false /src /dst/
            copy --link --chmod=755 *.service \\
                "two words" /dst/
            COPY ["two words", "example.service", "/etc/"]
        """
        self.assertEqual(validate.validate_copies(text, self.root), (2, 4))

    def test_missing_sources_and_empty_parses_fail(self):
        for line in (
            "# COPY only a comment", "FROM scratch", "COPY", "COPY example.service",
            "COPY example.service missing.service /etc/", "COPY *.timer /etc/",
            "COPY EXAMPLE.service /etc/", "COPY --from= /src /dst",
            "COPY --from --chown=0 /src /dst", "COPY --parents=maybe example.service /etc/",
            "COPY --unsupported example.service /etc/",
            "COPY --from=0 /src /dst\nCOPY missing /dst",
            'COPY ["example.service", "missing", "/etc/"]', "COPY ../outside /dst",
            "COPY studio/server.js /usr/bin/", "COPY tools/ai_forge/cli.py /usr/bin/",
        ):
            with self.subTest(line=line), self.assertRaises(ValueError):
                validate.validate_copies(line, self.root)

    def test_structural_failure_stops_before_any_build_or_targeted_plan(self):
        target = "tools.ai_forge.tests.test_ai_forge.TestAiForge.test_repo_structural_constraints"
        for args in ([], ["--fast"], ["--preflight"]):
            with (
                self.subTest(args=args),
                patch.object(validate.sys, "argv", ["validate.py", *args]),
                patch.object(validate, "run_unittest", side_effect=subprocess.CalledProcessError(1, target)) as tests,
                patch.object(validate, "run") as run,
                patch.object(validate, "run_fast") as fast,
                patch.object(validate, "preflight") as preflight,
                self.assertRaises(subprocess.CalledProcessError),
            ):
                validate.main()
            tests.assert_called_once_with(target, "-v")
            run.assert_not_called()
            fast.assert_not_called()
            preflight.assert_not_called()

    def test_only_absolute_executables_can_run(self):
        self.assertTrue(Path(validate.executable("git")).is_absolute())
        for result in (None, "git", "./git"):
            with (
                self.subTest(result=result),
                patch.object(validate.shutil, "which", return_value=result),
                self.assertRaises(FileNotFoundError),
            ):
                validate.executable("git")

    def test_real_default_matches_renderer_and_detects_drift(self):
        text = validate.DEFAULT.read_bytes().decode("utf-8")
        self.assertEqual(text, validate.render_default())
        local, stages = validate.validate_copies(text, validate.ROOT)
        self.assertGreater(local, 0)
        self.assertGreater(stages, 0)
        with (
            patch.object(validate, "render_default", return_value=text + "RUN false\n"),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(ValueError, "differs"),
        ):
            validate.check_containerfile(validate.DEFAULT)
        with (
            patch.object(validate, "render_default", side_effect=KeyError("missing manifest")),
            self.assertRaisesRegex(KeyError, "missing manifest"),
        ):
            validate.check_containerfile(validate.DEFAULT)

    def test_entry_points_reject_bad_input_before_build(self):
        commands = [[validate.find_bash(), "scripts/pre-build.sh"]]
        if os.name == "nt":
            commands.append(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
                             "-File", "scripts/pre-push.ps1"])
        fixture = self.root / "Invalid Containerfile"
        for data, reason in (
            (b"COPY Cargo.toml /src/\r\n", "CR/CRLF"),
            (b"COPY Cargo.toml missing.file /src/\n", "COPY source not found"),
            (b"FROM scratch\n", "no COPY instructions"),
        ):
            fixture.write_bytes(data)
            for command in commands:
                with self.subTest(command=command, reason=reason):
                    result = subprocess.run(
                        [*command, "--preflight", str(fixture)], cwd=validate.ROOT,
                        capture_output=True, text=True, timeout=30, check=False,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(reason, result.stderr)
                    self.assertEqual(fixture.read_bytes(), data)

    def test_text_byte_policy_rejects_bom_and_cr_and_repo_is_clean(self):
        fixture = self.root / "fixture.json"
        fixture.write_bytes(b"\xef\xbb\xbf{}\n")
        cr_fixture = self.root / "cr.py"
        cr_fixture.write_bytes(b"print(1)\r\n")
        clean_fixture = self.root / "clean.rs"
        clean_fixture.write_bytes(b"fn main() {}\n")
        offenders = validate.text_policy_offenders(
            ["fixture.json", "cr.py", "clean.rs", "missing.json"], self.root
        )
        self.assertEqual(
            offenders,
            ["fixture.json: UTF-8 BOM", "cr.py: CR/CRLF"],
        )
        self.assertGreater(validate.check_byte_policy(), 100)

    def test_unittest_timing_preserves_suite_selection_and_exit_errors(self):
        for version, extra in (((3, 11), ()), ((3, 12), ("--durations", "12")),
                               ((3, 13), ("--durations", "12"))):
            with self.subTest(version=version), patch.object(validate.sys, "version_info", version), patch.object(validate, "run") as run:
                args = ("discover", "-s", "scripts", "-v")
                validate.run_unittest(*args)
                run.assert_called_once_with(validate.sys.executable, "-m", "unittest", *args, *extra)
        with patch.object(validate, "run", side_effect=subprocess.CalledProcessError(1, "unittest")):
            with self.assertRaises(subprocess.CalledProcessError):
                validate.run_unittest("scripts.test_validate", "-v")

    def test_fast_plan_selects_affected_scope_and_falls_back_on_core_files(self):
        cto_plan = validate._select_fast_plan(["tools/ai_forge/cto/core.py"])
        self.assertFalse(cto_plan["full_fallback"])
        self.assertEqual(cto_plan["forge_modules"], ["tools.ai_forge.tests.test_cto"])
        self.assertFalse(cto_plan["rust"])
        self.assertFalse(cto_plan["studio"])

        fallback_plan = validate._select_fast_plan(["Cargo.toml"])
        self.assertTrue(fallback_plan["full_fallback"])
        self.assertTrue(validate._select_fast_plan(None)["full_fallback"])

    def test_impact_git_parser_is_exact_and_fail_closed(self):
        parse = validate._parse_changed_repo_files
        self.assertEqual(parse(b"M\0studio/public/styles.css\0", b"", b"a b.py\0"),
                         ["a b.py", "studio/public/styles.css"])
        self.assertEqual(parse(b"", b"", b""), [])
        for tracked, untracked in (
            (b"D\0studio/public/styles.css\0", b""),
            (b"T\0a.py\0", b""), (b"U\0a.py\0", b""),
            (b"M\0a.py", b""), (b"M\0", b""),
            (b"", b"../x\0"), (b"", b"a\nb.py\0"),
            (b"", b"a\\b.py\0"), (b"", b"a//b.py\0"),
            (b"", b"C:/x.py\0"), (b"", b"\xff\0"),
        ):
            with self.subTest(tracked=tracked, untracked=untracked):
                self.assertIsNone(parse(tracked, b"", untracked))
                self.assertIsNone(parse(b"", tracked, untracked))
        self.assertEqual(parse(b"M\0_audit_packs/x.md\0", b"", b""), ["_audit_packs/x.md"])

    def test_staged_protected_edit_reverted_in_worktree_remains_visible(self):
        change = b"M\0AGENTS.md\0"
        paths = validate._parse_changed_repo_files(change, change, b"")
        self.assertEqual(paths, ["AGENTS.md"])
        self.assertEqual(validate._impact_advice(paths)["classification"], "FULL")
        # A malformed stream cannot be completed by the other stream.
        self.assertIsNone(validate._parse_changed_repo_files(b"M\0", b"A\0a.py\0", b""))

    def test_advisory_impact_full_fallback_and_audited_target(self):
        advice = validate._impact_advice(["tools/ai_forge/tests/test_bench_db.py", "studio/public/styles.css"])
        self.assertEqual(advice["classification"], "TARGETED")
        self.assertEqual(advice["plan"]["forge_modules"], ["tools.ai_forge.tests.test_bench_db"])
        self.assertTrue(advice["plan"]["studio"])
        for changed in (None, ["AGENTS.md"], ["llms.txt"], ["Cargo.toml"],
                        ["studio/package.json"], ["tools/ai_forge/fixtures/new.cpp"],
                        ["tools/ai_forge/governor.py"], ["tools/ai_forge/cto/core.py"],
                        ["tools/ai_forge/bench_db.py"],
                        ["crates/ai-osd-core/src/intent.rs"], ["docs/ERROR_LEDGER.md"],
                        ["unknown.txt"], ["studio/public/styles.css", "unknown.txt"]):
            with self.subTest(changed=changed):
                result = validate._impact_advice(changed)
                self.assertEqual(result["classification"], "FULL")
                self.assertTrue(result["plan"]["full_fallback"])
                self.assertFalse(result["authorizes_dispatch"])
                self.assertTrue(result["full_ci_required_before_commit"])
        self.assertEqual(validate._impact_advice([])["classification"], "NO_CHANGES")

    def test_impact_plan_calls_no_verifier(self):
        with (
            patch("sys.argv", ["validate.py", "--impact-plan"]),
            patch.object(validate, "_changed_repo_files", return_value=["studio/public/styles.css"]),
            patch.object(validate, "run") as run,
            patch.object(validate, "preflight") as preflight,
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            validate.main()
        run.assert_not_called()
        preflight.assert_not_called()
        self.assertIn('"classification": "TARGETED"', out.getvalue())
