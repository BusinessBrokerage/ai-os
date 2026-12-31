"""Regression tests for the checks shared by Git hooks and Actions."""

import contextlib
import hashlib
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
        self.root = Path(tmp.name).resolve()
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
            tests.assert_called_once_with(target, "scripts.test_local_ci.EnvironmentIsolationTests", "-v")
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

    def test_review_patch_gate_rejects_transport_before_git(self):
        fixture = self.root / "review.patch"
        for data in (b"diff --git a/x b/x\n@@ -1 +1 @@\n-old\r\n+new\n",
                     b"diff --git a/x b/x\r\n", b"\xef\xbb\xbfdiff\n",
                     b"diff\x00\n", b"diff", b""):
            with self.subTest(data=data), patch.object(validate.subprocess, "run") as run:
                fixture.write_bytes(data)
                with self.assertRaises(ValueError):
                    validate.check_review_patch(fixture)
                run.assert_not_called()
                self.assertEqual(fixture.read_bytes(), data)

    def test_review_patch_gate_checks_exact_bytes_without_apply(self):
        git = validate.executable("git")
        subprocess.run([git, "init", "-q", str(self.root)], check=True)
        target = self.root / "example.service"
        target.write_bytes(b"old\n")
        subprocess.run([git, "-C", str(self.root), "-c", "core.autocrlf=false", "add", "example.service"], check=True)
        patch_file = self.root / "review.patch"
        data = (b"diff --git a/example.service b/example.service\n"
                b"--- a/example.service\n+++ b/example.service\n@@ -1 +1 @@\n-old\n+new\n")
        patch_file.write_bytes(data)
        with patch.object(validate, "ROOT", self.root):
            self.assertEqual(validate.check_review_patch(patch_file), hashlib.sha256(data).hexdigest())
            self.assertEqual(target.read_bytes(), b"old\n")
            self.assertEqual(patch_file.read_bytes(), data)
            target.write_bytes(b"wrong\n")
            with self.assertRaises(subprocess.CalledProcessError):
                validate.check_review_patch(patch_file)
            self.assertEqual(target.read_bytes(), b"wrong\n")
        self.assertIn("cpp", validate._TEXT_POLICY_EXTENSIONS)
        self.assertIn("hpp", validate._TEXT_POLICY_EXTENSIONS)
        self.assertIn("cs", validate._TEXT_POLICY_EXTENSIONS)
        for ext in ("cpp", "hpp", "cs", "frag", "txt"):
            name = "bad." + ext
            (self.root / name).write_bytes(b"\xef\xbb\xbfx\r")
            self.assertIn(name + ": CR/CRLF", validate.text_policy_offenders([name], self.root))

    def test_byte_gate_rejects_bad_governed_checkout_before_ci(self):
        git = validate.executable("git")
        subprocess.run([git, "init", "-q", str(self.root)], check=True)
        (self.root / ".gitattributes").write_bytes(b"* text=auto eol=lf\n")
        cpp = self.root / "module.cpp"
        cpp.write_bytes(b"one\ntwo\n")
        subprocess.run([git, "-C", str(self.root), "-c", "core.autocrlf=false", "add", ".gitattributes", "module.cpp"], check=True)
        with patch.object(validate, "ROOT", self.root):
            self.assertEqual(validate.check_text_preflight(), 3)
            for data, reason in ((b"one\r\ntwo\n", "CRLF or mixed"),
                                 (b"\xef\xbb\xbfone\ntwo\n", "UTF-8 BOM"),
                                 (b"one\rtwo\n", "CR/CRLF")):
                with self.subTest(data=data):
                    cpp.write_bytes(data)
                    with self.assertRaisesRegex(ValueError, reason):
                        validate.check_text_preflight()
                    self.assertEqual(cpp.read_bytes(), data)
            cpp.write_bytes(b"one\ntwo\n")
            self.assertEqual(validate.check_text_preflight(), 3)

    def test_byte_gate_checks_staged_blob_not_only_clean_worktree(self):
        git = validate.executable("git")
        subprocess.run([git, "init", "-q", str(self.root)], check=True)
        (self.root / ".gitattributes").write_bytes(b"* text=auto eol=lf\n")
        target = self.root / "probe.py"
        with patch.object(validate, "ROOT", self.root):
            for bad, reason in ((b"\xef\xbb\xbfnew\n", "UTF-8 BOM"),
                                (b"new\rold\n", "CR/CRLF")):
                with self.subTest(bad=bad):
                    target.write_bytes(bad)
                    subprocess.run([git, "-C", str(self.root), "-c", "core.autocrlf=false",
                                    "add", ".gitattributes", "probe.py"], check=True)
                    target.write_bytes(b"clean\n")
                    self.assertEqual(subprocess.check_output([git, "-C", str(self.root),
                                                              "show", ":probe.py"]), bad)
                    with self.assertRaisesRegex(ValueError, r"probe.py \(index\): " + reason):
                        validate.check_text_preflight()
                    self.assertEqual(target.read_bytes(), b"clean\n")
            target.write_bytes(b"clean\n")
            subprocess.run([git, "-C", str(self.root), "-c", "core.autocrlf=false",
                            "add", "probe.py"], check=True)
            self.assertGreaterEqual(validate.check_text_preflight(), 2)

    def test_byte_gate_covers_untracked_and_named_text_not_ignored_artifacts(self):
        git = validate.executable("git")
        subprocess.run([git, "init", "-q", str(self.root)], check=True)
        (self.root / ".gitattributes").write_bytes(b"* text=auto eol=lf\n")
        (self.root / ".gitignore").write_bytes(b"state/\n*.patch.txt\n")
        subprocess.run([git, "-C", str(self.root), "add", ".gitattributes", ".gitignore"], check=True)
        state = self.root / "state"
        state.mkdir()
        (state / "retained.txt").write_bytes(b"\xef\xbb\xbfignored\r\n")
        (self.root / "review.patch.txt").write_bytes(b"ignored\r\n")
        with patch.object(validate, "ROOT", self.root):
            validate.check_text_preflight()
            for name in ("new.py", "README.MD", "Cargo.lock"):
                with self.subTest(name=name):
                    path = self.root / name
                    path.write_bytes(b"\xef\xbb\xbfnew\r\n")
                    with self.assertRaisesRegex(ValueError, name + ": UTF-8 BOM"):
                        validate.check_text_preflight()
                    path.write_bytes(b"clean\n")
                    validate.check_text_preflight()
            for name in ("README.MD", "Cargo.lock"):
                with self.subTest(tracked=name):
                    path = self.root / name
                    path.write_bytes(b"\xef\xbb\xbfnew\n")
                    subprocess.run([git, "-C", str(self.root), "add", name], check=True)
                    with self.assertRaisesRegex(ValueError, name + ": UTF-8 BOM"):
                        validate.check_text_preflight()
                    path.write_bytes(b"clean\n")
                    subprocess.run([git, "-C", str(self.root), "add", name], check=True)
            validate.check_text_preflight()

    def test_byte_gate_runs_before_fast_or_full(self):
        for flags in ([], ["--fast"], ["--preflight"]):
            with (self.subTest(flags=flags), patch.object(validate.sys, "argv", ["validate.py", *flags]),
                  patch.object(validate, "run_unittest") as tests,
                  patch.object(validate, "check_text_preflight", side_effect=ValueError("CRLF fixture")) as gate,
                  patch.object(validate, "run_fast") as fast, patch.object(validate, "preflight") as full,
                  patch.object(validate, "run") as run):
                with self.assertRaisesRegex(ValueError, "CRLF fixture"):
                    validate.main()
                tests.assert_called_once()
                gate.assert_called_once_with()
                fast.assert_not_called()
                full.assert_not_called()
                run.assert_not_called()

    def test_byte_preflight_entry_is_read_only(self):
        with (patch.object(validate.sys, "argv", ["validate.py", "--byte-preflight", "--patch", "review.patch"]),
              patch.object(validate, "check_text_preflight") as gate,
              patch.object(validate, "check_review_patch") as patch_gate,
              patch.object(validate, "run_unittest") as tests,
              patch.object(validate, "run") as run):
            validate.main()
            gate.assert_called_once_with()
            patch_gate.assert_called_once_with(Path("review.patch"))
            tests.assert_not_called()
            run.assert_not_called()
        from tools.ai_forge.cto.core import _prevention_checks
        ledger = (validate.ROOT / "docs/ERROR_LEDGER.md").read_text(encoding="utf-8")
        lessons = (validate.ROOT / "knowledge/lessons.jsonl").read_text(encoding="utf-8")
        check, = _prevention_checks({"patch-transport"}, ledger, lessons)
        self.assertEqual(check["check_id"], "review_patch_byte_preflight")
        self.assertEqual(check["source_status"], "HISTORICAL_MATCH")
        self.assertEqual(check["lesson_id"], "L151")
        self.assertEqual(check["status"], "NOT_RUN")
        self.assertFalse(check["dispatch_allowed"])
        self.assertEqual(check["suggested_argv"], ["python", "-B", "scripts/validate.py", "--byte-preflight"])

    def test_review_helper_location_external_only_without_mutation(self):
        repo = self.root / "checkout"
        repo.mkdir()
        external = self.root / "external"
        external.mkdir()
        intended = external / "monitor.py"
        with patch.object(validate, "ROOT", repo):
            out = validate.check_review_helper_location(intended)
            self.assertEqual(out["scope"], "REVIEW_HELPER_LOCATION_ONLY")
            self.assertEqual(out["path"], str(intended.resolve()))
            self.assertTrue(out["destination_absent_at_observation"])
            self.assertTrue(out["requires_exclusive_create_and_recheck"])
            for key in ("byte_policy_checked", "inventory_checked", "authorizes_write", "authorizes_dispatch"):
                self.assertIs(out[key], False)
            self.assertFalse(intended.exists())
            for candidate in (repo/"tools/ai_forge/state/monitor.py", Path("new.py"), repo/".."/"external"/"new.py"):
                with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                    validate.check_review_helper_location(candidate)
            self.assertFalse((repo/"tools").exists())
            created = external/"already.py"
            created.write_bytes(b"preserve")
            with self.assertRaisesRegex(ValueError, "already exists"):
                validate.check_review_helper_location(created)
            self.assertEqual(created.read_bytes(), b"preserve")
            other = self.root/"other-worktree"
            other.mkdir(); (other/".git").write_bytes(b"gitdir: review fixture\n")
            with self.assertRaisesRegex(ValueError, "another Git checkout"):
                validate.check_review_helper_location(other/"helper.py")
            self.assertFalse((other/"helper.py").exists())
            file_parent = external/"file-parent"
            file_parent.write_bytes(b"not a directory")
            with self.assertRaises((ValueError, OSError)):
                validate.check_review_helper_location(file_parent/"new.py")

    def test_review_helper_location_reparse_and_alias_rejected(self):
        from types import SimpleNamespace
        repo = self.root / "checkout"; repo.mkdir()
        external = self.root / "external"; external.mkdir()
        candidate = external / "monitor.py"
        real_lstat = Path.lstat
        def fake_lstat(path, *args, **kwargs):
            if path == external:
                return SimpleNamespace(st_mode=0o040000, st_file_attributes=0x400)
            return real_lstat(path, *args, **kwargs)
        with patch.object(validate, "ROOT", repo), patch.object(Path, "lstat", fake_lstat):
            with self.assertRaisesRegex(ValueError, "linked/reparse"):
                validate.check_review_helper_location(candidate)
        real_resolve = Path.resolve
        def fake_resolve(path, *args, **kwargs):
            return repo/"actual.py" if path == candidate else real_resolve(path, *args, **kwargs)
        with patch.object(validate, "ROOT", repo), patch.object(Path, "resolve", fake_resolve):
            with self.assertRaisesRegex(ValueError, "alias or inside"):
                validate.check_review_helper_location(candidate)
        def fake_alias_resolve(path, *args, **kwargs):
            return external/"expanded.py" if path == candidate else real_resolve(path, *args, **kwargs)
        with patch.object(validate, "ROOT", repo), patch.object(Path, "resolve", fake_alias_resolve):
            with self.assertRaisesRegex(ValueError, "alias or inside"):
                validate.check_review_helper_location(candidate)
        self.assertFalse(candidate.exists())

    def test_helper_location_cli_is_placement_only(self):
        candidate = self.root / "external.py"
        with (patch.object(validate.sys, "argv", ["validate.py", "--byte-preflight", "--helper-path", str(candidate)]),
              patch.object(validate, "check_review_helper_location", return_value={"scope": "REVIEW_HELPER_LOCATION_ONLY"}) as location,
              patch.object(validate, "check_text_preflight") as text_gate,
              patch.object(validate, "check_review_patch") as patch_gate,
              patch.object(validate, "run_unittest") as tests, patch.object(validate, "run") as run,
              contextlib.redirect_stdout(io.StringIO()) as out):
            validate.main()
            location.assert_called_once_with(candidate)
            text_gate.assert_not_called(); patch_gate.assert_not_called(); tests.assert_not_called(); run.assert_not_called()
            self.assertIn("REVIEW_HELPER_LOCATION_ONLY", out.getvalue())
        for args in (["--helper-path", str(candidate)], ["--byte-preflight", "--helper-path", str(candidate), "--patch", "review.patch"]):
            with (patch.object(validate.sys, "argv", ["validate.py", *args]),
                  patch.object(validate, "check_review_helper_location") as location,
                  contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit)):
                validate.main()
            location.assert_not_called()
        self.assertFalse(candidate.exists())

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
