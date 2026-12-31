"""Cross-platform tests for Antigravity workspace skills, hooks.json, and aios_guard.py."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AGENTS_DIR = ROOT / ".agents"
HOOKS_JSON = AGENTS_DIR / "hooks.json"
GUARD = AGENTS_DIR / "hooks" / "aios_guard.py"
EXPECTED_SKILLS = (
    "aios-ci-and-ledger",
    "aios-scoped-observation",
    "aios-containerfile",
    "aios-independent-review",
)


def _run_guard(
    payload: object,
    *,
    raw_input: str | None = None,
    repo_root: Path | None = None,
) -> tuple[int, dict[str, object]]:
    cmd = [sys.executable, "-B", str(GUARD)]
    if repo_root is not None:
        cmd.extend(["--repo-root", str(repo_root)])
    stdin_text = raw_input if raw_input is not None else json.dumps(payload)
    proc = subprocess.run(
        cmd,
        input=stdin_text,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    return proc.returncode, json.loads(proc.stdout)


def _init_git_repo(repo_dir: Path, branch: str) -> None:
    subprocess.run(["git", "init", "-b", branch], cwd=repo_dir, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.name", "CI"], cwd=repo_dir, check=True)
    (repo_dir / "README.md").write_bytes(b"ok\n")
    subprocess.run(["git", "add", "README.md"], cwd=repo_dir, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo_dir, check=True, stdout=subprocess.DEVNULL)


class AgentConfigLayoutTests(unittest.TestCase):
    def test_hooks_json_schema_and_script_exist(self) -> None:
        self.assertTrue(HOOKS_JSON.is_file())
        self.assertTrue(GUARD.is_file())
        config = json.loads(HOOKS_JSON.read_text(encoding="utf-8"))
        self.assertIn("aios-command-safety", config)
        self.assertIn("aios-stop-preflight", config)

        pre_groups = config["aios-command-safety"]["PreToolUse"]
        self.assertIsInstance(pre_groups, list)
        self.assertGreater(len(pre_groups), 0)
        for group in pre_groups:
            self.assertIn("matcher", group)
            self.assertIsInstance(group["hooks"], list)
            for handler in group["hooks"]:
                self.assertEqual(handler["type"], "command")
                self.assertIn("hooks/aios_guard.py", handler["command"])

        stop_handlers = config["aios-stop-preflight"]["Stop"]
        self.assertIsInstance(stop_handlers, list)
        self.assertGreater(len(stop_handlers), 0)
        for handler in stop_handlers:
            self.assertNotIn("matcher", handler)
            self.assertNotIn("hooks", handler)
            self.assertEqual(handler["type"], "command")
            self.assertIn("hooks/aios_guard.py", handler["command"])

    def test_skills_frontmatter_and_names(self) -> None:
        for skill in EXPECTED_SKILLS:
            path = AGENTS_DIR / "skills" / skill / "SKILL.md"
            self.assertTrue(path.is_file(), f"missing skill: {path}")
            raw = path.read_bytes()
            self.assertNotIn(b"\r", raw, f"CR found in {path}")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM found in {path}")
            text = raw.decode("utf-8")
            self.assertTrue(text.startswith("---\n"), f"missing frontmatter start in {path}")
            parts = text.split("---\n", 2)
            self.assertGreaterEqual(len(parts), 3, f"missing frontmatter end in {path}")
            fm = parts[1]
            self.assertIn(f"name: {skill}\n", fm)
            self.assertIn("description:", fm)
            desc_text = fm.split("description:", 1)[1].strip()
            self.assertTrue(desc_text, f"empty description in {path}")

    def test_containerignore_and_dockerignore_exclude_agents_identically(self) -> None:
        ci_bytes = (ROOT / ".containerignore").read_bytes()
        di_bytes = (ROOT / ".dockerignore").read_bytes()
        self.assertEqual(ci_bytes, di_bytes)
        self.assertIn(".agents/", ci_bytes.decode("utf-8").splitlines())


class AiosGuardPreToolUseTests(unittest.TestCase):
    def _pre(self, command: str, cwd: Path | None = None) -> dict[str, object]:
        payload: dict[str, object] = {
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "run_command", "args": {"CommandLine": command}},
        }
        if cwd is not None:
            payload["cwd"] = str(cwd)
        rc, out = _run_guard(payload)
        self.assertEqual(rc, 0)
        return out

    def test_blocks_direct_pushes_to_main_and_master(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            master_repo = Path(tmp).resolve() / "master_repo"
            master_repo.mkdir()
            _init_git_repo(master_repo, "master")

            blocked = [
                "git push origin main",
                "git push origin master",
                "git push origin HEAD:MAIN",
                "git -C repo push --force origin HEAD:main",
                "git push origin refs/heads/master",
                "git push origin :main",
                "git push origin :",
                "git push --all",
                "env FOO=1 git push origin main",
                "git push origin HEAD:main && echo done",
                f'git -C "{master_repo}" push',
                f'git -C"{master_repo}" push',
                f'git -C "{master_repo}" push origin @',
                f'git -C "{master_repo}" push origin @:@',
            ]
            for cmd in blocked:
                with self.subTest(cmd=cmd):
                    res = self._pre(cmd)
                    self.assertEqual(res.get("decision"), "deny", f"{cmd} -> {res}")
                    self.assertTrue(res.get("reason"))

            bare_cwd = self._pre("git push", cwd=master_repo)
            self.assertEqual(bare_cwd.get("decision"), "deny", bare_cwd)

    def test_allows_safe_git_and_read_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            feat_repo = Path(tmp).resolve() / "feat_repo"
            feat_repo.mkdir()
            _init_git_repo(feat_repo, "feat/test")

            allowed = [
                "git push origin feat/integration-pr5-staging",
                "git push origin feat/main-cleanup",
                "git push --dry-run origin main",
                'git commit -m "never push to main"',
                'rg "git push origin main" AGENTS.md',
                f'git -C "{feat_repo}" push',
                f'git -C "{feat_repo}" push origin @',
            ]
            for cmd in allowed:
                with self.subTest(cmd=cmd):
                    res = self._pre(cmd)
                    self.assertEqual(res.get("decision"), "allow", f"{cmd} -> {res}")

            bare_cwd = self._pre("git push", cwd=feat_repo)
            self.assertEqual(bare_cwd.get("decision"), "allow", bare_cwd)

    def test_gates_native_scoped_observation_execution(self) -> None:
        gated = [
            r".\enroll.exe out.json",
            r"C:\Program Files\AIOSObservationHost\observer.exe",
            r'& "C:\Program Files\AIOSObservationHost\observer.exe"',
            r'C:\Program Files\AIOSScopedInertCanary-abc\aios-scope-inert-controller.exe',
            r'C:\Program Files\AIOSScopedInertCanary-abc\aios-scope-inert-child.exe',
            r'C:\Program Files\AIOSScopedInertConsentActor-abc\actor.exe',
            (
                "powershell -ExecutionPolicy Bypass -File "
                "tools/ai_forge/fixtures/scoped_observation/stage_scoped_observation.ps1 "
                "-RunId 0123456789abcdef0123456789abcdef"
            ),
            (
                "powershell -ExecutionPolicy Bypass -File "
                "tools/ai_forge/fixtures/scoped_observation/stage_scoped_observation.ps1 "
                "-RunId 0123456789abcdef0123456789abcdef -DryRun -DryRun:$false"
            ),
            (
                "powershell -ExecutionPolicy Bypass -File "
                "tools/ai_forge/fixtures/scoped_observation/stage_scoped_observation.ps1 "
                "-RunId 0123456789abcdef0123456789abcdef -EnrollmentRecordPath -DryRun"
            ),
            (
                "powershell -ExecutionPolicy Bypass -File "
                "tools/ai_forge/fixtures/scoped_observation/stage_scoped_observation.ps1 "
                "-DryRun:$false -RunId 0123456789abcdef0123456789abcdef"
            ),
            r"tools\ai_forge\fixtures\scoped_observation\controller.exe --run",
        ]
        for cmd in gated:
            with self.subTest(cmd=cmd):
                res = self._pre(cmd)
                self.assertEqual(res.get("decision"), "force_ask", f"{cmd} -> {res}")
                self.assertTrue(res.get("reason"))

        allowed = [
            (
                "powershell -ExecutionPolicy Bypass -File "
                "tools/ai_forge/fixtures/scoped_observation/stage_scoped_observation.ps1 "
                "-DryRun -RunId 0123456789abcdef0123456789abcdef"
            ),
            'rg "observer.exe" README.md',
            "cl /EHsc enroll_main.cpp",
            r"C:\some\other\app\actor.exe",
        ]
        for cmd in allowed:
            with self.subTest(cmd=cmd):
                res = self._pre(cmd)
                self.assertEqual(res.get("decision"), "allow", f"{cmd} -> {res}")


class AiosGuardStopAndFailOpenTests(unittest.TestCase):
    def _stop(self, repo_root: Path, **overrides: object) -> dict[str, object]:
        payload: dict[str, object] = {
            "hookEventName": "Stop",
            "terminationReason": "NO_TOOL_CALL",
            "continuationActive": False,
            "fullyIdle": True,
        }
        payload.update(overrides)
        rc, out = _run_guard(payload, repo_root=repo_root)
        self.assertEqual(rc, 0)
        return out

    def test_stop_skips_non_terminal_states_and_clean_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            _init_git_repo(repo, "feat/clean")
            (repo / "bad.py").write_bytes(b"print(1)\r\n")

            self.assertEqual(self._stop(repo, terminationReason="MAX_INVOCATIONS"), {})
            self.assertEqual(self._stop(repo, continuationActive=True), {})
            self.assertEqual(self._stop(repo, fullyIdle=False), {})

            (repo / "bad.py").unlink()
            self.assertEqual(self._stop(repo), {})

    def test_stop_catches_crlf_bom_and_invalid_lessons(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            _init_git_repo(repo, "feat/dirty")

            bad_crlf = repo / "sample.py"
            bad_crlf.write_bytes(b"x = 1\r\n")
            res = self._stop(repo)
            self.assertEqual(res.get("decision"), "continue", res)
            self.assertIn("CR/CRLF", str(res.get("reason")))
            bad_crlf.write_bytes(b"x = 1\n")
            self.assertEqual(self._stop(repo), {})

            bad_bom = repo / "sample.md"
            bad_bom.write_bytes(b"\xef\xbb\xbf# hi\n")
            res = self._stop(repo)
            self.assertEqual(res.get("decision"), "continue", res)
            self.assertIn("UTF-8 BOM", str(res.get("reason")))
            bad_bom.write_bytes(b"# hi\n")
            self.assertEqual(self._stop(repo), {})

            lessons = repo / "knowledge" / "lessons.jsonl"
            lessons.parent.mkdir(parents=True)
            lessons.write_bytes(b'{"id": "L1"}\n')
            res = self._stop(repo)
            self.assertEqual(res.get("decision"), "continue", res)
            self.assertIn("knowledge/lessons.jsonl", str(res.get("reason")))

            valid = {
                "id": "L1",
                "phase": "P2",
                "signature": "sig",
                "root_cause": "rc",
                "verified_fix": "fix",
                "regression_check": "reg",
            }
            lessons.write_bytes((json.dumps(valid) + "\n").encode("utf-8"))
            self.assertEqual(self._stop(repo), {})

    def test_malformed_stdin_fails_open(self) -> None:
        rc, out = _run_guard({}, raw_input="{not-valid-json")
        self.assertEqual(rc, 0)
        self.assertEqual(out, {})

    @unittest.skipIf(os.name == "nt", "POSIX shell fallback test")
    def test_posix_fallback_preserves_stdin(self) -> None:
        payload = json.dumps({
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "run_command", "args": {"CommandLine": "git push origin main"}},
        })
        cmd = f'nonexistent_py_cmd_xyz -B "{GUARD}" 2>/dev/null || "{sys.executable}" -B "{GUARD}"'
        proc = subprocess.run(
            ["sh", "-c", cmd],
            input=payload,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout).get("decision"), "deny")


if __name__ == "__main__":
    unittest.main()
