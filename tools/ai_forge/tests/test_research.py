"""Tests for the ai-forge research command (L-124).

Pure stdlib unittest. Mocks subprocess for offline analysis tools.
Verifies: project ID extraction, registry load/save, cache freshness,
offline analysis, Tier 3 pack token cap (<=1,500 tokens), and state.json storage.
"""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import time
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from ai_forge.research import (
    _extract_project_id,
    _load_registry,
    _save_registry,
    _is_cache_fresh,
    _run_offline_analysis,
    _build_tier3_pack,
    run_research,
    DEFAULT_REGISTRY_PATH,
    STATE_ROOT,
)
from ai_forge.policy import ESCALATION_MAX_CHARS, estimate_tokens


class TestProjectIdExtraction(unittest.TestCase):
    def test_standard_github_url(self):
        self.assertEqual(
            _extract_project_id("https://github.com/org/repo"),
            "org-repo",
        )

    def test_github_url_with_git_suffix(self):
        self.assertEqual(
            _extract_project_id("https://github.com/org/repo.git"),
            "org-repo",
        )

    def test_github_url_with_trailing_slash(self):
        self.assertEqual(
            _extract_project_id("https://github.com/org/repo/"),
            "org-repo",
        )

    def test_unknown_url(self):
        self.assertEqual(
            _extract_project_id("https://example.com/not-github"),
            "unknown",
        )


class TestRegistryIo(unittest.TestCase):
    def test_load_missing_registry(self):
        with tempfile.TemporaryDirectory() as td:
            missing = pathlib.Path(td) / "missing.json"
            data = _load_registry(missing)
            self.assertEqual(data, {"projects": {}})

    def test_load_and_save_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            reg_path = pathlib.Path(td) / "registry.json"
            data = {"projects": {"ai-os": {"source": "local", "status": "local"}}}
            _save_registry(reg_path, data)
            loaded = _load_registry(reg_path)
            self.assertEqual(loaded, data)

    def test_registry_is_unix_lf(self):
        with tempfile.TemporaryDirectory() as td:
            reg_path = pathlib.Path(td) / "registry.json"
            _save_registry(reg_path, {"projects": {}})
            raw = reg_path.read_bytes()
            self.assertNotIn(b"\r", raw)


class TestCacheFreshness(unittest.TestCase):
    def test_fresh_cache(self):
        cached = {"updated_at": time.time()}
        self.assertTrue(_is_cache_fresh(cached, max_age_days=7))

    def test_stale_cache(self):
        import time as _time
        old = _time.time() - (8 * 86400)  # 8 days ago
        cached = {"updated_at": old}
        self.assertFalse(_is_cache_fresh(cached, max_age_days=7))

    def test_missing_updated_at(self):
        self.assertFalse(_is_cache_fresh({}, max_age_days=7))


class TestOfflineAnalysis(unittest.TestCase):
    @patch("subprocess.run")
    def test_all_tools_ok(self, mock_run):
        def side_effect(cmd, **kwargs):
            m = MagicMock()
            m.returncode = 0
            m.stdout = "ok"
            m.stderr = ""
            return m

        mock_run.side_effect = side_effect
        result = _run_offline_analysis(pathlib.Path("."))
        self.assertTrue(result["cargo_check"]["ok"])
        self.assertTrue(result["python_unittest"]["ok"])
        self.assertTrue(result["shellcheck_available"])
        self.assertTrue(result["vram_profile"]["ok"])

    @patch("subprocess.run")
    def test_cargo_not_available(self, mock_run):
        def side_effect(cmd, **kwargs):
            if cmd[0] == "cargo":
                raise FileNotFoundError("cargo not found")
            m = MagicMock()
            m.returncode = 0
            m.stdout = "ok"
            m.stderr = ""
            return m

        mock_run.side_effect = side_effect
        result = _run_offline_analysis(pathlib.Path("."))
        self.assertFalse(result["cargo_check"]["ok"])
        self.assertIn("error", result["cargo_check"])


class TestTier3Pack(unittest.TestCase):
    def test_pack_under_token_cap(self):
        with tempfile.TemporaryDirectory() as td:
            out_dir = pathlib.Path(td)
            analysis = {
                "cargo_check": {"ok": True},
                "python_unittest": {"ok": False, "error": "timeout"},
            }
            pack_path = _build_tier3_pack(
                pathlib.Path("."), "test-proj", "https://github.com/org/repo",
                analysis, out_dir,
            )
            self.assertTrue(pack_path.exists())
            content = pack_path.read_text(encoding="utf-8")
            token_count = estimate_tokens(content)
            self.assertLessEqual(token_count, 1_500, f"Pack too large: {token_count} tokens")
            self.assertLessEqual(len(content), ESCALATION_MAX_CHARS)
            self.assertIn("test-proj", content)
            self.assertIn("https://github.com/org/repo", content)


class TestRunResearch(unittest.TestCase):
    def test_run_research_creates_state(self):
        with tempfile.TemporaryDirectory() as td:
            repo_root = pathlib.Path(td)
            reg_path = pathlib.Path(td) / "registry.json"
            state_root = pathlib.Path(td) / "state"

            # Create a minimal Cargo.toml so cargo check doesn't immediately fail
            (repo_root / "Cargo.toml").write_text('[package]\nname = "test"\nversion = "0.1.0"\n', encoding="utf-8")

            with patch("subprocess.run") as mock_run:
                def side_effect(cmd, **kwargs):
                    m = MagicMock()
                    m.returncode = 0
                    m.stdout = "ok"
                    m.stderr = ""
                    return m
                mock_run.side_effect = side_effect

                result = run_research(
                    github_url="https://github.com/org/test-project",
                    repo_root=repo_root,
                    registry_path=reg_path,
                    state_root=state_root,
                )

            self.assertEqual(result["project_id"], "org-test-project")
            self.assertIn(result["source"], ("local", "stale"))
            self.assertFalse(result["cached"])

            # Verify state.json was written
            state_path = state_root / "org-test-project" / "state.json"
            self.assertTrue(state_path.exists())
            state = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(state["project_id"], "org-test-project")
            self.assertEqual(state["github_url"], "https://github.com/org/test-project")

            # Verify registry.json was updated
            registry = json.loads(reg_path.read_text(encoding="utf-8"))
            self.assertIn("org-test-project", registry["projects"])
            self.assertIn("source", registry["projects"]["org-test-project"])

    def test_run_research_uses_cache(self):
        with tempfile.TemporaryDirectory() as td:
            repo_root = pathlib.Path(td)
            reg_path = pathlib.Path(td) / "registry.json"
            state_root = pathlib.Path(td) / "state"

            # Pre-populate registry with fresh cache
            reg_path.write_text(json.dumps({
                "projects": {
                    "org-cached": {
                        "github_url": "https://github.com/org/cached",
                        "last_researched": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "health_score": 100,
                        "applicable_tickets": [],
                        "vram_profile": "rtx3060_6gb",
                        "source": "local",
                        "status": "local",
                    }
                }
            }), encoding="utf-8", newline="\n")

            # Pre-populate state.json
            state_dir = state_root / "org-cached"
            state_dir.mkdir(parents=True, exist_ok=True)
            (state_dir / "state.json").write_text(json.dumps({
                "project_id": "org-cached",
                "source": "local",
                "cached": True,
                "analysis": {"python_unittest": {"ok": True}},
            }), encoding="utf-8", newline="\n")

            result = run_research(
                github_url="https://github.com/org/cached",
                repo_root=repo_root,
                registry_path=reg_path,
                state_root=state_root,
            )

            self.assertTrue(result["cached"])
            self.assertEqual(result["source"], "local")


if __name__ == "__main__":
    unittest.main()
