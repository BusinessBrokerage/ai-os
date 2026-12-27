import json
import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_merge
import audit_pack


class TestAuditPackAndMerge(unittest.TestCase):
    def test_icm_map_walk_and_links_pass(self) -> None:
        errors = audit_pack.check_map(REPO_ROOT)
        self.assertEqual(errors, [], f"ICM map check failed: {errors}")

    def test_shards_are_strictly_disjoint_and_exclude_keep_out(self) -> None:
        tracked = audit_pack.list_tracked_files(REPO_ROOT)
        shards = audit_pack.assign_files_to_shards(tracked)
        audit_pack.validate_disjoint_shards(shards)

        all_files = [f for files in shards.values() for f in files]
        self.assertEqual(len(all_files), len(set(all_files)))
        for shard_id, files in shards.items():
            self.assertTrue(files, f"shard {shard_id} must not be empty")
            for f in files:
                self.assertFalse(audit_pack.is_keep_out(f), f"keep-out leaked: {f}")

        for blocked in (
            "knowledge/packs/pack-custom-drop/enterprise-os-bazzite/original.md",
            "studio/package-lock.json",
            "studio/bun.lock",
            "Cargo.lock",
            "tasks/queue.json",
            ".env",
            "secrets/test.key",
        ):
            self.assertTrue(audit_pack.is_keep_out(blocked), f"expected keep-out: {blocked}")

    def test_rust_test_stripping_preserves_original_line_numbers(self) -> None:
        sample = "\n".join(
            [
                "pub fn alpha() -> u32 {",
                "    1",
                "}",
                "#[cfg(test)]",
                "mod tests {",
                "    #[test]",
                "    fn works() {",
                '        let _s = "}";',
                "        assert_eq!(1, 1);",
                "    }",
                "}",
                "pub fn beta() -> u32 {",
                "    2",
                "}",
            ]
        )
        formatted, stripped = audit_pack.format_source_with_lines(sample, "crates/demo.rs", strip_tests=True)
        self.assertEqual(stripped, 8)
        self.assertIn("stripped #[cfg(test)] L4..L11", formatted)
        self.assertIn("12|pub fn beta() -> u32 {", formatted)
        self.assertIn("14|}", formatted)

    def test_build_all_and_swarm_manifest_token_budgets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = pathlib.Path(td) / "packs"
            rc = audit_pack.main(
                ["--repo-root", str(REPO_ROOT), "--out-dir", str(out_dir), "--all", "--swarm-manifest"]
            )
            self.assertEqual(rc, 0)
            master = (out_dir / "00_MASTER_SKELETON.md").read_text(encoding="utf-8")
            self.assertLessEqual(audit_pack.estimate_tokens(master), 10_000)

            manifest = json.loads((out_dir / "swarm_dispatch.json").read_text(encoding="utf-8"))
            self.assertEqual(len(manifest["workers"]), 5)
            total_tokens = manifest["master_estimated_tokens"] + sum(
                w["estimated_tokens"] for w in manifest["workers"]
            )
            self.assertLess(total_tokens, 275_000, f"expected <25% of ~1.1M raw tokens, got {total_tokens}")
            for worker in manifest["workers"]:
                self.assertTrue((out_dir / worker["file_name"]).is_file())

    def test_audit_merge_verifies_citations_deduplicates_and_writes_check_md(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "src").mkdir()
            (root / "src" / "app.rs").write_text("line1\nline2\nline3\nline4\nline5\n", encoding="utf-8")
            results = root / "results"
            results.mkdir()
            out_dir = root / "out"

            (results / "shard-01.md").write_text(
                "Some prose\n```jsonl\n"
                + json.dumps(
                    {
                        "shard": "01",
                        "severity": "P0",
                        "file": "src/app.rs",
                        "line": 2,
                        "title": "Null check missing",
                        "proof": "line2 unguarded",
                        "minimal_diff": "add guard",
                    }
                )
                + "\n"
                + json.dumps(
                    {
                        "shard": "01",
                        "severity": "P0",
                        "file": "nonexistent/fake.rs",
                        "line": 999,
                        "title": "Hallucinated bug",
                        "proof": "made up",
                        "minimal_diff": "none",
                    }
                )
                + "\n```\n",
                encoding="utf-8",
            )
            (results / "shard-02.jsonl").write_text(
                json.dumps(
                    {
                        "shard": "02",
                        "severity": "P1",
                        "file": "src/app.rs",
                        "line": 3,
                        "title": "Missing null check",
                        "proof": "duplicate finding with longer proof text",
                        "minimal_diff": "add proper guard",
                    }
                )
                + "\n"
                + json.dumps(
                    {
                        "shard": "02",
                        "severity": "P1",
                        "file": "src/app.rs",
                        "line": 5,
                        "title": "Minor log leak",
                        "proof": "line5 prints value",
                        "minimal_diff": "redact",
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            summary = audit_merge.merge_results(results, out_dir, root)
            self.assertEqual(summary["verified_p0_count"], 1)
            self.assertEqual(summary["unverified_count"], 1)
            self.assertEqual(summary["deduplicated_count"], 3)

            check_text = (out_dir / "check.md").read_text(encoding="utf-8")
            self.assertTrue(check_text.startswith("fail: 1 verified P0"))
            merged_md = (out_dir / "merged_findings.md").read_text(encoding="utf-8")
            self.assertIn("UNVERIFIED_CITATION", merged_md)
            self.assertTrue((out_dir / "06_CROSS_SHARD_JUDGE.md").is_file())


if __name__ == "__main__":
    unittest.main()
