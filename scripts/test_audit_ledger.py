"""Regression tests for the advisory, hash-chained local evidence journal."""
import json
import re
from pathlib import Path, PurePosixPath
import tempfile
import subprocess
import unittest

from scripts import audit_ledger as journal


class AuditLedgerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "ledger.jsonl"
        self.path.write_bytes(b"")
        self.base = dict(
            kind="objective", source_commit="a" * 40,
            artifact_path="docs/ERROR_LEDGER.md", artifact_sha256="b" * 64,
            environment="windows-local", raw_objective="Audit long documents without score changes.",
        )

    def test_compare_and_append_and_duplicate_evidence(self):
        first = journal.append_record(self.path, journal.GENESIS, self.base)
        self.assertEqual(journal.read_records(self.path), [first])
        with self.assertRaises(ValueError):
            journal.append_record(self.path, journal.GENESIS, dict(self.base, raw_objective="stale"))
        with self.assertRaises(ValueError):
            journal.append_record(self.path, first["digest"], self.base)
        with self.assertRaises(ValueError):
            journal.append_record(self.path, first["digest"], dict(self.base, score=100))
        with self.assertRaises(ValueError):
            journal.append_record(self.path, first["digest"], dict(self.base, kind="approval"))
        self.assertEqual(len(journal.read_records(self.path)), 1)

    def test_tampering_projection_and_lock_fail_closed(self):
        first = journal.append_record(self.path, journal.GENESIS, self.base)
        output = Path(self.temp.name) / "view.md"
        output.write_bytes(journal.render(journal.read_records(self.path)))
        journal.check_projection(self.path, output)
        output.write_bytes(b"manual edit")
        with self.assertRaises(ValueError):
            journal.check_projection(self.path, output)
        self.path.with_suffix(".jsonl.lock").touch()
        with self.assertRaises(FileExistsError):
            journal.append_record(self.path, first["digest"], dict(self.base, raw_objective="new"))
        self.path.write_bytes(self.path.read_bytes().replace(b"long documents", b"fake documents"))
        with self.assertRaises(ValueError):
            journal.read_records(self.path)

    def test_repository_projection_and_pinned_blob(self):
        records = journal.read_records(journal.LEDGER)
        self.assertTrue(records)
        journal.check_projection(journal.LEDGER, journal.PROJECTION)
    def test_historical_blob_binding(self):
        shallow = subprocess.check_output(["git", "rev-parse", "--is-shallow-repository"], cwd=journal.ROOT, text=True).strip()
        if shallow == "true":
            self.skipTest("Full Git history required; run audit_ledger.py --verify-git in full checkout")
        for record in journal.read_records(journal.LEDGER):
            self.assertEqual(journal.artifact_digest(journal.ROOT, record["source_commit"], record["artifact_path"]), record["artifact_sha256"])

    def test_metacognitive_evidence_registry(self):
        root = Path(__file__).resolve().parents[1]
        def unique(pairs):
            value = {}
            for k, v in pairs:
                self.assertNotIn(k, value)
                value[k] = v
            return value
        def load(path):
            return [json.loads(line, object_pairs_hook=unique) for line in path.read_text(encoding="utf-8").splitlines()]
        rows = load(root / "knowledge/metacognitive-evidence.jsonl")
        lessons = {row["id"] for row in load(root / "knowledge/lessons.jsonl")}
        claims = set(re.findall(r"RT-12-C[0-9]{2}", (root / "docs/research/2026-12-31-studio-runtime-transfer.md").read_text(encoding="utf-8")))
        self.assertTrue(rows)
        seen = set()
        for row in rows:
            self.assertEqual(set(row), {"schema_version", "id", "claim_ids", "control", "observable_condition", "intervention", "evidence_status", "checkpoint", "studio_revision", "source_base_revision", "lesson_ids", "evidence_refs", "verified_scope", "runtime_status", "applicability", "studio_metrics", "runtime_metrics", "next_verifier", "authorizes_dispatch", "release_evidence", "causal_baseline", "negative_knowledge", "prerequisites", "revalidation_trigger", "expires_at", "comparison_id", "intervention_effectiveness"})
            self.assertEqual(row["schema_version"], 1)
            self.assertRegex(row["id"], r"^RT-12-EMB-[0-9]{3}$")
            self.assertNotIn(row["id"], seen); seen.add(row["id"])
            self.assertTrue(row["claim_ids"] and set(row["claim_ids"]) <= claims)
            self.assertTrue(set(row["lesson_ids"]) <= lessons)
            self.assertIn(row["evidence_status"], {"TARGETED_PASS", "HISTORICAL_STUDIO_CI", "SOURCE_PURE_COMPILE_ONLY", "HISTORICAL_NATIVE_HOLD"})
            self.assertRegex(row["source_base_revision"], r"^[0-9a-f]{40}$")
            if row["studio_revision"] is not None:
                self.assertRegex(row["studio_revision"], r"^[0-9a-f]{40}$")
                self.assertIs(type(row["checkpoint"]), int)
            if row["checkpoint"] is not None:
                self.assertIs(type(row["checkpoint"]), int)
                self.assertGreater(row["checkpoint"], 0)
            self.assertIs(row["authorizes_dispatch"], False)
            self.assertIs(row["release_evidence"], False)
            self.assertEqual(row["applicability"], "TRANSFER_CANDIDATE")
            self.assertEqual(row["runtime_status"], "UNMEASURED")
            self.assertEqual(set(row["runtime_metrics"]), {"verified_tasks_per_hour", "latency_ms", "tokens", "energy_j", "false_block_rate"})
            self.assertTrue(all(v is None for v in row["runtime_metrics"].values()))
            self.assertTrue(row["evidence_refs"] and row["next_verifier"] and row["verified_scope"])
            self.assertTrue(all(isinstance(row[k], str) and row[k] for k in ("causal_baseline", "negative_knowledge", "prerequisites", "revalidation_trigger")))
            self.assertIsNone(row["expires_at"])
            if row["comparison_id"] is not None:
                self.assertRegex(row["comparison_id"], rf"^{row['id']}-CMP-[0-9]{{2}}$")
                self.assertTrue(row["studio_metrics"])
                self.assertTrue(any(row["comparison_id"] in ref["locator"] for ref in row["evidence_refs"]))
            self.assertEqual(set(row["intervention_effectiveness"]), {"trigger_precision", "false_block_rate", "intervention_overhead_ms", "verified_task_delta"})
            self.assertTrue(all(v is None for v in row["intervention_effectiveness"].values()))
            for ref in row["evidence_refs"]:
                self.assertEqual(set(ref), {"path", "locator"})
                rel = PurePosixPath(ref["path"])
                self.assertFalse(rel.is_absolute() or ".." in rel.parts or "\\" in ref["path"] or ":" in ref["path"])
                source = root / rel
                self.assertTrue(source.is_file() and source.resolve().is_relative_to(root))
                self.assertIn(ref["locator"], source.read_text(encoding="utf-8"))
