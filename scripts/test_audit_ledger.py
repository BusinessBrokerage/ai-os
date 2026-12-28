"""Regression tests for the advisory, hash-chained local evidence journal."""
from pathlib import Path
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
