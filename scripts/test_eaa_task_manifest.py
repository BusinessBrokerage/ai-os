"""Offline manifest boundary and scope regressions."""
import copy
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.eaa_task_manifest import _json, inspect_manifest
from tools.ai_forge.cto.core import CTO


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "core.autocrlf", "false")
        (self.root / "scripts").mkdir()
        (self.root / "tasks").mkdir()
        self.rows = []
        for name in ("a", "b"):
            path = f"scripts/{name}.py"
            (self.root / path).write_bytes(b"def work():\n    return 42\n\ndef unrelated():\n    return " + repr("x" * 8000).encode() + b"\n")
            self.rows.append(dict(id=name, title=name, tier="tier2_builder", target_files=[path],
                                  goal="Improve work", constraints=["Preserve behavior"], verify_cmd="never_execute_fixture"))
        (self.root / "AGENTS.md").write_bytes(b"Keep verifier immutable.\n")
        (self.root / "llms.txt").write_bytes(b"Hard policy.\n")
        self.commit()
        self.cto = CTO(self.root)
        self.manifest = {"schema_version": 1, "revision": self.rev, "tasks": [
            {"ticket_id": "b", "required_symbols": ["work"], "depends_on": ["a"], "evidence_ids": ["review:1"]},
            {"ticket_id": "a", "required_symbols": ["work"], "depends_on": [], "evidence_ids": []}]}

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], text=True)

    def commit(self):
        (self.root / "tasks/queue.json").write_bytes(json.dumps({"tickets": self.rows}).encode())
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        self.rev = self.git("rev-parse", "HEAD").strip()

    def test_exact_pinned_manifest_and_order(self):
        (self.root / "scripts/a.py").write_bytes(b"dirty worktree ignored")
        result = inspect_manifest(self.cto, self.manifest)
        self.assertEqual(result["task_order"], ["a", "b"])
        self.assertEqual(result["decision"], "HOLD")
        self.assertFalse(result["dispatch_allowed"])
        for task in result["tasks"]:
            self.assertEqual(task["status"], "SHADOW_CANDIDATE")
            self.assertEqual(task["decision"], "HOLD")
            self.assertEqual(task["retrieved_symbols"], ["work"])
            self.assertEqual(task["verify_cmd"], "never_execute_fixture")
            self.assertEqual(task["dependency_completeness"], "UNKNOWN")
            self.assertFalse(task["evidence_verified"])
            self.assertEqual(len(task["capsule_sha256"]), 64)

    def test_bad_manifest_identity_and_dependencies(self):
        for mutation in (
                lambda m: m.update(schema_version=True),
                lambda m: m.update(revision="0" * 40),
                lambda m: m["tasks"].append(copy.deepcopy(m["tasks"][0])),
                lambda m: m["tasks"][0].update(depends_on=["missing"]),
                lambda m: m["tasks"][1].update(depends_on=["b"]),
                lambda m: m["tasks"][0].update(required_symbols=["work", "work"]),
                lambda m: m["tasks"][0].update(allowed_files=["other.py"]),
                lambda m: m["tasks"][0].update(required_symbols=["missing"])):
            with self.subTest(mutation=mutation):
                manifest = copy.deepcopy(self.manifest)
                mutation(manifest)
                with self.assertRaises(ValueError):
                    inspect_manifest(self.cto, manifest)
        with self.assertRaises(ValueError):
            _json('{"revision":"a","revision":"b"}')

    def test_overlapping_and_unsafe_targets(self):
        for target in ("scripts/a.py", "scripts/A.py", "scripts/../a.py",
                       "scripts/con.py", "scripts/a./b.py", "docs/adr/protected.py"):
            with self.subTest(target=target):
                self.rows[1]["target_files"] = [target]
                self.commit()
                self.manifest["revision"] = self.rev
                with self.assertRaises(ValueError):
                    inspect_manifest(self.cto, self.manifest)

    def test_stale_requires_explicit_historical_mode(self):
        (self.root / "llms.txt").write_bytes(b"New policy.\n")
        self.commit()
        with self.assertRaises(ValueError):
            inspect_manifest(self.cto, self.manifest)
        result = inspect_manifest(self.cto, self.manifest, historical=True)
        self.assertTrue(result["historical"])
        self.assertFalse(result["dispatch_allowed"])

    def test_oversized_keeps_full_scope_and_diagnostics(self):
        (self.root / "scripts/a.py").write_bytes(b"def work():\n    return " + repr("x" * 30000).encode() + b"\n")
        self.commit()
        self.manifest["revision"] = self.rev
        result = inspect_manifest(self.cto, self.manifest)
        task = next(t for t in result["tasks"] if t["ticket_id"] == "a")
        self.assertEqual(task["status"], "HOLD")
        self.assertTrue(task["split_required"])
        self.assertEqual(task["retrieved_symbols"], ["work"])
        self.assertFalse(task["split_diagnostics"][0]["fits_estimate"])
        self.assertEqual(task["verify_cmd"], self.rows[0]["verify_cmd"])


    def v2(self):
        manifest = copy.deepcopy(self.manifest)
        manifest["schema_version"] = 2
        for entry in manifest["tasks"]:
            entry.update(read_dependencies=[], contracts=[])
        return manifest

    def dependency(self, path="scripts/shared.py", body=b"shared contract text"):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(body)
        self.commit()
        self.manifest["revision"] = self.rev
        return {"path": path, "sha256": hashlib.sha256(body).hexdigest()}

    def test_v2_read_read_and_contract_reads_compatible(self):
        dependency = self.dependency()
        manifest = self.v2()
        for entry in manifest["tasks"]:
            entry["read_dependencies"] = [dict(dependency)]
            entry["contracts"] = [{"id": "Shared.API", "access": "read"}]
        report = inspect_manifest(self.cto, manifest)
        self.assertEqual(report["reservation_status"], "DECLARED_CONFLICT_FREE")
        self.assertEqual(report["dependency_completeness"], "UNKNOWN")
        self.assertFalse(report["reservation_acquired"])
        self.assertFalse(report["dispatch_allowed"])
        for task in report["tasks"]:
            self.assertEqual(task["declared_reservation"]["read_dependencies"], [dependency])
            self.assertEqual(task["declared_reservation"]["contracts"], [{"id": "shared.api", "access": "read"}])

    def test_v2_shared_contract_writes_conflict(self):
        for modes in (("read", "write"), ("write", "read"), ("write", "write")):
            manifest = self.v2()
            manifest["tasks"][0]["contracts"] = [{"id": "Shared.API", "access": modes[0]}]
            manifest["tasks"][1]["contracts"] = [{"id": "shared.api", "access": modes[1]}]
            with self.subTest(modes=modes):
                with self.assertRaisesRegex(ValueError, "overlapping contract reservation: a, b"):
                    inspect_manifest(self.cto, manifest)

    def test_v2_path_case_and_segment_conflicts_precede_deps(self):
        digest = "a" * 64
        for path in ("scripts/a.py", "scripts/A.py", "scripts", "scripts/a.py/child"):
            manifest = self.v2()
            manifest["tasks"][0]["read_dependencies"] = [{"path": path, "sha256": digest}]
            with self.subTest(path=path):
                # "scripts" intersects its own write too; both are invalid.
                with self.assertRaisesRegex(ValueError, "overlapping path|redundant read"):
                    inspect_manifest(self.cto, manifest)

    def test_v1_prefix_write_write_conflict_early(self):
        self.rows[1]["target_files"] = ["scripts/A.py/child.py"]
        self.commit()
        self.manifest["revision"] = self.rev
        with self.assertRaisesRegex(ValueError, "overlapping path reservation: a, b"):
            inspect_manifest(self.cto, self.manifest)

    def test_v2_path_prefix_is_segment_aware(self):
        dependency = self.dependency("scripts/a.py-copy")
        manifest = self.v2()
        manifest["tasks"][0]["read_dependencies"] = [dependency]
        manifest["tasks"][0]["contracts"] = [{"id": "contract.1", "access": "write"}]
        manifest["tasks"][1]["contracts"] = [{"id": "contract.2", "access": "write"}]
        self.assertEqual(inspect_manifest(self.cto, manifest)["reservation_status"], "DECLARED_CONFLICT_FREE")

    def test_v2_stale_read_digest_requires_fresh_manifest(self):
        dependency = self.dependency()
        manifest = self.v2()
        manifest["tasks"][0]["read_dependencies"] = [dependency]
        # Dirty working tree is not trusted and historic pin is exact.
        (self.root / dependency["path"]).write_bytes(b"dirty")
        inspect_manifest(self.cto, manifest)
        self.commit()
        manifest["revision"] = self.rev
        with self.assertRaisesRegex(ValueError, "stale dependency digest: b"):
            inspect_manifest(self.cto, manifest)
        manifest["tasks"][0]["read_dependencies"][0]["sha256"] = hashlib.sha256(b"dirty").hexdigest()
        self.assertFalse(inspect_manifest(self.cto, manifest)["reservation_acquired"])

    def test_v2_reject_malformed_or_ambiguous_reservations(self):
        dependency = self.dependency()
        for mutation in (
                lambda e: e.pop("contracts"),
                lambda e: e.update(read_dependencies=[dependency, dict(dependency, path=dependency["path"].upper())]),
                lambda e: e.update(read_dependencies=[dict(dependency, path="scripts/../shared.py")]),
                lambda e: e.update(read_dependencies=[dict(dependency, sha256="x"*64)]),
                lambda e: e.update(read_dependencies=[dict(dependency, mode="read")]),
                lambda e: e.update(contracts=[{"id": "a", "access": "unknown"}]),
                lambda e: e.update(contracts=[{"id": "a", "access": "read"}, {"id": "A", "access": "read"}]),
                lambda e: e.update(contracts=[{"id": "a", "access": "read", "authority": True}])):
            manifest = self.v2()
            mutation(manifest["tasks"][0])
            with self.subTest(mutation=mutation):
                with self.assertRaises(ValueError):
                    inspect_manifest(self.cto, manifest)
