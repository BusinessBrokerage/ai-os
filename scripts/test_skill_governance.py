"""Unit tests for ADR-007 dual-gate skill candidate verifier."""

from __future__ import annotations

import base64
import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

_VERIFIER_PATH = Path(__file__).resolve().with_name("verify_skill_candidate.py")
_SPEC = importlib.util.spec_from_file_location("verify_skill_candidate", _VERIFIER_PATH)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError(f"Unable to load verifier module from {_VERIFIER_PATH}")
_VERIFIER = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_VERIFIER)

_validate_safe_member_path = _VERIFIER._validate_safe_member_path
compute_tree_sha256 = _VERIFIER.compute_tree_sha256
validate_registry_entry = _VERIFIER.validate_registry_entry
verify_skill_candidate = _VERIFIER.verify_skill_candidate


def _create_valid_skill(base: Path, slug: str = "demo-skill", *, with_sig: bool = False) -> Path:
    skill_dir = base / slug
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_text(
        f"---\nname: {slug}\ndescription: Valid test skill.\nlicense: Apache-2.0\nversion: 1.2.3\n---\n\n# Demo\n",
        encoding="utf-8",
    )
    (skill_dir / "skill-card.md").write_text(
        "## Description\nValid skill.\n\n## Owner\nAI-OS Team\n\n## License\nApache-2.0\n\n## Requirements\nNone\n",
        encoding="utf-8",
    )
    if with_sig:
        (skill_dir / "skill.oms.sig").write_text("fake-oms-sig\n", encoding="utf-8")
    return skill_dir


def _write_oms_bundle(
    sig_path: Path,
    *,
    subject_names: list[str] | None = None,
    resource_names: list[str] | None = None,
) -> None:
    statement: dict[str, object] = {
        "subject": [{"name": name} for name in (subject_names or [])],
        "predicate": {"resources": [{"name": name} for name in (resource_names or [])]},
    }
    payload_b64 = base64.b64encode(json.dumps(statement).encode("utf-8")).decode("ascii")
    bundle = {"dsseEnvelope": {"payload": payload_b64}}
    sig_path.write_text(json.dumps(bundle), encoding="utf-8")


class SkillGovernanceTests(unittest.TestCase):
    def test_valid_local_custom_skill_passes_and_pins_digest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            skill_dir = _create_valid_skill(Path(td))
            entry = verify_skill_candidate(
                skill_dir,
                source_origin="local_custom",
                approved_by="alice",
                actor="bob",
            )
            self.assertEqual(entry["slug"], "demo-skill")
            self.assertEqual(entry["source_origin"], "local_custom")
            self.assertFalse(entry["oms_verified"])
            self.assertTrue(entry["requires_human_approval"])
            self.assertEqual(len(entry["sha256_tree"]), 64)
            validate_registry_entry(entry)

            # Single-byte change must invalidate prior tree digest.
            prior_digest = entry["sha256_tree"]
            (skill_dir / "SKILL.md").write_text(
                (skill_dir / "SKILL.md").read_text(encoding="utf-8") + "x",
                encoding="utf-8",
            )
            self.assertNotEqual(compute_tree_sha256(skill_dir), prior_digest)

    def test_valid_nvidia_verified_skill_checks_oms_argv_and_human_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            skill_dir = _create_valid_skill(root, slug="nv-demo", with_sig=True)
            cert = root / "nv-agent-root-cert.pem"
            cert.write_text("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n", encoding="utf-8")
            seen_cmds: list[list[str]] = []

            def fake_runner(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                seen_cmds.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

            entry = verify_skill_candidate(
                skill_dir,
                source_origin="nvidia_verified",
                approved_by="alice",
                actor="bob",
                cert_chain=cert,
                oms_runner=fake_runner,
            )
            self.assertTrue(entry["oms_verified"])
            self.assertEqual(len(seen_cmds), 1)
            self.assertEqual(
                seen_cmds[0],
                [
                    "model_signing",
                    "verify",
                    "certificate",
                    str(skill_dir),
                    "--signature",
                    str(skill_dir / "skill.oms.sig"),
                    "--certificate_chain",
                    str(cert),
                    "--ignore_unsigned_files",
                ],
            )

    def test_nvidia_verified_fails_closed_without_cert_sig_or_valid_signature(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cert = root / "nv-agent-root-cert.pem"
            cert.write_text("CERT\n", encoding="utf-8")
            no_sig_dir = _create_valid_skill(root, slug="no-sig", with_sig=False)
            sig_dir = _create_valid_skill(root, slug="bad-sig", with_sig=True)

            def fail_runner(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="bad signature")

            with self.assertRaises(ValueError):
                verify_skill_candidate(sig_dir, source_origin="nvidia_verified", approved_by="alice", cert_chain=None)
            with self.assertRaises(ValueError):
                verify_skill_candidate(no_sig_dir, source_origin="nvidia_verified", approved_by="alice", cert_chain=cert)
            with self.assertRaises(ValueError):
                verify_skill_candidate(
                    sig_dir,
                    source_origin="nvidia_verified",
                    approved_by="alice",
                    cert_chain=cert,
                    oms_runner=fail_runner,
                )

    def test_oms_verified_never_allows_bot_or_self_approval(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            skill_dir = _create_valid_skill(root, slug="nv-gate", with_sig=True)
            cert = root / "nv-agent-root-cert.pem"
            cert.write_text("CERT\n", encoding="utf-8")

            def ok_runner(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

            for bad_approver, actor in (
                ("", "bob"),
                ("auto", "bob"),
                ("bot", "bob"),
                ("ai", "bob"),
                ("release-bot", "bob"),
                ("alice", "alice"),
            ):
                with self.assertRaises(ValueError, msg=(bad_approver, actor)):
                    verify_skill_candidate(
                        skill_dir,
                        source_origin="nvidia_verified",
                        approved_by=bad_approver,
                        actor=actor,
                        cert_chain=cert,
                        oms_runner=ok_runner,
                    )

    def test_frontmatter_slug_mismatch_and_missing_card_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad_slug = _create_valid_skill(root, slug="folder-name")
            (bad_slug / "SKILL.md").write_text(
                "---\nname: other-name\ndescription: Mismatch.\n---\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                verify_skill_candidate(bad_slug, source_origin="local_custom", approved_by="alice")

            no_card = _create_valid_skill(root, slug="no-card")
            (no_card / "skill-card.md").unlink()
            with self.assertRaises(ValueError):
                verify_skill_candidate(no_card, source_origin="local_custom", approved_by="alice")

            incomplete_card = _create_valid_skill(root, slug="partial-card")
            (incomplete_card / "skill-card.md").write_text("## Description\nOnly one.\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_skill_candidate(incomplete_card, source_origin="local_custom", approved_by="alice")

    def test_secret_scan_and_airgap_network_gate_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for idx, secret in enumerate(
                (
                    "nvapi-1234567890abcdefghijklmnop",
                    "ghp_1234567890abcdefghijklmnopqrstuv",
                    "-----BEGIN OPENSSH PRIVATE KEY-----",
                )
            ):
                dirty = _create_valid_skill(root, slug=f"secret-{idx}")
                (dirty / "notes.md").write_text(f"leak: {secret}\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    verify_skill_candidate(dirty, source_origin="local_custom", approved_by="alice")

            net_skill = _create_valid_skill(root, slug="net-skill")
            with self.assertRaises(ValueError):
                verify_skill_candidate(
                    net_skill,
                    source_origin="local_custom",
                    approved_by="alice",
                    requires_network=True,
                    airgap_active=True,
                )

    def test_path_escape_and_symlink_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            skill_dir = _create_valid_skill(root, slug="safe-skill")
            outside = root / "outside.txt"
            outside.write_text("secret outside\n", encoding="utf-8")

            # Always test traversal check directly (works without symlink privileges on Windows).
            with self.assertRaises(ValueError):
                _validate_safe_member_path(skill_dir.resolve(), outside)

            link_path = skill_dir / "escape.txt"
            try:
                link_path.symlink_to(outside)
            except OSError:
                return
            with self.assertRaises(ValueError):
                verify_skill_candidate(skill_dir, source_origin="local_custom", approved_by="alice")

    def test_snapshot_rejects_changed_reviewed_digest_and_isolated_copy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = _create_valid_skill(root)
            expected = compute_tree_sha256(source)
            store = root / "snapshots"
            store.mkdir(mode=0o700)
            snapshot = _VERIFIER.stage_skill_snapshot(source, store, expected)
            self.assertEqual(snapshot.name, expected)
            self.assertEqual(compute_tree_sha256(snapshot), expected)
            (source / "SKILL.md").write_text("changed", encoding="utf-8")
            self.assertEqual(compute_tree_sha256(snapshot), expected)
            with self.assertRaises(ValueError):
                _VERIFIER.stage_skill_snapshot(source, store, expected)
            self.assertEqual(compute_tree_sha256(snapshot), expected)
            _VERIFIER.verify_snapshot_digest(snapshot, expected)

    def test_snapshot_digest_mismatch_and_unexpected_link_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = _create_valid_skill(root)
            store = root / "snapshots"
            store.mkdir(mode=0o700)
            with self.assertRaises(ValueError):
                _VERIFIER.stage_skill_snapshot(source, store, "a" * 64)
            self.assertEqual(list(store.iterdir()), [])
            real = source / "notes.md"
            real.write_text("note", encoding="utf-8")
            import os
            os.link(real, source / "alias.md")
            with self.assertRaises(ValueError):
                compute_tree_sha256(source)

    def test_oms_mutation_cannot_receive_verified_digest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = _create_valid_skill(root, with_sig=True)
            cert = root / "cert.pem"
            cert.write_text("CERT", encoding="utf-8")
            def mutating_runner(cmd, **kwargs):
                (Path(cmd[3]) / "SKILL.md").write_text("changed", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")
            with self.assertRaises(ValueError):
                verify_skill_candidate(source, source_origin="nvidia_verified", approved_by="alice", cert_chain=cert, oms_runner=mutating_runner)

    def test_validate_registry_entry_negative_cases(self) -> None:
        with self.assertRaises(TypeError):
            validate_registry_entry(["not", "a", "dict"])

        valid = {
            "slug": "demo-skill",
            "version": "1.0.0",
            "license": "Apache-2.0",
            "source_origin": "nvidia_verified",
            "oms_verified": True,
            "sha256_tree": "a" * 64,
            "requires_network": False,
            "requires_human_approval": True,
            "approved_by": "alice",
            "promoted_at": "2026-12-28T00:00:00+00:00",
        }
        validate_registry_entry(valid)

        for patch in (
            {"oms_verified": False},
            {"requires_human_approval": False},
            {"sha256_tree": "not-a-sha"},
            {"extra_field": "unexpected"},
            {"approved_by": "ai"},
        ):
            bad = {**valid, **patch}
            with self.assertRaises(ValueError, msg=patch):
                validate_registry_entry(bad)

    def test_nvidia_verified_rejects_unsigned_executable_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cert = root / "nv-agent-root-cert.pem"
            cert.write_text("CERT\n", encoding="utf-8")

            def ok_runner(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

            # Opaque non-JSON signature cannot attest executable files.
            opaque_dir = _create_valid_skill(root, slug="opaque-exec", with_sig=True)
            (opaque_dir / "scripts").mkdir()
            (opaque_dir / "scripts" / "run.py").write_text("print('hi')\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "scripts/run.py"):
                verify_skill_candidate(
                    opaque_dir,
                    source_origin="nvidia_verified",
                    approved_by="alice",
                    actor="bob",
                    cert_chain=cert,
                    oms_runner=ok_runner,
                )

            # Valid DSSE bundle listing only SKILL.md must still reject unsigned helper script.
            partial_dir = _create_valid_skill(root, slug="partial-exec", with_sig=True)
            (partial_dir / "scripts").mkdir()
            (partial_dir / "scripts" / "unlisted.sh").write_text("echo nope\n", encoding="utf-8")
            _write_oms_bundle(partial_dir / "skill.oms.sig", subject_names=["SKILL.md"])
            with self.assertRaisesRegex(ValueError, "scripts/unlisted.sh"):
                verify_skill_candidate(
                    partial_dir,
                    source_origin="nvidia_verified",
                    approved_by="alice",
                    actor="bob",
                    cert_chain=cert,
                    oms_runner=ok_runner,
                )

    def test_nvidia_verified_accepts_signed_executable_in_oms_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cert = root / "nv-agent-root-cert.pem"
            cert.write_text("CERT\n", encoding="utf-8")

            def ok_runner(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

            skill_dir = _create_valid_skill(root, slug="signed-exec", with_sig=True)
            (skill_dir / "scripts").mkdir()
            (skill_dir / "scripts" / "helper.py").write_text("VALUE = 1\n", encoding="utf-8")
            (skill_dir / "scripts" / "check.sh").write_text("exit 0\n", encoding="utf-8")
            _write_oms_bundle(
                skill_dir / "skill.oms.sig",
                subject_names=["./scripts/helper.py"],
                resource_names=["scripts/check.sh"],
            )
            entry = verify_skill_candidate(
                skill_dir,
                source_origin="nvidia_verified",
                approved_by="alice",
                actor="bob",
                cert_chain=cert,
                oms_runner=ok_runner,
            )
            self.assertTrue(entry["oms_verified"])
            validate_registry_entry(entry)


if __name__ == "__main__":
    unittest.main()
