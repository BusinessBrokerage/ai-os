"""Fail-closed pre-boot contract tests: fixture paths only; no host mutation."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.validate import find_bash
from tools.ai_forge.layers import ProfileManager, render_containerfile

ROOT = Path(__file__).resolve().parents[3]
BASH = find_bash()

class PrebootGateTests(unittest.TestCase):
    def shell(self, script, args=(), cwd=ROOT):
        if not BASH or not Path(BASH).exists():
            self.fail("Bash is required for pre-boot verification")
        return subprocess.run([BASH, script, *args], cwd=cwd, capture_output=True, text=True, timeout=20, check=False)

    def test_syntax_and_dry_run(self):
        for name in ("os/scripts/ai-os-zram-check.sh", "os/scripts/ai-os-first-boot-check.sh", "os/scripts/ai-os-gpu-yield-test.sh", "os/greenboot/20-ai-os-health.sh"):
            r = subprocess.run([BASH, "-n", name], cwd=ROOT, capture_output=True, text=True, timeout=20, check=False)
            self.assertEqual(r.returncode, 0, (name, r.stderr))
            r = self.shell(name, ("--dry-run",))
            self.assertEqual(r.returncode, 0, (name, r.stderr))
            self.assertTrue(json.loads(r.stdout)["dry_run"])
            self.assertTrue(json.loads(r.stdout)["ok"])

    def test_zram_real_failure_and_success_with_fixture_values(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            src = (ROOT / "os/scripts/ai-os-zram-check.sh").read_text()
            for a,b in (("/sys/kernel/mm/lru_gen/enabled","mglru"),("/proc/sys/vm/swappiness","swappiness"),("/proc/sys/vm/page-cluster","page"),("/sys/block/zram0/comp_algorithm","algo")):
                src=src.replace(a,b)
            (p/"script.sh").write_bytes(src.encode())
            (p/"swappiness").write_text("180")
            (p/"page").write_text("0")
            for m,algo,expected in (("0x0007","lzo [zstd]",True),("0x0000","[zstd]",False),("0x0007","[lzo] zstd",False),("0x0007","zstd",False)):
                (p/"mglru").write_text(m)
                (p/"algo").write_text(algo)
                r=self.shell("script.sh",cwd=p)
                self.assertEqual(r.returncode,0 if expected else 1,(m,algo,r.stderr))
                self.assertEqual(json.loads(r.stdout)["ok"],expected)

    def test_greenboot_fixture_matrix(self):
        # Compose the two shipped checks without touching host services or routers.
        # A file stands in for the Unix socket, including on Windows.
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)
            src=(ROOT/"os/greenboot/20-ai-os-health.sh").read_text()
            src=src.replace("/run/ai-os/ai-osd.sock","./sock").replace("/usr/bin/ai-os-first-boot-check","./first").replace("/var/lib/ai-os/models","./models").replace('-S "$SOCKET_PATH"','-e "$SOCKET_PATH"')
            functions='sleep(){ :; }\ncurl(){ [[ "$*" == *-fsS* ]] && [[ -f ./router_ok ]]; }\njq(){ local receipt; receipt=$(cat); [[ "$receipt" == *\'"ok":true\'* && "$receipt" == *\'"dry_run":false\'* ]]; }\n'
            src=src.replace("set -euo pipefail\n","set -euo pipefail\n"+functions)
            (p/"gate.sh").write_bytes(src.encode())
            first_boot_check = (ROOT / "os/scripts/ai-os-first-boot-check.sh").read_text()
            first_boot_check = first_boot_check.replace("/usr/bin/ai-os-", "./ai-os-")
            first_boot_check = first_boot_check.replace("-S /run/ai-os/ai-osd.sock", "-e ./sock")
            (p / "first").write_bytes(first_boot_check.encode())
            (p / "first").chmod(0o755)
            for helper in ("ai-os-boot-verify", "ai-os-ebpf-check", "ai-os-zram-check"):
                fixture = p / helper
                fixture.write_bytes(b"#!/bin/bash\nexit 99\n")
                fixture.chmod(0o755)
            (p/"models").mkdir()
            (p/"sock").touch()
            r=self.shell("gate.sh",cwd=p)
            self.assertEqual(r.returncode,0,r.stderr)
            self.assertEqual(json.loads(r.stdout)["router_status"],"skipped_no_models")
            missing_helper = p / "ai-os-ebpf-check"
            missing_helper.rename(p / "held-helper")
            r = self.shell("gate.sh", cwd=p)
            self.assertEqual(r.returncode, 1)
            receipt = json.loads(r.stdout)
            self.assertFalse(receipt["first_boot_ok"])
            self.assertEqual(receipt["router_status"], "skipped_no_models")
            (p / "held-helper").rename(missing_helper)
            (p/"models"/"model.gguf").touch()
            r=self.shell("gate.sh",cwd=p)
            self.assertEqual(r.returncode,1)
            self.assertEqual(json.loads(r.stdout)["router_status"],"unhealthy")
            (p/"router_ok").touch()
            r=self.shell("gate.sh",cwd=p)
            self.assertEqual(r.returncode,0)
            (p/"sock").unlink()
            r=self.shell("gate.sh",cwd=p)
            self.assertEqual(r.returncode,1)
            self.assertFalse(json.loads(r.stdout)["socket_ok"])
            self.assertFalse(json.loads(r.stdout)["first_boot_ok"])

    def test_shader_baker_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)
            src=(ROOT/"os/scripts/ai-os-bake-shader.sh").read_text()
            src=src.replace("/usr/lib64/qt6/bin/qsb","./missing-qsb")
            src=src.replace("command -v qsb-qt6 || command -v qsb || true","[[ -x ./fake-qsb ]] && printf ./fake-qsb || true")
            (p/"bake.sh").write_bytes(src.encode())
            (p/"shader.frag").write_text("fixture")
            (p/"shader.qsb").write_text("prior output")
            r=self.shell("bake.sh",("shader.frag","shader.qsb"),cwd=p)
            self.assertNotEqual(r.returncode,0)
            (p/"fake-qsb").write_bytes(b"#!/bin/bash\nexit 0\n")
            (p/"fake-qsb").chmod(0o755)
            r=self.shell("bake.sh",("shader.frag","shader.qsb"),cwd=p)
            self.assertNotEqual(r.returncode,0)
            self.assertEqual((p/"shader.qsb").read_text(),"prior output")
            (p/"fake-qsb").write_bytes(b'#!/bin/bash\n[[ "$1" == "--glsl" && "$3" == "-o" ]] || exit 3\nprintf fixture > "$4"\n')
            r=self.shell("bake.sh",("shader.frag","shader.qsb"),cwd=p)
            self.assertEqual(r.returncode,0,r.stderr)
            self.assertEqual((p/"shader.qsb").read_text(),"fixture")

    def test_schema_requires_every_field(self):
        schema=json.loads((ROOT/"os/presets/goals.schema.json").read_text())
        self.assertEqual(schema["$schema"],"https://json-schema.org/draft/2020-12/schema")
        item=schema["$defs"]["goal"]
        for obj in (schema,item):
            self.assertFalse(obj["additionalProperties"])
            self.assertEqual(set(obj["required"]),set(obj["properties"]))
        self.assertEqual(item["properties"]["requires_human_approval"]["const"],True)
        self.assertEqual(item["properties"]["max_ram_mb"]["maximum"],13500)
        self.assertEqual(item["properties"]["max_ram_mb"]["minimum"],1)
        skill_schema = json.loads((ROOT / "os/presets/skill-manifest.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(skill_schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        skill_item = skill_schema["$defs"]["skill_entry"]
        for obj in (skill_schema, skill_item):
            self.assertFalse(obj["additionalProperties"])
            self.assertEqual(set(obj["required"]), set(obj["properties"]))
        self.assertEqual(skill_item["properties"]["requires_human_approval"]["const"], True)
        self.assertEqual(
            skill_item["allOf"][0],
            {
                "if": {"properties": {"source_origin": {"const": "nvidia_verified"}}},
                "then": {"properties": {"oms_verified": {"const": True}}},
            },
        )

    def test_image_wiring_parity(self):
        static=(ROOT/"os/Containerfile").read_text()
        generated=render_containerfile("default",ProfileManager(ROOT).load_layers("default"))
        for content in (static,generated):
            self.assertNotIn("--spirv",content)
            self.assertIn("os/scripts/ai-os-bake-shader.sh",content)
            self.assertIn("qt6-qtshadertools",content)
            self.assertIn("--features ai-osd/linux-baremetal",content)
            self.assertIn("-DGGML_STATIC=ON",content)
            self.assertIn("-DGGML_CUDA_NCCL=OFF",content)
            self.assertIn(
                '-DGGML_CUDA_FA_QUANTS="q4_0-q4_0;q8_0-q8_0;q8_0-q4_0;q8_0-q5_0;f16-f16;bf16-bf16"',
                content,
            )
            self.assertIn("FROM os-final AS verify",content)
            self.assertIn("for bin in llama-server llama-bench",content)
            self.assertIn("not found|libnccl",content)
            self.assertRegex(content,r"ARG LLAMA_CPP_REF=[0-9a-f]{40}")
            self.assertIn("rm -f /tmp/ai-os-llama-ldd", content)
            self.assertIn("sshd.service.d/10-ai-os-keyonly.conf", content)
            self.assertIn("/etc/ssh/sshd_config.d/99-ai-os-keyonly.conf", content)
            self.assertIn("ai-hw-probe-refresh.service", content)
            self.assertIn("ai-hw-probe-refresh.path", content)
            self.assertNotIn("/etc/greenboot/check/required.d/20-ai-os-health.sh", content)
            for token in ("dnf5 install -y greenboot", "systemctl enable greenboot-healthcheck.service", "os/greenboot/20-ai-os-health.sh", "os/prompts/boot-system-prompt.txt", "os/presets/goals.schema.json", "/var/lib/ai-os/skills/candidates 0750 root root", "d /run/ai-os 0755 root root"):
                self.assertIn(token,content)
        llama_cf = (ROOT / "os/Containerfile.llama").read_text(encoding="utf-8")
        self.assertIn(
            '-DGGML_CUDA_FA_QUANTS="q4_0-q4_0;q8_0-q8_0;q8_0-q4_0;q8_0-q5_0;f16-f16;bf16-bf16"',
            llama_cf,
        )
        self.assertIn("-DGGML_STATIC=ON", llama_cf)
        kargs = (ROOT / "os/bootc/20-ai-os-kargs.toml").read_text(encoding="utf-8")
        self.assertIn("lsm=lockdown,yama,landlock,integrity,selinux,bpf", kargs)
        airgap_svc = (ROOT / "os/systemd/ai-os-airgap.service").read_text(encoding="utf-8")
        self.assertIn("Wants=ai-core.slice", airgap_svc)
        self.assertIn("After=ai-core.slice", airgap_svc)
        self.assertIn("ai-cpu-router.service", airgap_svc)
        self.assertIn("ai-gpu-router.service", airgap_svc)
        self.assertIn("RuntimeDirectory=ai-os/airgap.state", airgap_svc)
        self.assertIn("RuntimeDirectoryPreserve=yes", airgap_svc)
        hw_svc = (ROOT / "os/systemd/ai-hw-probe.service").read_text(encoding="utf-8")
        self.assertNotIn("DefaultDependencies=no", hw_svc)
        self.assertIn("systemd-udev-settle.service", hw_svc)
        self.assertIn("RuntimeDirectoryPreserve=yes", hw_svc)
        slice_unit = (ROOT / "os/systemd/ai-core.slice").read_text(encoding="utf-8")
        self.assertNotIn("AllowedCPUs=", slice_unit)
        self.assertNotIn("CPUAccounting=", slice_unit)
        llama_wf = (ROOT / ".github/workflows/build-llama-artifact.yml").read_text(encoding="utf-8")
        self.assertIn("github.ref == 'refs/heads/main' || github.ref == 'refs/heads/master'", llama_wf)
        ci=(ROOT/".github/workflows/ci-bootc.yml").read_text()
        self.assertIn("target: verify", ci)
        self.assertIn("target: os-final", ci)
        self.assertIn("candidate-$GITHUB_REF_NAME", ci)
        self.assertIn("promote-stable:", ci)
        self.assertIn("environment: production", ci)
        self.assertIn("scripts/verify_production_approval.py", ci)
        self.assertIn("group: promote-stable", ci)
        self.assertIn("Prior :stable digest", ci)
        self.assertIn("Promotion Recovery Record", ci)
        self.assertIn("MANIFEST_UNKNOWN", ci)
        self.assertIn("/manifests/stable", ci)
        self.assertIn("--prefer-index=false", ci)
        self.assertIn('--certificate-identity "$cert_identity"', ci)
        self.assertNotIn("type=gha,mode=max", ci)
        # Verify production approval parser against positive and negative GitHub API fixtures.
        from scripts.verify_production_approval import (
            PRODUCTION_ENVIRONMENT,
            _github_api_get,
            verify_approval_records,
        )

        self.assertEqual(PRODUCTION_ENVIRONMENT, "production")
        verifier_src = (ROOT / "scripts/verify_production_approval.py").read_text(encoding="utf-8")
        self.assertNotIn("APPROVAL_ENVIRONMENT", verifier_src)

        with self.assertRaises(SystemExit):
            _github_api_get("https://evil.example/x", "tok")

        env_ok = {
            "id": 42,
            "name": "production",
            "protection_rules": [
                {
                    "type": "required_reviewers",
                    "prevent_self_review": True,
                    "reviewers": [{"type": "User", "reviewer": {"login": "alice"}}],
                }
            ],
        }
        approvals_ok = [
            {
                "environments": [{"id": 42, "name": "production"}],
                "state": "approved",
                "user": {"login": "alice", "type": "User"},
            }
        ]
        self.assertEqual(verify_approval_records(env_ok, approvals_ok, "bob"), ["alice"])
        # Wrong env id, singular environment, self-review, bot approver, missing prevent_self_review,
        # contradictory approved+rejected history, malformed login, and bool/float env ID must fail closed.
        bad_cases = [
            (env_ok, [{"environments": [{"id": 99, "name": "production"}], "state": "approved", "user": {"login": "alice", "type": "User"}}], "bob"),
            (env_ok, [{"environment": {"id": 42, "name": "production"}, "state": "approved", "user": {"login": "alice", "type": "User"}}], "bob"),
            (env_ok, approvals_ok, "alice"),
            (env_ok, [{"environments": [{"id": 42, "name": "production"}], "state": "approved", "user": {"login": "alice-bot", "type": "Bot"}}], "bob"),
            (env_ok, [{"environments": [{"id": 42, "name": "production"}], "state": "approved", "user": {"login": "auto", "type": "User"}}], "bob"),
            (env_ok, [{"environments": [{"id": 42, "name": "production"}], "state": "approved", "user": {"login": 123, "type": "User"}}], "bob"),
            (env_ok, [{"environments": [{"id": 42, "name": "production"}], "state": "approved", "user": {"login": "bad login!", "type": "User"}}], "bob"),
            (env_ok, [{"environments": [{"id": 42, "name": "production"}], "state": "approved", "user": {"login": " alice ", "type": "User"}}], "bob"),
            (env_ok, [{"environments": [{"id": 42, "name": "production"}], "state": "approved", "user": {"login": "alice-", "type": "User"}}], "bob"),
            (env_ok, [{"environments": [{"id": 42, "name": "production"}], "state": "approved", "user": {"login": "a--b", "type": "User"}}], "bob"),
            (env_ok, [{"environments": [{"id": 42.0, "name": "production"}], "state": "approved", "user": {"login": "alice", "type": "User"}}], "bob"),
            (env_ok, [{"environments": [{"id": True, "name": "production"}], "state": "approved", "user": {"login": "alice", "type": "User"}}], "bob"),
            (env_ok, approvals_ok + [{"environments": [{"id": 42, "name": "production"}], "state": "rejected", "user": {"login": "carol", "type": "User"}}], "bob"),
            ({**env_ok, "protection_rules": [{"type": "required_reviewers", "prevent_self_review": False, "reviewers": [{"login": "alice"}]}]}, approvals_ok, "bob"),
            (env_ok, [], "bob"),
        ]
        for env_fixture, app_fixture, actor in bad_cases:
            with self.assertRaises(ValueError):
                verify_approval_records(env_fixture, app_fixture, actor)
        # Prior or missing run_attempt provenance must fail closed.
        with self.assertRaises(ValueError):
            verify_approval_records(
                env_ok,
                [{**approvals_ok[0], "run_attempt": 1}],
                "bob",
                expected_run_attempt=2,
            )
        with self.assertRaises(ValueError):
            verify_approval_records(
                env_ok,
                approvals_ok,
                "bob",
                expected_run_attempt=2,
                run_info={"run_attempt": 2},
            )
        with self.assertRaises(ValueError):
            verify_approval_records(
                env_ok,
                approvals_ok,
                "bob",
                expected_run_attempt=1,
            )
        self.assertEqual(
            verify_approval_records(
                env_ok,
                approvals_ok,
                "bob",
                expected_run_attempt=1,
                run_info={"run_attempt": 1},
            ),
            ["alice"],
        )
        self.assertEqual(
            verify_approval_records(
                env_ok,
                [{**approvals_ok[0], "run_attempt": 2}],
                "bob",
                expected_run_attempt=2,
                run_info={"run_attempt": 2},
            ),
            ["alice"],
        )
        gpu_svc = (ROOT / "os/systemd/ai-gpu-router.service").read_text(encoding="utf-8")
        self.assertIn("ExecCondition=/usr/bin/test -f /run/ai-os/gpu_router.enabled", gpu_svc)
        cpu_svc = (ROOT / "os/systemd/ai-cpu-router.service").read_text(encoding="utf-8")
        self.assertIn("ExecCondition=/usr/bin/test -f /run/ai-os/cpu_router.enabled", cpu_svc)
        path_unit = (ROOT / "os/systemd/ai-hw-probe-refresh.path").read_text(encoding="utf-8")
        self.assertIn("PathExists=/run/ai-os/hw_probe.pending", path_unit)
        self.assertIn("PathExists=/run/ai-os/hw_probe.inflight", path_unit)
        first_boot = (ROOT / "os/scripts/ai-os-first-boot.sh").read_text(encoding="utf-8")
        self.assertNotIn('> "$RUN_DIR/gpu_router.enabled"', first_boot)
        self.assertNotIn('> "$RUN_DIR/cpu_router.enabled"', first_boot)
        udev_rules = (ROOT / "os/udev/99-ai-os-hardware.rules").read_text(encoding="utf-8")
        self.assertIn("/usr/bin/ai-hw-probe --trigger-refresh", udev_rules)
        iso_wf = (ROOT / ".github/workflows/build-iso.yml").read_text(encoding="utf-8")
        self.assertNotIn('password = "ai-os"', iso_wf)
        self.assertFalse((ROOT / ".github/workflows/ci-candidate.yml").exists())
        smoke = (ROOT / "scripts/smoke-linux.sh").read_text(encoding="utf-8")
        self.assertIn("scripts/smoke-linux.sh",ci)
        self.assertIn("systemctl is-enabled greenboot-healthcheck.service",smoke)
        self.assertIn("ai-os-zram-check --dry-run",smoke)
        self.assertIn("systemctl is-enabled ai-os-first-boot.service", smoke)
        self.assertIn("test -s /usr/share/ai-os/hud/shaders/morphogenic_membrane.frag.qsb", smoke)
        self.assertIn("cli.probe_hardware()", smoke)
        self.assertIn("install -d -m 0700 /tmp/probe-fixture", smoke)
        self.assertIn("chmod 0700 /tmp/probe-fixture", smoke)
