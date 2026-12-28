import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3]))

from ai_forge.layers import (
    LayerSpec,
    ProfileManager,
    render_containerfile,
    validate_layers,
)


class TestLayers(unittest.TestCase):
    def test_default_manifest_valid_and_renders_containerfile(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[3]
        pm = ProfileManager(repo_root)
        layers = pm.load_layers("default")
        self.assertGreaterEqual(len(layers), 8)
        findings = validate_layers(layers)
        self.assertEqual([f for f in findings if f["severity"] == "error"], [])
        self.assertEqual([f for f in findings if f["severity"] == "warning"], [])

        cf = render_containerfile("default", layers)
        self.assertIn("FROM ghcr.io/ublue-os/bazzite-nvidia-open:stable AS os-final", cf)
        self.assertIn("FROM docker.io/library/rust:1.100.1-slim-trixie AS rust-builder", cf)
        self.assertIn("FROM os-final AS verify", cf)
        self.assertIn("/var/lib/ai-os/models", cf)
        self.assertIn("cargo build --release --workspace --locked", cf)
        self.assertIn("strip target/release/ai-osd", cf)
        self.assertIn("--depth 1", cf)
        self.assertIn("-DGGML_NATIVE=OFF", cf)
        self.assertIn("-DGGML_AVX2=ON", cf)
        self.assertIn("-DGGML_FMA=ON", cf)
        self.assertIn("-DGGML_F16C=ON", cf)
        self.assertIn(
            '-DGGML_CUDA_FA_QUANTS="q4_0-q4_0;q8_0-q8_0;q8_0-q4_0;q8_0-q5_0;f16-f16;bf16-bf16"',
            cf,
        )
        self.assertNotIn("-DGGML_AVX512=ON", cf)
        self.assertIn("/var/lib/ai-os/projects", cf)
        self.assertIn("d /var/lib/ai-os/security 0700 root root -", cf)
        self.assertIn("ai-os-sigstore.yaml", cf)
        self.assertIn("strip /llama.cpp/build/bin/llama-server", cf)
        self.assertIn("RUN bootc container lint", cf)

    def test_llamacpp_ref_rejects_mutable_tag(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[3]
        layers = ProfileManager(repo_root).load_layers("default")
        with tempfile.TemporaryDirectory() as td:
            pm = ProfileManager(pathlib.Path(td))
            pm.save_layers("default", layers)
            before = next(x.ref for x in layers if x.id == "inference-llamacpp")
            with self.assertRaises(ValueError):
                pm.update_ref("default", "inference-llamacpp", "v1.2.0")
            self.assertEqual(next(x.ref for x in pm.load_layers("default") if x.id == "inference-llamacpp"), before)

    def test_enabling_lab_gpu_ext_emits_warning_and_custom_profile_copies(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[3]
        real_pm = ProfileManager(repo_root)
        base_layers = real_pm.load_layers("default")

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            pm = ProfileManager(root)
            pm.save_layers("default", base_layers)
            pm.create_profile("gaming-lab", "default")
            self.assertIn("gaming-lab", pm.list_profiles())

            pm.toggle_layer("gaming-lab", "lab-gpu-ext", True)
            updated = pm.load_layers("gaming-lab")
            warnings = validate_layers(updated)
            self.assertTrue(any(w["layer_id"] == "lab-gpu-ext" for w in warnings))

            pm.add_layer(
                "gaming-lab",
                LayerSpec(
                    id="custom-cli",
                    name="Custom CLI",
                    category="custom_repo",
                    repo_url="https://github.com/example/custom-cli.git",
                    ref="v1.0.0",
                ),
            )
            self.assertTrue(any(l.id == "custom-cli" for l in pm.load_layers("gaming-lab")))

    def test_containerfile_copy_sources_exist_and_scripts_are_unix_lf(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[3]
        containerfile = repo_root / "os" / "Containerfile"
        self.assertTrue(containerfile.exists())

        from scripts.validate import check_containerfile

        check_containerfile(containerfile)

        for pattern in (
            "os/bootc/*.toml",
            "crates/ai-osd-core/bpf/*.c",
            "os/scripts/*.sh",
            "os/nftables/*.nft",
            "os/lora/*.json",
            "hud/*.sh",
            "hud/*.py",
            "hud/*.qml",
            "hud/shaders/*.frag",
            "os/sysctl/*.conf",
            "os/systemd/*.conf",
            "os/presets/*.json",
            "os/systemd/*.service",
            "os/systemd/*.timer",
            "sdk/c/*.h",
        ):
            files = sorted(repo_root.glob(pattern))
            self.assertTrue(files, f"expected files matching {pattern}")
            for f in files:
                content = f.read_bytes()
                self.assertNotIn(b"\r\n", content, f"CRLF found in {f.name}")
                self.assertNotIn(b"\r", content, f"CR found in {f.name}")

        pm = ProfileManager(repo_root)
        cf = render_containerfile("default", pm.load_layers("default"))
        for needle in (
            "ai-os-thermal-guard",
            "ai-osd-pilot",
            "20-ai-os-kargs.toml",
            "+C",
            "/var/lib/ai-os/snapshots",
            "ai-os-thermal-guard.timer",
            "ai-os-airgap.service",
            "ai-os-boot-verify",
            "ai-os-ebpf-check",
            "ai-os-lora-swap",
            "ai-os-kv-slot",
            "lora-adapters.manifest.json",
            "/var/lib/ai-os/loras",
            "ai-os-status",
            "ai-os-taint-badge",
            "ai-os-ghostpill",
            "ai-os-ghostpill-action",
            "ai-os-voice-ctl",
            "ai-os-zram-check",
            "ai-os-gpu-yield-test",
            "ai-os-first-boot-check",
            "MorphogenicShell.qml",
            "morphogenic_membrane.frag",
            "cpu-cocktails.json",
            "99-ai-os-vm.conf",
            "99-ai-os-zram.conf",
            "ai-os-checkpoint",
            "ai-os-airgap.nft",
            "90-ai-os-voice-duck.conf",
            "kv-cache",
        ):
            self.assertIn(needle, cf)

        dnf_start = cf.index("dnf5 install -y --skip-unavailable")
        dnf_end = cf.index("rm -rf /tmp/*", dnf_start)
        dnf_block = cf[dnf_start:dnf_end]
        self.assertNotIn("hyprland", dnf_block)

    def test_first_boot_llama_artifact_and_iso_hardening(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[3]

        llama_cf = (repo_root / "os" / "Containerfile.llama").read_text(encoding="utf-8")
        self.assertIn("-DGGML_AVX2=ON", llama_cf)
        self.assertIn("-DGGML_FMA=ON", llama_cf)
        self.assertIn("-DGGML_F16C=ON", llama_cf)
        self.assertIn(
            '-DGGML_CUDA_FA_QUANTS="q4_0-q4_0;q8_0-q8_0;q8_0-q4_0;q8_0-q5_0;f16-f16;bf16-bf16"',
            llama_cf,
        )
        self.assertNotIn("-DGGML_AVX512=ON", llama_cf)

        first_boot = (repo_root / "os" / "scripts" / "ai-os-first-boot.sh").read_text(encoding="utf-8")
        self.assertNotIn("vram_cap_mb_internal", first_boot)
        self.assertNotIn('"created_at": "$(date', first_boot)
        self.assertIn('SECURITY_DIR="/var/lib/ai-os/security"', first_boot)
        self.assertIn('create_dir 0700 "$SECURITY_DIR"', first_boot)
        self.assertIn("create_dir 0700", first_boot)
        self.assertIn("create_dir 0750", first_boot)
        self.assertIn('"bar1_total_mb": null', first_boot)
        self.assertIn('"bar1_warning": false', first_boot)

        first_boot_unit = (repo_root / "os" / "systemd" / "ai-os-first-boot.service").read_text(encoding="utf-8")
        self.assertIn("systemd-tmpfiles-setup.service", first_boot_unit)
        self.assertIn("StateDirectory=ai-os", first_boot_unit)
        self.assertIn("RuntimeDirectoryPreserve=yes", first_boot_unit)

        build_iso = (repo_root / ".github" / "workflows" / "build-iso.yml").read_text(encoding="utf-8")
        self.assertIn("- qcow2", build_iso)
        self.assertIn("- raw", build_iso)
        self.assertNotIn("- iso", build_iso)
        self.assertIn("mkdir -p output/image", build_iso)
        self.assertIn("output/qcow2/disk.qcow2", build_iso)
        self.assertIn("/etc/ai-os/ssh-enabled", build_iso)
        self.assertIn("/etc/sudoers.d/ai-os-wheel", build_iso)
        self.assertNotIn('password = "ai-os"', build_iso)


if __name__ == "__main__":
    unittest.main()
