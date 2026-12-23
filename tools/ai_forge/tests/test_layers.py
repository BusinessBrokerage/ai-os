import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from ai_forge.layers import (  # noqa: E402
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
        self.assertIn("FROM ghcr.io/ublue-os/bazzite-nvidia-open:stable", cf)
        self.assertIn("/var/lib/ai-os/models", cf)
        self.assertIn("cargo build --release --workspace --locked", cf)
        self.assertIn("strip target/release/ai-osd", cf)
        self.assertIn("--depth 1", cf)
        self.assertIn("-DGGML_NATIVE=OFF", cf)
        self.assertIn("strip /llama.cpp/build/bin/llama-server", cf)
        self.assertIn("RUN bootc container lint", cf)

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


if __name__ == "__main__":
    unittest.main()
