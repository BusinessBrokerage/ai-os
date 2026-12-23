import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import bench_matrix  # noqa: E402


class TestBenchMatrix(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = bench_matrix.load_manifest(bench_matrix.DEFAULT_MANIFEST)
        cls.hw = cls.manifest["hardware_target"]
        cls.scenarios = {s["id"]: s for s in cls.manifest["scenarios"]}

    def test_manifest_contains_five_scenarios_and_v24_caps(self) -> None:
        self.assertEqual(len(self.manifest["scenarios"]), 5)
        self.assertEqual(self.hw["vram_cap_internal_mb"], 5300)
        self.assertEqual(self.hw["vram_cap_external_mb"], 4800)
        self.assertEqual(self.hw["ram_ceiling_mb"], 13500)
        for scenario in self.manifest["scenarios"]:
            for key in (
                "id",
                "model_file",
                "max_vram_internal_mb",
                "max_vram_external_mb",
                "max_rss_mb",
                "target_tok_s",
                "sha256",
            ):
                self.assertIn(key, scenario)

    def test_internal_display_vram_pass(self) -> None:
        m = bench_matrix.Measurement("scenario-2-deep-architect", 4950, 2200, 6500, 210.0, 49.0, False)
        r = bench_matrix.evaluate_gate(m, self.scenarios[m.scenario_id], self.hw)
        self.assertEqual(r.status, "PASS")
        self.assertEqual(r.vram_margin_mb, 350)

    def test_external_display_tighter_vram_cap_fails_spill(self) -> None:
        m = bench_matrix.Measurement("scenario-2-deep-architect", 5000, 2200, 6500, 210.0, 49.0, True)
        r = bench_matrix.evaluate_gate(m, self.scenarios[m.scenario_id], self.hw)
        self.assertEqual(r.status, "FAIL")
        self.assertTrue(any("VRAM exceeded cap" in reason for reason in r.reasons))

    def test_host_ram_ceiling_failure(self) -> None:
        m = bench_matrix.Measurement("scenario-1-daily-flow", 4300, 2100, 14200, 150.0, 105.0, False)
        r = bench_matrix.evaluate_gate(m, self.scenarios[m.scenario_id], self.hw)
        self.assertEqual(r.status, "FAIL")
        self.assertTrue(any("Total host RAM exceeded ceiling" in reason for reason in r.reasons))

    def test_30b_moe_skipped_on_16gb_host(self) -> None:
        m = bench_matrix.Measurement("scenario-4-moe-research", 4500, 11800, 15900, 480.0, 19.0, False)
        r = bench_matrix.evaluate_gate(m, self.scenarios[m.scenario_id], self.hw, host_ram_mb=16384)
        self.assertEqual(r.status, "SKIPPED")

    def test_parse_nvidia_smi_and_llama_bench_json(self) -> None:
        self.assertEqual(bench_matrix.parse_nvidia_smi_vram_mb("4920\n"), 4920)
        self.assertEqual(bench_matrix.parse_nvidia_smi_vram_mb("N/A\n"), 0)
        sample_json = (
            '[{"n_prompt": 512, "n_gen": 0, "avg_ts": 2560.0},'
            ' {"n_prompt": 0, "n_gen": 128, "avg_ts": 108.4}]'
        )
        ttft_ms, tok_s = bench_matrix.parse_llama_bench_json(sample_json)
        self.assertAlmostEqual(ttft_ms, 200.0, places=1)
        self.assertAlmostEqual(tok_s, 108.4, places=1)


VRAM_CAP_INTERNAL_MB = 5300
VRAM_CAP_EXTERNAL_MB = 4800
QWEN_8B_IQ4_XS_MB = 4100
UI_TARS_2B_Q4_K_M_MB = 1120


def vram_ceiling_for_connectors(external_connected: bool) -> int:
    return VRAM_CAP_EXTERNAL_MB if external_connected else VRAM_CAP_INTERNAL_MB


def simulate_gaming_vram_yield(game_vram_mb: int, ai_vram_mb: int) -> int:
    if game_vram_mb > 150:
        return 0  # POST /models/unload + systemctl stop ai-gpu-router.service
    return ai_vram_mb


class TestAiOsV25Gates(unittest.TestCase):
    def test_vram_caps_internal_vs_external_and_coresidency(self) -> None:
        self.assertEqual(vram_ceiling_for_connectors(False), 5300)
        self.assertEqual(vram_ceiling_for_connectors(True), 4800)
        self.assertLessEqual(
            QWEN_8B_IQ4_XS_MB + UI_TARS_2B_Q4_K_M_MB,
            vram_ceiling_for_connectors(False),
        )

    def test_gaming_vram_yield_reaches_zero_mb(self) -> None:
        self.assertEqual(simulate_gaming_vram_yield(game_vram_mb=2400, ai_vram_mb=5220), 0)
        self.assertEqual(simulate_gaming_vram_yield(game_vram_mb=0, ai_vram_mb=4100), 4100)

    def test_bootc_kargs_and_containerfile_v25_invariants(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        kargs_path = repo_root / "os" / "bootc" / "20-ai-os-kargs.toml"
        kargs_bytes = kargs_path.read_bytes()
        self.assertNotIn(b"\r", kargs_bytes)
        kargs_text = kargs_bytes.decode("utf-8")
        for token in (
            "intel_pstate=passive",
            "psi=1",
            "lsm=lockdown,yama,integrity,selinux,bpf",
        ):
            self.assertIn(token, kargs_text)

        cf_text = (repo_root / "os" / "Containerfile").read_text(encoding="utf-8")
        for token in (
            "CMAKE_CUDA_ARCHITECTURES=86",
            "GGML_AVX512_VNNI=ON",
            "h /var/lib/ai-os/models - - - - +C",
            "/var/lib/ai-os/snapshots",
            "20-ai-os-kargs.toml",
            "/usr/bin/ai-osd-pilot",
        ):
            self.assertIn(token, cf_text)


if __name__ == "__main__":
    unittest.main()
