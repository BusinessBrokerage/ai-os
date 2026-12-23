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


if __name__ == "__main__":
    unittest.main()
