import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import bench_matrix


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
        provenance = bench_matrix.Provenance(
            model_sha256="abc123",
            model_filename="Qwen3.5-9B-UD-IQ3_XXS.gguf",
            command_line=["llama-bench", "-m", "model.gguf", "-p", "512"],
            scenario_id="scenario-2-deep-architect",
            kernel_version="5.15.0",
            driver_version="535.86.05",
            bazzite_release="41",
            host_identifier="abc123def4",
            external_monitor=False,
        )
        m = bench_matrix.Measurement(
            scenario_id="scenario-2-deep-architect",
            peak_vram_mb=4950,
            peak_rss_mb=2200,
            peak_host_ram_mb=6500,
            peak_temp_c=None,
            peak_power_w=None,
            sampling_interval_ms=1000,
            sample_count=60,
            ttft_ms=210.0,
            decode_tok_s=49.0,
            external_monitor=False,
            provenance=provenance,
        )
        r = bench_matrix.evaluate_gate(m, self.scenarios[m.scenario_id], self.hw)
        self.assertEqual(r.status, "PASS")
        self.assertEqual(r.vram_margin_mb, 350)

    def test_external_display_tighter_vram_cap_fails_spill(self) -> None:
        provenance = bench_matrix.Provenance(
            model_sha256="abc123",
            model_filename="Qwen3.5-9B-UD-IQ3_XXS.gguf",
            command_line=["llama-bench", "-m", "model.gguf", "-p", "512"],
            scenario_id="scenario-2-deep-architect",
            kernel_version="5.15.0",
            driver_version="535.86.05",
            bazzite_release="41",
            host_identifier="abc123def4",
            external_monitor=True,
        )
        m = bench_matrix.Measurement(
            scenario_id="scenario-2-deep-architect",
            peak_vram_mb=5000,
            peak_rss_mb=2200,
            peak_host_ram_mb=6500,
            peak_temp_c=None,
            peak_power_w=None,
            sampling_interval_ms=1000,
            sample_count=60,
            ttft_ms=210.0,
            decode_tok_s=49.0,
            external_monitor=True,
            provenance=provenance,
        )
        r = bench_matrix.evaluate_gate(m, self.scenarios[m.scenario_id], self.hw)
        self.assertEqual(r.status, "FAIL")
        self.assertTrue(any("VRAM exceeded cap" in reason for reason in r.reasons))

    def test_host_ram_ceiling_failure(self) -> None:
        provenance = bench_matrix.Provenance(
            model_sha256="abc123",
            model_filename="Qwen3.5-4B-Q4_K_M.gguf",
            command_line=["llama-bench", "-m", "model.gguf", "-p", "512"],
            scenario_id="scenario-1-daily-flow",
            kernel_version="5.15.0",
            driver_version="535.86.05",
            bazzite_release="41",
            host_identifier="abc123def4",
            external_monitor=False,
        )
        m = bench_matrix.Measurement(
            scenario_id="scenario-1-daily-flow",
            peak_vram_mb=4300,
            peak_rss_mb=2100,
            peak_host_ram_mb=14200,
            peak_temp_c=None,
            peak_power_w=None,
            sampling_interval_ms=1000,
            sample_count=60,
            ttft_ms=150.0,
            decode_tok_s=105.0,
            external_monitor=False,
            provenance=provenance,
        )
        r = bench_matrix.evaluate_gate(m, self.scenarios[m.scenario_id], self.hw)
        self.assertEqual(r.status, "FAIL")
        self.assertTrue(any("Total host RAM exceeded ceiling" in reason for reason in r.reasons))

    def test_30b_moe_skipped_on_16gb_host(self) -> None:
        provenance = bench_matrix.Provenance(
            model_sha256="abc123",
            model_filename="Qwen3-Coder-30B-A3B-Instruct-UD-IQ3_XXS.gguf",
            command_line=["llama-bench", "-m", "model.gguf", "-p", "512"],
            scenario_id="scenario-4-moe-research",
            kernel_version="5.15.0",
            driver_version="535.86.05",
            bazzite_release="41",
            host_identifier="abc123def4",
            external_monitor=False,
        )
        m = bench_matrix.Measurement(
            scenario_id="scenario-4-moe-research",
            peak_vram_mb=4500,
            peak_rss_mb=11800,
            peak_host_ram_mb=15900,
            peak_temp_c=None,
            peak_power_w=None,
            sampling_interval_ms=1000,
            sample_count=240,
            ttft_ms=480.0,
            decode_tok_s=19.0,
            external_monitor=False,
            provenance=provenance,
        )
        r = bench_matrix.evaluate_gate(m, self.scenarios[m.scenario_id], self.hw, host_ram_mb=16384)
        self.assertEqual(r.status, "SKIPPED")

    def test_parse_nvidia_smi_and_llama_bench_json(self) -> None:
        self.assertEqual(bench_matrix.parse_nvidia_smi_vram_mb("4920\n"), 4920)
        with self.assertRaises(bench_matrix.MeasurementError):
            bench_matrix.parse_nvidia_smi_vram_mb("N/A\n")
        with self.assertRaises(bench_matrix.MeasurementError):
            bench_matrix.parse_nvidia_smi_vram_mb("")
        sample_json = (
            '[{"n_prompt": 512, "n_gen": 0, "avg_ts": 2560.0},'
            '{"n_prompt": 0, "n_gen": 128, "avg_ts": 108.4}]'
        )
        ttft_ms, tok_s = bench_matrix.parse_llama_bench_json(sample_json)
        self.assertIsNone(ttft_ms)
        self.assertAlmostEqual(tok_s, 108.4, places=1)

    def test_process_rss_requires_vmrss(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "42").mkdir()
            status = root / "42/status"
            status.write_text("VmRSS:\t3072 kB\n")
            self.assertEqual(bench_matrix.process_rss_mb(42, root), 3)
            status.write_text("VmSize:\t4096 kB\n")
            with self.assertRaises(bench_matrix.MeasurementError):
                bench_matrix.process_rss_mb(42, root)

    def test_first_content_ignores_empty_events(self):
        with patch.object(bench_matrix.http.client, "HTTPConnection") as conn, \
                patch.object(bench_matrix.time, "monotonic", side_effect=[1.0, 1.125]):
            response = conn.return_value.getresponse.return_value
            response.status = 200
            response.__iter__.return_value = [
                b": ping", b'data: {"content":""}', b'data: {"content":"x"}',
                b'data: {"stop":true,"timings":{"predicted_per_second":75}}',
            ]
            self.assertEqual(bench_matrix.stream_completion(8080, "daily-flow"), (125, 75))

    def test_router_only_unloads_its_own_cold_model(self):
        cold = {"data": [{"id": "daily-flow", "status": {"value": "unloaded"}}]}
        warm = {"data": [{"id": "daily-flow", "status": {"value": "loaded"}}]}
        with patch.object(bench_matrix, "router_request") as call, \
                patch.object(bench_matrix, "sample_all") as sample, \
                patch.object(bench_matrix, "stream_completion", return_value=(120, 45)):
            call.side_effect = [cold, None, warm, None, warm]
            result = bench_matrix.sample_router(8080, "daily-flow", 77)
            self.assertIsNotNone(result[3])
            self.assertEqual(call.call_args.args[1], "/models/unload")
            sample.assert_called_with(77)
            self.assertIsNone(bench_matrix.sample_router(8080, "daily-flow", 77)[3])
            self.assertEqual(call.call_count, 5)

    def test_router_load_timeout_still_unloads_requested_model(self):
        cold = {"data": [{"id": "daily-flow", "status": {"value": "unloaded"}}]}
        with patch.object(bench_matrix, "router_request", side_effect=[cold, None, cold, None]) as request, \
                patch.object(bench_matrix.time, "monotonic", side_effect=[0, 0, 0, 121]):
            with self.assertRaisesRegex(bench_matrix.MeasurementError, "did not become ready"):
                bench_matrix.sample_router(8080, "daily-flow", 77)
            request.assert_called_with(8080, "/models/unload", "daily-flow")

    def test_parse_llama_bench_json_invalid(self) -> None:
        with self.assertRaises(bench_matrix.MeasurementError):
            bench_matrix.parse_llama_bench_json("not json")
        with self.assertRaises(bench_matrix.MeasurementError):
            bench_matrix.parse_llama_bench_json("[]")
        with self.assertRaises(bench_matrix.MeasurementError):
            bench_matrix.parse_llama_bench_json('{"not": "a list"}')

    def test_sample_host_ram_mb(self) -> None:
        # /proc/meminfo may not exist on non-Linux systems
        try:
            val = bench_matrix.sample_host_ram_mb()
            self.assertIsInstance(val, int)
            self.assertGreater(val, 0)
        except bench_matrix.MeasurementError:
            # /proc/meminfo not available (e.g., Windows)
            pass

    def test_sample_temp_c_returns_float_or_raises(self) -> None:
        # nvidia-smi may or may not be available
        try:
            result = bench_matrix.sample_temp_c()
            self.assertIsInstance(result, float)
        except bench_matrix.MeasurementError:
            # nvidia-smi not available on this machine
            pass

    def test_sample_power_w_returns_float_or_raises(self) -> None:
        # nvidia-smi may or may not be available
        try:
            result = bench_matrix.sample_power_w()
            self.assertIsInstance(result, float)
        except bench_matrix.MeasurementError:
            # nvidia-smi not available on this machine
            pass

    def test_sample_during_inference_missing_binary(self) -> None:
        with self.assertRaises(bench_matrix.MeasurementError):
            bench_matrix.sample_during_inference(["nonexistent-binary-xyz", "-p", "512"])

    def test_sample_model_sha256_missing_file(self) -> None:
        with self.assertRaises(FileNotFoundError):
            bench_matrix.sample_model_sha256(pathlib.Path("/nonexistent/model.gguf"))

    def test_sample_all_without_nvidia_smi(self) -> None:
        # sample_all calls sample_vram_mb which requires nvidia-smi
        # On systems without nvidia-smi this should raise MeasurementError
        try:
            bench_matrix.sample_all()
        except bench_matrix.MeasurementError:
            pass  # Expected when nvidia-smi is not available
        else:
            # If nvidia-smi IS available, it should return a valid sample
            result = bench_matrix.sample_all()
            self.assertIsInstance(result.vram_mb, int)
            self.assertGreaterEqual(result.vram_mb, 0)

    def test_sample_vram_mb_missing_nvidia_smi(self) -> None:
        # Mock nvidia-smi to return unparseable output
        original = bench_matrix.subprocess.run
        def mock_run(*args, **kwargs):
            class FakeResult:
                returncode = 1
                stdout = ""
                stderr = "nvidia-smi: command not found"
            return FakeResult()
        bench_matrix.subprocess.run = mock_run
        try:
            with self.assertRaises(bench_matrix.MeasurementError):
                bench_matrix.sample_vram_mb()
        finally:
            bench_matrix.subprocess.run = original



class TestBootcAndContainerfile(unittest.TestCase):
    def test_bootc_kargs_and_containerfile_v25_invariants(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        kargs_path = repo_root / "os" / "bootc" / "20-ai-os-kargs.toml"
        kargs_bytes = kargs_path.read_bytes()
        self.assertNotIn(b"\r", kargs_bytes)
        kargs_text = kargs_path.read_text(encoding="utf-8")
        for token in (
            "intel_pstate=passive",
            "psi=1",
            "lsm=lockdown,yama,landlock,integrity,selinux,bpf",
        ):
            self.assertIn(token, kargs_text)

        cf_text = (repo_root / "os" / "Containerfile").read_text(encoding="utf-8")
        for token in (
            "CMAKE_CUDA_ARCHITECTURES=86",
            "GGML_AVX2=ON",
            "GGML_FMA=ON",
            "GGML_F16C=ON",
            'GGML_CUDA_FA_QUANTS="q4_0-q4_0;q8_0-q8_0;q8_0-q4_0;q8_0-q5_0;f16-f16;bf16-bf16"',
            "h /var/lib/ai-os/models - - - - +C",
            "/var/lib/ai-os/snapshots",
            "20-ai-os-kargs.toml",
            "/usr/bin/ai-osd-pilot",
        ):
            self.assertIn(token, cf_text)

    def test_preset_preamble_external_variant_and_sha_pin_gate(self) -> None:
        manifest = json.loads(
            (pathlib.Path(__file__).resolve().parent / "models.manifest.json").read_text(encoding="utf-8")
        )
        matches = [
            s
            for s in manifest["scenarios"]
            if s["id"] == "scenario-2-deep-architect"
        ]
        self.assertEqual(len(matches), 1)
        deep = matches[0]
        ext_6g = bench_matrix.resolve_scenario_variant(deep, external_monitor=True, total_vram_mb=6144)
        self.assertEqual(ext_6g["model_file"], "Qwen3.5-4B-Q4_K_M.gguf")
        self.assertEqual(
            ext_6g["sha256"],
            "00fe7986ff5f6b463e62455821146049db6f9313603938a70800d1fb69ef11a4",
        )
        ext_12g = bench_matrix.resolve_scenario_variant(deep, external_monitor=True, total_vram_mb=12288)
        self.assertEqual(ext_12g["model_file"], "Qwen3.5-9B-UD-IQ3_XXS.gguf")

        cpu_matches = [
            s for s in manifest["scenarios"] if s["id"] == "scenario-5-battery-cpu"
        ]
        self.assertEqual(len(cpu_matches), 1)
        cpu_scen = cpu_matches[0]

        repo_root = pathlib.Path(__file__).resolve().parents[1]
        build_out = subprocess.check_output(
            ["cargo", "build", "--bin", "ai-hw-probe", "--locked", "--message-format=json"],
            cwd=repo_root,
            text=True,
        )
        probe_exe: pathlib.Path | None = None
        for raw_msg in build_out.splitlines():
            if not raw_msg.strip():
                continue
            msg = json.loads(raw_msg)
            if (
                msg.get("reason") == "compiler-artifact"
                and msg.get("target", {}).get("name") == "ai-hw-probe"
                and msg.get("executable")
            ):
                probe_exe = pathlib.Path(msg["executable"])
        self.assertIsNotNone(probe_exe, "cargo build did not report ai-hw-probe executable")
        assert probe_exe is not None

        with tempfile.TemporaryDirectory() as td:
            # Verify hardware.json schema validation rejects non-object / invalid capacity cleanly.
            missing_hw = pathlib.Path(td) / "missing.json"
            self.assertIsNone(bench_matrix._read_live_total_vram_mb(missing_hw))
            for bad_payload in ("[]", "null", "{}", '{"total_vram_mb": true}', '{"total_vram_mb": 0}'):
                bad_hw = pathlib.Path(td) / "bad.json"
                bad_hw.write_text(bad_payload, encoding="utf-8")
                with self.assertRaises(bench_matrix.MeasurementError):
                    bench_matrix._read_live_total_vram_mb(bad_hw)
            good_hw = pathlib.Path(td) / "good.json"
            good_hw.write_text('{"total_vram_mb": 12288}', encoding="utf-8")
            self.assertEqual(bench_matrix._read_live_total_vram_mb(good_hw), 12288)

            for ext_flag, expected_deep in ((False, "Qwen3.5-9B-UD-IQ3_XXS.gguf"), (True, "Qwen3.5-4B-Q4_K_M.gguf")):
                out_dir = pathlib.Path(td) / ("ext" if ext_flag else "int")
                cmd = [str(probe_exe), "--simulate-rtx3060", "--out-dir", str(out_dir)]
                if ext_flag:
                    cmd.append("--external-monitor")
                subprocess.run(cmd, cwd=repo_root, check=True, capture_output=True, text=True)
                gpu_parsed = bench_matrix.parse_router_preset_ini(
                    (out_dir / "gpu_preset.ini").read_text(encoding="utf-8")
                )
                self.assertEqual(
                    gpu_parsed.get("deep-architect", "model"),
                    f"/var/lib/ai-os/models/{expected_deep}",
                )
                cpu_parsed = bench_matrix.parse_router_preset_ini(
                    (out_dir / "cpu_preset.ini").read_text(encoding="utf-8")
                )
                self.assertEqual(
                    cpu_parsed.get("battery-cpu", "model"),
                    f"/var/lib/ai-os/models/{cpu_scen['model_file']}",
                )

        with self.assertRaises(bench_matrix.MeasurementError):
            bench_matrix.verify_model_pin(
                pathlib.Path("/var/lib/ai-os/models/Qwen3.5-4B-Q4_K_M.gguf"),
                "a" * 64,
                "b" * 64,
            )

    def test_live_scenario_dispatch_validates_measured_and_manifest_vram(self) -> None:
        from unittest.mock import patch

        manifest = json.loads(
            (pathlib.Path(__file__).resolve().parent / "models.manifest.json").read_text(encoding="utf-8")
        )
        deep = next(s for s in manifest["scenarios"] if s["id"] == "scenario-2-deep-architect")
        daily = next(s for s in manifest["scenarios"] if s["id"] == "scenario-1-daily-flow")

        # External variant with missing or malformed hardware data fails before prepare/sample.
        for hw_err in (None, bench_matrix.MeasurementError("bad hardware.json")):
            with patch.object(bench_matrix, "_prepare_live_scenario") as prep, \
                 patch.object(bench_matrix, "_execute_live_sample") as samp:
                gate, meas = bench_matrix._run_single_live_scenario(
                    deep, manifest, pathlib.Path("/models"), 16384, True, "systemctl", None, hw_err
                )
                self.assertIsNone(meas)
                self.assertIsNotNone(gate)
                assert gate is not None
                self.assertEqual(gate.status, "ERROR")
                prep.assert_not_called()
                samp.assert_not_called()

        # Non-6144 manifest target VRAM is preserved (no hardcoded 6144 fallback).
        manifest_12g = {
            **manifest,
            "hardware_target": {
                **manifest["hardware_target"],
                "gpu": "NVIDIA RTX 4080 (12,288 MB GDDR6X)",
            },
        }
        with patch.object(bench_matrix, "_prepare_live_scenario", return_value=None) as prep:
            bench_matrix._run_single_live_scenario(
                daily, manifest_12g, pathlib.Path("/models"), 16384, False, "systemctl", None, None
            )
            prep.assert_called_once_with(pathlib.Path("/models"), daily, 16384, False, 12288)

        # Missing both measured VRAM and manifest target VRAM, or malformed descriptors, fail closed before prepare.
        for bad_target in (
            {"ram_mb": 16384, "vram_cap_internal_mb": 5300, "vram_cap_external_mb": 4800, "ram_ceiling_mb": 13500},
            {"gpu": "Bad GPU (-6,144 MB)", "ram_mb": 16384},
            {"gpu": "Bad GPU (,,, MB)", "ram_mb": 16384},
            {"gpu": "Bad GPU (0 MB)", "ram_mb": 16384},
            {"total_vram_mb": -1, "ram_mb": 16384},
        ):
            bad_manifest = {**manifest, "hardware_target": bad_target}
            with patch.object(bench_matrix, "_prepare_live_scenario") as prep:
                gate, meas = bench_matrix._run_single_live_scenario(
                    daily, bad_manifest, pathlib.Path("/models"), 16384, False, "systemctl", None, None
                )
                self.assertIsNone(meas)
                self.assertIsNotNone(gate)
                assert gate is not None
                self.assertEqual(gate.status, "ERROR")
                prep.assert_not_called()


if __name__ == "__main__":
    unittest.main()
