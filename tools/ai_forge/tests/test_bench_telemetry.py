import io
import json
import unittest
from unittest.mock import patch,MagicMock
from tools.ai_forge.bench_telemetry import WindowsResourceMonitor,probe_inference_ready

class TelemetryTests(unittest.TestCase):
    def probe(self,body,expected="cpu-model"):
        response=MagicMock()
        response.status=200
        response.read.return_value=json.dumps(body).encode()
        response.__enter__.return_value=response
        with patch("tools.ai_forge.bench_telemetry.build_opener") as build:
            op=build.return_value
            op.open.return_value=response
            ready,why=probe_inference_ready("http://127.0.0.1:8081",expected)
            req=op.open.call_args.args[0]
            self.assertEqual(req.full_url,"http://127.0.0.1:8081/v1/chat/completions")
            data=json.loads(req.data)
            self.assertEqual(data["model"],expected)
            self.assertEqual(data["max_tokens"],1)
            return ready,why
    def body(self,model="cpu-model",content="OK"):
        return dict(model=model,choices=[dict(message=dict(content=content))])
    def test_exact(self):
        self.assertTrue(self.probe(self.body())[0])
    def test_mismatch(self):
        self.assertFalse(self.probe(self.body("cpu-model-lookalike"))[0])
    def test_missing_model(self):
        b=self.body(); del b["model"]
        self.assertFalse(self.probe(b)[0])
    def test_empty(self):
        self.assertFalse(self.probe(self.body(content=" "))[0])
    def test_no_choices(self):
        self.assertFalse(self.probe(dict(model="cpu-model",choices=[]))[0])
    def test_forbidden_endpoint(self):
        with patch("tools.ai_forge.bench_telemetry.build_opener") as b:
            self.assertFalse(probe_inference_ready("http://127.0.0.1:1234","cpu-model")[0])
            self.assertFalse(probe_inference_ready("http://example.org:8081","cpu-model")[0])
            b.assert_not_called()
    def test_gpu_zero_valid(self):
        with patch("subprocess.check_output",return_value=b"0, NVIDIA GeForce RTX 3060 Laptop GPU, 1234, 0\n"):
            self.assertEqual(WindowsResourceMonitor().sample_gpu(),(1234.0,0.0))
    def test_missing_gpu(self):
        with patch("subprocess.check_output",side_effect=FileNotFoundError):
            self.assertEqual(WindowsResourceMonitor().sample_gpu(),(None,None))
    def test_ram_failure(self):
        m=WindowsResourceMonitor()
        with patch.object(m,"_query_windows_memory",return_value=None):
            self.assertIsNone(m.sample_ram())
    def test_any_missing_invalid(self):
        m=WindowsResourceMonitor()
        with patch.object(m,"sample_ram",side_effect=[None,5000]),patch.object(m,"sample_gpu",return_value=(2000,0)):
            m.start()
            r=m.stop()
        self.assertFalse(r["telemetry_complete"]); self.assertIsNone(r["peak_ram_mb"])
        self.assertTrue(r["abort_requested"])
    def test_ram_breach(self):
        m=WindowsResourceMonitor()
        with patch.object(m,"sample_ram",return_value=13501),patch.object(m,"sample_gpu",return_value=(2000,0)):
            m.start(); r=m.stop()
        self.assertTrue(r["memory_ceiling_breached"])
        self.assertTrue(r["abort_requested"])
    def test_external_breach(self):
        m=WindowsResourceMonitor(vram_ceiling_mb=4800)
        with patch.object(m,"sample_ram",return_value=5000),patch.object(m,"sample_gpu",return_value=(4801,0)):
            m.start(); r=m.stop()
        self.assertTrue(r["memory_ceiling_breached"])
    def test_monitor_stops_thread_and_zero_valid(self):
        m=WindowsResourceMonitor()
        with patch.object(m,"sample_ram",return_value=5000),patch.object(m,"sample_gpu",return_value=(2000,0)):
            m.start(); th=m._thread; r=m.stop()
        self.assertFalse(th.is_alive()); self.assertTrue(r["telemetry_complete"]);self.assertEqual(r["gpu_active_seconds"],0)
    def test_bad_sensor_malformed_output(self):
        with patch("subprocess.check_output",return_value=b"0, RTX 3060, nan, 0"):
            self.assertEqual(WindowsResourceMonitor().sample_gpu(),(None,None))
