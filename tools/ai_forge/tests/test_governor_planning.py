import json
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest.mock import patch

from tools.ai_forge.engine import ForgeEngine
from tools.ai_forge.queue import TaskTicket
from tools.ai_forge.webapp import create_server


class PlanningPreviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "task.py").write_text("value = 1\n", encoding="utf-8")
        self.engine = ForgeEngine(self.root)
        self.engine.queue.add(TaskTicket(id="T1", title="Task", tier="tier2_builder",
                                         target_files=["task.py"], goal="Update task",
                                         verify_cmd="python -m unittest"))
        self.request = {"enabled": True, "ram_mib": 1480, "vram_mib": 1000}
        self.hold = {"mode": "shadow_preview", "decision": "HOLD",
                     "reason": "telemetry unavailable or stale",
                     "authorizes_dispatch": False, "releases_resources": False}
        self.fit = {"mode": "shadow_preview", "decision": "WOULD_FIT", "reason": "",
                    "authorizes_dispatch": False, "releases_resources": False}

    def test_opt_out_does_not_query_or_execute(self):
        queue = (self.root / "tasks/queue.json").read_bytes()
        target = (self.root / "task.py").read_bytes()
        with patch("tools.ai_forge.engine.governor_preview") as preview, \
             patch.object(self.engine, "_execute_with_backend") as execute, \
             patch.object(self.engine, "_run_verify") as verify:
            plan = self.engine.plan_ticket("T1", gpu_healthy=True)
        preview.assert_not_called()
        execute.assert_not_called()
        verify.assert_not_called()
        self.assertNotIn("resource_preview", plan)
        self.assertEqual((self.root / "tasks/queue.json").read_bytes(), queue)
        self.assertEqual((self.root / "task.py").read_bytes(), target)
        with self.engine.ledger._connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM runs").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM plan_episodes").fetchone()[0], 1)

    def test_opt_in_hold_and_would_fit_are_only_annotations(self):
        for reply in (self.hold, self.fit):
            with self.subTest(reply=reply), \
                 patch("tools.ai_forge.engine.governor_preview", return_value=reply) as preview, \
                 patch.object(self.engine, "_execute_with_backend") as execute:
                plan = self.engine.plan_ticket("T1", gpu_healthy=True, resource_preview=self.request)
            preview.assert_called_once_with(enabled=True, ram_mib=1480, vram_mib=1000, gpu=True)
            execute.assert_not_called()
            advisory = plan["resource_preview"]
            self.assertEqual(advisory["decision"], reply["decision"])
            self.assertEqual(advisory["estimate_source"], "USER_SUPPLIED_UNVERIFIED")
            self.assertFalse(advisory["authorizes_dispatch"])
            self.assertFalse(advisory["reservation_acquired"])
            self.assertFalse(advisory["execution_guarded"])
            self.assertEqual(plan["route_chosen"], "gpu_gateway")
            self.assertIn("execution is not guarded", " ".join(plan["hints"]))

    def test_invalid_nonboolean_or_nonlocal_never_opens_broker(self):
        invalid = (
            False, {"enabled": 1, "ram_mib": 10, "vram_mib": 0},
            {"enabled": True, "ram_mib": float("nan"), "vram_mib": 0},
            {"enabled": True, "ram_mib": -1, "vram_mib": 0},
            {"enabled": True, "ram_mib": 1, "vram_mib": 0, "gpu": True},
        )
        for request in invalid:
            with self.subTest(request=request), patch("tools.ai_forge.engine.governor_preview") as preview:
                plan = self.engine.plan_ticket("T1", gpu_healthy=True, resource_preview=request)
                self.assertEqual(plan["resource_preview"]["decision"], "HOLD")
                preview.assert_not_called()
        with patch("tools.ai_forge.engine.governor_preview") as preview:
            plan = self.engine.plan_ticket("T1", gpu_healthy=False, cpu_healthy=False,
                                           resource_preview=self.request)
            self.assertEqual(plan["resource_preview"]["decision"], "HOLD")
            preview.assert_not_called()

    def test_preview_error_or_malicious_authorization_becomes_hold(self):
        replies = [RuntimeError("unavailable"), {**self.fit, "authorizes_dispatch": True}, None]
        for reply in replies:
            kwargs = {"side_effect": reply} if isinstance(reply, Exception) else {"return_value": reply}
            with self.subTest(reply=reply), patch("tools.ai_forge.engine.governor_preview", **kwargs):
                result = self.engine.plan_ticket("T1", resource_preview=self.request)["resource_preview"]
            self.assertEqual(result["decision"], "HOLD")
            self.assertFalse(result["authorizes_dispatch"])
            self.assertFalse(result["execution_guarded"])

    def test_cpu_route_cannot_hide_nonzero_gpu_estimate(self):
        with patch("tools.ai_forge.engine.governor_preview") as preview:
            plan = self.engine.plan_ticket("T1", gpu_healthy=False, cpu_healthy=True,
                                           resource_preview=self.request)
        self.assertEqual(plan["route_chosen"], "cpu_router")
        self.assertEqual(plan["resource_preview"]["decision"], "HOLD")
        preview.assert_not_called()

    def test_existing_http_planning_endpoint_accepts_explicit_preview(self):
        srv = create_server(self.root, "127.0.0.1", 0)
        srv.get_gateway_pair = lambda **_kwargs: {"gpu": {"healthy": True}, "cpu": {"healthy": False}}
        worker = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        worker.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/api/learning/plan"
            req = urllib.request.Request(url, data=json.dumps({"ticket_id": "T1",
                                         "resource_preview": self.request}).encode(),
                                         headers={"Content-Type": "application/json"}, method="POST")
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with patch("tools.ai_forge.engine.governor_preview", return_value=self.hold) as preview:
                with opener.open(req, timeout=5) as response:
                    body = json.loads(response.read())
            preview.assert_called_once()
            self.assertEqual(body["plan"]["resource_preview"]["decision"], "HOLD")
            self.assertFalse(body["plan"]["resource_preview"]["execution_guarded"])
        finally:
            srv.shutdown()
            srv.server_close()
            worker.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
