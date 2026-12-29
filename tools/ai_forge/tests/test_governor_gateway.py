import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.ai_forge import governor_gateway as gateway


class GatewayCoverageTests(unittest.TestCase):
    def setUp(self):
        self.url = "http://127.0.0.1:12349/v1"
        self.hints = {source: (self.url,) for source in gateway.SOURCES}
        self.listener = dict(port=12349, listen=True, loopback=True, pid=42, name="python")

    def check(self, rows, hints=None, age=0):
        result = gateway.coverage(self.hints if hints is None else hints, rows,
                                  captured_at=time.time() - age)
        self.assertEqual(result["decision"], "HOLD")
        for key in ("exclusive_gateway_verified", "inventory_verified", "authorizes_dispatch"):
            self.assertIs(result[key], False)
        self.assertEqual(result["unverified_sources"], list(gateway.SOURCES))
        return result

    def test_single_candidate_listener_never_proves_coverage(self):
        self.assertEqual(self.check([self.listener])["findings"], [])
        self.assertIn("gateway_missing", self.check([])["findings"])
        self.assertIn("gateway_conflict", self.check([self.listener, dict(self.listener, pid=43)])["findings"])
        for update, finding in ((dict(loopback=False), "noncanonical_address"),
                                (dict(name="ollama"), "runtime_on_gateway_port"),
                                (dict(pid=True), "unknown_socket_owner")):
            self.assertIn(finding, self.check([dict(self.listener, **update)])["findings"])

    def test_all_six_missing_and_conflicting_routes(self):
        for source in ("forge", "studio", "cline", "opencode", "lm-studio", "ollama"):
            with self.subTest(source=source):
                hints = dict(self.hints)
                del hints[source]
                self.assertIn("source_set_incomplete", self.check([], hints)["findings"])
                hints[source] = ()
                self.assertIn(source + ":missing_route", self.check([], hints)["findings"])
                hints[source] = (self.url, "http://127.0.0.1:8080/v1")
                findings = self.check([], hints)["findings"]
                self.assertIn(source + ":multiple_routes", findings)
                self.assertIn(source + ":alternate_route", findings)

    def test_direct_listener_distinct_from_established_connection(self):
        for port, runtime, tag in ((1234, "LM Studio", "lm"), (11434, "ollama", "ollama")):
            row = dict(self.listener, port=port, name=runtime)
            result = self.check([self.listener, row])
            self.assertIn(f"direct_{tag}_port_listener", result["findings"])
            self.assertNotIn("alternate_connection", result["findings"])
            result = self.check([self.listener, row, dict(row, listen=False, name="cline")])
            self.assertIn(f"direct_{tag}_port_connection", result["findings"])
            self.assertEqual(result["connections"][0]["client_hint"], "cline")
        custom = dict(self.listener, port=51002, name="LM Studio")
        self.assertIn("unclassified_runtime_listener", self.check([custom])["findings"])

    def test_stale_failed_or_partial_scan(self):
        for rows in (None, {}, [self.listener] * 1025):
            self.assertIn("tcp_scan_unavailable", self.check(rows)["findings"])
        for age in (-60, 6, float("nan")):
            self.assertIn("stale_scan", self.check([self.listener], age=age)["findings"])
        self.assertIn("unknown_socket_owner", self.check([self.listener, {}])["findings"])

    def test_config_hints_are_redacted_and_passive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            template = root / "workstation/opencode/opencode.json"
            template.parent.mkdir(parents=True)
            template.write_text(json.dumps({"baseURLs": [self.url], "services": {"ignored": {}}}))
            env = {"AI_OS_LLM_ENDPOINT": "http://secret@127.0.0.1:12349/v1",
                   "OLLAMA_HOST": "http://127.0.0.1:11434"}
            with patch("socket.socket", side_effect=AssertionError("network contact")):
                result = self.check([], gateway.endpoint_hints(root, env))
            self.assertNotIn("secret", json.dumps(result))
            self.assertEqual(result["route_hint_ports"]["opencode"], [12349])
            for source in ("forge", "studio"):
                self.assertIn(source + ":unknown_endpoint", result["findings"])
            self.assertIn("ollama:alternate_route", result["findings"])

    def test_observer_does_not_turn_partial_results_into_authority(self):
        with patch.object(gateway, "_windows_tcp", return_value=None), \
                patch.object(gateway, "endpoint_hints", return_value=self.hints):
            result = gateway.observe_gateway()
        self.assertIn("tcp_scan_unavailable", result["findings"])
        self.assertFalse(result["authorizes_dispatch"])
