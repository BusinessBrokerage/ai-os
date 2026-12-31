"""Coverage for synthetic benchmark; no real network or latency thresholds."""
import unittest
from unittest.mock import patch

from scripts import studio_mcp_status_bench as bench


class StudioMcpStatusBenchmarkTests(unittest.TestCase):
    def test_matched_fixed_fixture(self):
        result = bench.benchmark()
        self.assertEqual(result["sample_count"], 20)
        self.assertEqual(len(result["pairs"]), 20)
        self.assertTrue(result["identical_projected_outputs"])
        self.assertFalse(result["dispatch_authorized"])
        self.assertFalse(result["release_evidence"])
        self.assertIsNone(result["production_latency"])
        self.assertEqual(result["summary"]["legacy"]["calls"], 2)
        self.assertEqual(result["summary"]["compact"]["calls"], 1)
        self.assertLess(result["summary"]["compact"]["payload_bytes"],
                        result["summary"]["legacy"]["payload_bytes"])
        self.assertEqual(len(result["fixture_sha256"]), 3)
        for i, pair in enumerate(result["pairs"]):
            expected_order = ["legacy", "compact"] if i % 2 == 0 else ["compact", "legacy"]
            self.assertEqual(pair["order"], expected_order)
            for mode in expected_order:
                self.assertGreaterEqual(pair[mode]["wall_ns"], 0)
                for field in ("payload_bytes", "calls"):
                    self.assertEqual(pair[mode][field], result["summary"][mode][field])

    def test_projection_change_is_not_benchmarked_as_success(self):
        bodies, expected = bench.fixture()
        with patch.object(bench.studio_mcp, "_studio_status", return_value={"wrong": True}):
            with self.assertRaisesRegex(ValueError, "projection mismatch"):
                bench.run_sample("compact", bodies, expected)

    def test_read_bound_change_is_rejected(self):
        bodies, expected = bench.fixture()
        with patch.object(bench.studio_mcp, "MAX_NAVIGATION_BYTES", 4096):
            with self.assertRaisesRegex(ValueError, "request/payload mismatch"):
                bench.run_sample("compact", bodies, expected)

    def test_bypass_connection_is_rejected(self):
        import socket
        bodies, expected = bench.fixture()
        with patch.object(bench.studio_mcp, "_studio_status", side_effect=lambda _: socket.create_connection(("127.0.0.1", 1))):
            with self.assertRaisesRegex(AssertionError, "network prohibited"):
                bench.run_sample("compact", bodies, expected)

    def test_fixture_refuses_extra_or_external_requests(self):
        bodies, _ = bench.fixture()
        opener = bench.FixtureOpener(bodies)
        from urllib.request import Request
        for url in ("https://example.invalid/", bench.COMPACT_URL + "/unexpected"):
            with self.assertRaisesRegex(ValueError, "unexpected fixture request"):
                opener.open(Request(url), timeout=12)


if __name__ == "__main__":
    unittest.main()
