"""Pure stable prefix opportunity checks. No execution backend or inference."""
import hashlib
import json
import unittest
from unittest.mock import patch

from scripts import eaa_prefix_opportunity as bench


class PrefixOpportunityTests(unittest.TestCase):
    def test_exact_utf8_byte_prefix_not_token_claim(self):
        pair = bench._pair("\u03b1x", "\u03b2y")
        self.assertEqual(pair["common_prefix_bytes"], 1)
        self.assertEqual(pair["common_prefix_sha256"], hashlib.sha256("\u03b1".encode()[:1]).hexdigest())
        self.assertEqual(bench._pair("a", "ab")["common_prefix_bytes"], 1)

    def test_fixed_context_drift_without_engine_initialization(self):
        with patch.object(bench.ForgeEngine, "__init__", side_effect=AssertionError("unexpected setup")):
            result = bench.benchmark()
            self.assertEqual(bench.benchmark(), result)
        self.assertEqual(result["scope"], "PREFIX_OPPORTUNITY_ONLY")
        retry = result["same_task_retry"]
        self.assertGreater(retry["common_prefix_bytes"], 0)
        self.assertNotEqual(retry["first_sha256"], retry["second_sha256"])
        self.assertEqual(set(result["changed_context"]), {"source_changed", "policy_changed", "task_changed"})
        for pair in result["changed_context"].values():
            self.assertLess(pair["common_prefix_bytes"], retry["common_prefix_bytes"])
            self.assertNotEqual(pair["first_sha256"], pair["second_sha256"])
        for key in ("actual_cached_tokens", "actual_uncached_tokens", "cache_hit", "cost", "runtime_latency", "cache_enabled"):
            self.assertIsNone(result[key])
        self.assertFalse(result["dispatch_authorized"])
        self.assertFalse(result["release_evidence"])
        self.assertNotIn("FIXTURE_", json.dumps(result))
