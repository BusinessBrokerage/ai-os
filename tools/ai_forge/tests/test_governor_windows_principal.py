import os
import unittest
from unittest.mock import patch

from tools.ai_forge.governor_windows_principal import _current_token_groups, observe_service_sid


SERVICE = "S-1-5-80-111-222-333-444-555"


class ServicePrincipalObservationTests(unittest.TestCase):
    def test_invalid_or_shared_sid_never_queries_token(self):
        for value in (None, "", "S-1-5-19", "S-1-5-80-0",
                      "S-1-5-80-01-2-3-4-5", "S-1-5-80-4294967296-2-3-4-5"):
            with self.subTest(value=value), patch(
                    "tools.ai_forge.governor_windows_principal._current_token_groups") as capture:
                result = observe_service_sid(value)
                self.assertEqual(result["status"], "UNKNOWN")
                self.assertFalse(result["authorizes_dispatch"])
                self.assertFalse(result["trusted_principal"])
                capture.assert_not_called()

    def test_only_enabled_non_deny_only_exact_group_is_observed(self):
        for groups, status in (
            (None, "UNKNOWN"),
            ((), "NOT_OBSERVED"),
            (((SERVICE, 0),), "NOT_OBSERVED"),
            (((SERVICE, 0x14),), "NOT_OBSERVED"),
            (((SERVICE, 0x4),), "OBSERVED_UNVERIFIED"),
            (((SERVICE, 0x4), (SERVICE, 0x4)), "UNKNOWN"),
        ):
            with self.subTest(groups=groups), patch(
                    "tools.ai_forge.governor_windows_principal._current_token_groups", return_value=groups):
                result = observe_service_sid(SERVICE)
                self.assertEqual(result["status"], status)
                self.assertFalse(result["authorizes_dispatch"])
                self.assertFalse(result["trusted_principal"])

    @unittest.skipUnless(os.name == "nt", "Windows token API required")
    def test_live_process_token_is_read_without_admission(self):
        groups = _current_token_groups()
        self.assertIsNotNone(groups)
        self.assertIsInstance(groups, tuple)
        result = observe_service_sid(SERVICE)
        self.assertIn(result["status"], ("NOT_OBSERVED", "OBSERVED_UNVERIFIED"))
        self.assertFalse(result["authorizes_dispatch"])
        self.assertFalse(result["trusted_principal"])


if __name__ == "__main__":
    unittest.main()
