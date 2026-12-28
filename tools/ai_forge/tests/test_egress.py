import pathlib
import sys
import tempfile
import time
import unittest
import urllib.request
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from ai_forge.discovery import RepoDiscovery  # noqa: E402
from ai_forge.research_radar import ResearchRadar  # noqa: E402


def discovery_context(nonce, **changes):
    now = time.time_ns() // 1_000_000
    return {
        "method": "org.aios.Engine.GetEgressPolicy",
        "ok": True,
        "result": {
            "version": 1,
            "nonce": nonce,
            "seq": 1,
            "issued_at_ms": now,
            "expires_at_ms": now + 1000,
            "taint_mask": 0,
            "airgap_active": False,
            "discovery_opt_in": True,
            "huggingface_opt_in": False,
            "telemetry_opt_in": False,
            "overflow_opt_in": False,
            **changes,
        },
    }


class TestEgress(unittest.TestCase):
    def test_denied_contexts_cause_zero_network_opens(self):
        def fixed_nonces_from_old_requests(_nonce):
            return discovery_context("0" * 32)

        def stale_context(nonce):
            now = time.time_ns() // 1_000_000
            return discovery_context(nonce, issued_at_ms=now - 50, expires_at_ms=now + 50)

        cases = (
            ("unknown", lambda _: None, "egress_policy_unavailable"),
            ("stale", stale_context, "egress_policy_unavailable"),
            ("replayed", fixed_nonces_from_old_requests, "egress_policy_unavailable"),
            ("expired", lambda nonce: discovery_context(nonce, expires_at_ms=1), "egress_policy_unavailable"),
            ("secret", lambda nonce: discovery_context(nonce, taint_mask=2), "taint_secret_read_blocked"),
            ("airgap", lambda nonce: discovery_context(nonce, airgap_active=True), "airgap_blocked"),
            ("disabled", lambda nonce: discovery_context(nonce, discovery_opt_in=False), "discovery_disabled"),
        )
        with tempfile.TemporaryDirectory() as tmp, patch.object(urllib.request.OpenerDirector, "open") as outbound:
            root = pathlib.Path(tmp)
            for name, provider, reason in cases:
                with self.subTest(name=name):
                    radar = ResearchRadar(root, context_provider=provider)
                    self.assertEqual(radar._fetch_json("https://api.github.com/repos/a/b/releases/latest"), (0, None, ""))
                    discovery = RepoDiscovery(context_provider=provider)
                    for search in (discovery.search_github, discovery.search_crates):
                        with self.assertRaisesRegex(RuntimeError, reason):
                            search("ebpf")
                    outbound.assert_not_called()
