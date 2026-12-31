"""Contract tests for W3C DTCG tokens, WCAG contrast, Spatial HUD QML, and Studio CSS parity."""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
_GEN_PATH = Path(__file__).resolve().with_name("generate_ui_tokens.py")
_SPEC = importlib.util.spec_from_file_location("generate_ui_tokens", _GEN_PATH)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError(f"Unable to load token generator from {_GEN_PATH}")
_GEN = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_GEN)

EXTERNAL_URL_RE = re.compile(r"https?://", re.IGNORECASE)


class UiTokensAndHudContractTests(unittest.TestCase):
    def test_dtcg_token_outputs_are_in_sync_and_pass_wcag(self) -> None:
        self.assertEqual(_GEN.main(["--check"]), 0)
        for rel in (
            "tokens/aios-dtcg.json",
            "hud/AiosTokens.qml",
            "hud/qmldir",
            "studio/public/tokens.css",
        ):
            raw = (REPO_ROOT / rel).read_bytes()
            self.assertNotIn(b"\r", raw, f"CR found in {rel}")

    def test_wcag_validator_rejects_white_ink_and_hairline_as_interactive_border(self) -> None:
        base = json.loads((REPO_ROOT / "tokens" / "aios-dtcg.json").read_text(encoding="utf-8"))
        white_ink = copy.deepcopy(base)
        white_ink["color"]["ink"]["onAccent"]["$value"] = "#FFFFFF"
        with self.assertRaises(ValueError):
            _GEN.validate_tokens(white_ink)

        low_border = copy.deepcopy(base)
        low_border["color"]["border"]["interactive"]["$value"] = "#234552"
        with self.assertRaises(ValueError):
            _GEN.validate_tokens(low_border)

        bad_offset = copy.deepcopy(base)
        bad_offset["layout"]["focusRingOffsetPx"]["$value"] = 1
        with self.assertRaises(ValueError):
            _GEN.validate_tokens(bad_offset)

    def test_all_nine_core_states_have_cvd_icons_and_labels(self) -> None:
        tokens = json.loads((REPO_ROOT / "tokens" / "aios-dtcg.json").read_text(encoding="utf-8"))
        qml = (REPO_ROOT / "hud" / "AiosTokens.qml").read_text(encoding="utf-8")
        expected_states = (
            "idle",
            "listening",
            "planning",
            "executing",
            "waiting_approval",
            "completed",
            "tainted",
            "failed_offline",
            "gaming",
        )
        for state_key in expected_states:
            meta = tokens["states"][state_key]
            self.assertTrue(meta["icon"].strip(), state_key)
            self.assertTrue(meta["label"].strip(), state_key)
            self.assertIn(f'"{state_key}":', qml)

    def test_morphogenic_shell_passive_overlay_and_modes_contract(self) -> None:
        raw = (REPO_ROOT / "hud" / "MorphogenicShell.qml").read_bytes()
        self.assertNotIn(b"\r", raw, "CR found in hud/MorphogenicShell.qml")
        src = raw.decode("utf-8")
        self.assertIsNone(EXTERNAL_URL_RE.search(src))

        for token in (
            "WlrLayer.Overlay",
            "ExclusionMode.Ignore",
            "WlrKeyboardFocus.None",
            "BackgroundEffect.blurRegion",
            "mask: Region",
            "Variants",
            "anchors.fill: parent",
            "shaders/morphogenic_membrane.frag.qsb",
            "reduced-motion",
            "running: !shellRoot.gamingYieldActive && !shellRoot.reducedMotion",
            'workspaceMode === "ambient"',
            'workspaceMode === "active"',
            'workspaceMode === "focused"',
            "Project Context",
            "Live Preview",
            "Active Tasks",
            "System & Security",
            "FIXTURE — NOT LIVE DAEMON",
            "IntentApprovalModal",
            "backendVerified",
        ):
            self.assertIn(token, src, f"Missing contract token in MorphogenicShell.qml: {token}")

        # Unused panels must be hidden with visible: false, never opacity: 0.
        self.assertNotIn("opacity: 0", src)
        self.assertNotIn("clip: true", src)

    def test_intent_approval_modal_exclusive_focus_and_uncertainty_copy(self) -> None:
        raw = (REPO_ROOT / "hud" / "IntentApprovalModal.qml").read_bytes()
        self.assertNotIn(b"\r", raw, "CR found in hud/IntentApprovalModal.qml")
        src = raw.decode("utf-8")
        self.assertIsNone(EXTERNAL_URL_RE.search(src))

        for token in (
            "WlrKeyboardFocus.Exclusive",
            "Approval Required — Tier 3",
            "Read-Only Quarantine",
            "AiosTokens.inkOnAccent",
            "Approve",
            "Edit",
            "Deny",
            "cancelling",
            "Result unknown. Please check for yourself.",
            "focusRingOffset",
            "focusRingWidth",
        ):
            self.assertIn(token, src, f"Missing contract token in IntentApprovalModal.qml: {token}")
        self.assertNotIn("clip: true", src)

    def test_hyprland_conf_documents_global_restore_hotkey_and_lf(self) -> None:
        raw = (REPO_ROOT / "hud" / "hyprland-ai-os.conf").read_bytes()
        self.assertNotIn(b"\r", raw)
        text = raw.decode("utf-8")
        self.assertIn("SUPER, SPACE", text)
        self.assertIn("SUPER SHIFT, H", text)
        self.assertIn("SUPER SHIFT, V", text)


if __name__ == "__main__":
    unittest.main()
