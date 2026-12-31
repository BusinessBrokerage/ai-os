#!/usr/bin/env python3
"""Generate QML singleton and Studio CSS from canonical W3C DTCG tokens."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SOURCE = REPO_ROOT / "tokens" / "aios-dtcg.json"
DEFAULT_QML_OUT = REPO_ROOT / "hud" / "AiosTokens.qml"
DEFAULT_QMLDIR_OUT = REPO_ROOT / "hud" / "qmldir"
DEFAULT_CSS_OUT = REPO_ROOT / "studio" / "public" / "tokens.css"

HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
REQUIRED_SURFACES = ("canvas", "secondary", "panel", "hover")
CONTRAST_SURFACES = ("canvas", "secondary", "panel")
REQUIRED_BORDERS = ("hairline", "interactive", "interactiveStrong")
REQUIRED_TEXT_TOKENS = ("primary", "secondary", "helper")
REQUIRED_ACCENTS = ("cyan", "violet", "violetText", "gold", "verified", "amber", "error", "errorText")
TEXT_CONTRAST_ACCENTS = ("cyan", "violetText", "gold", "verified", "amber", "errorText")
REQUIRED_STATES = (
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


def _relative_luminance(hex_color: str) -> float:
    if not isinstance(hex_color, str) or not HEX_COLOR_RE.match(hex_color):
        raise ValueError(f"Expected 6-digit hex color, got {hex_color!r}")
    channels = [int(hex_color[idx : idx + 2], 16) / 255.0 for idx in (1, 3, 5)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast_ratio(fg: str, bg: str) -> float:
    """Compute WCAG 2.1 contrast ratio between two #RRGGBB hex colors."""
    lum_a = _relative_luminance(fg)
    lum_b = _relative_luminance(bg)
    light = max(lum_a, lum_b)
    dark = min(lum_a, lum_b)
    return (light + 0.05) / (dark + 0.05)


def _hex_to_rgba(hex_color: str, alpha: float) -> str:
    r = int(hex_color[1:3], 16)
    g = int(hex_color[3:5], 16)
    b = int(hex_color[5:7], 16)
    return f"rgba({r}, {g}, {b}, {alpha:.2f})"


def _token_value(group: dict[str, Any], key: str, expected_type: type[Any]) -> Any:
    entry = group.get(key)
    if not isinstance(entry, dict) or "$value" not in entry:
        raise ValueError(f"Missing DTCG token {key!r} with $value")
    value = entry["$value"]
    if expected_type is int and isinstance(value, bool):
        raise TypeError(f"Token {key!r} must be an integer, not bool")
    if not isinstance(value, expected_type):
        raise TypeError(f"Token {key!r} must be {expected_type.__name__}, got {type(value).__name__}")
    return value


def _require_hex(group: dict[str, Any], key: str) -> str:
    value = _token_value(group, key, str)
    if not HEX_COLOR_RE.match(value):
        raise ValueError(f"Color token {key!r} must be #RRGGBB, got {value!r}")
    return value.upper()


def _validate_contrast(tokens: dict[str, Any]) -> None:
    color = tokens["color"]
    surfaces = {name: _require_hex(color["surface"], name) for name in REQUIRED_SURFACES}
    borders = {name: _require_hex(color["border"], name) for name in REQUIRED_BORDERS}
    texts = {name: _require_hex(color["text"], name) for name in REQUIRED_TEXT_TOKENS}
    accents = {name: _require_hex(color["accent"], name) for name in REQUIRED_ACCENTS}
    ink_on_accent = _require_hex(color["ink"], "onAccent")

    if ink_on_accent != "#03090D":
        raise ValueError(f"ink.onAccent must be #03090D (never #FFFFFF), got {ink_on_accent}")

    text_checks = {**texts, **{k: accents[k] for k in TEXT_CONTRAST_ACCENTS}}
    for text_name, text_hex in text_checks.items():
        for surf_name in CONTRAST_SURFACES:
            ratio = contrast_ratio(text_hex, surfaces[surf_name])
            if ratio < 4.5:
                raise ValueError(
                    f"WCAG text contrast failure: {text_name} ({text_hex}) on {surf_name} "
                    f"({surfaces[surf_name]}) is {ratio:.2f}:1 (< 4.5:1)"
                )

    for accent_name, accent_hex in accents.items():
        ratio = contrast_ratio(ink_on_accent, accent_hex)
        if ratio < 4.5:
            raise ValueError(
                f"WCAG solid-accent ink failure: {ink_on_accent} on {accent_name} "
                f"({accent_hex}) is {ratio:.2f}:1 (< 4.5:1)"
            )

    for border_name in ("interactive", "interactiveStrong"):
        for surf_name in CONTRAST_SURFACES:
            ratio = contrast_ratio(borders[border_name], surfaces[surf_name])
            if ratio < 3.0:
                raise ValueError(
                    f"WCAG interactive border failure: {border_name} ({borders[border_name]}) on "
                    f"{surf_name} ({surfaces[surf_name]}) is {ratio:.2f}:1 (< 3.0:1)"
                )


def validate_tokens(tokens: dict[str, Any]) -> None:
    """Validate DTCG structure, WCAG contrast, focus geometry, and CVD state metadata."""
    if not isinstance(tokens, dict):
        raise TypeError("DTCG root must be a JSON object")
    for section in ("color", "typography", "layout", "motion", "states"):
        if not isinstance(tokens.get(section), dict):
            raise TypeError(f"DTCG missing object section {section!r}")

    color = tokens["color"]
    for sub in ("surface", "border", "focus", "text", "ink", "accent"):
        if not isinstance(color.get(sub), dict):
            raise TypeError(f"DTCG missing color.{sub} section")

    _require_hex(color["focus"], "ring")
    _validate_contrast(tokens)

    layout = tokens["layout"]
    if _token_value(layout, "focusRingWidthPx", int) < 2:
        raise ValueError("focusRingWidthPx must be >= 2")
    if _token_value(layout, "focusRingOffsetPx", int) < 2:
        raise ValueError("focusRingOffsetPx must be >= 2")

    accents = color["accent"]
    states = tokens["states"]
    for state_key in REQUIRED_STATES:
        meta = states.get(state_key)
        if not isinstance(meta, dict):
            raise TypeError(f"Missing required core state {state_key!r}")
        for field in ("label", "icon", "colorToken", "textToken", "tone"):
            val = meta.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"State {state_key!r} requires non-empty {field!r}")
        if meta["colorToken"] not in accents or meta["textToken"] not in accents:
            raise ValueError(f"State {state_key!r} references unknown accent token")


def _extract_flat(tokens: dict[str, Any]) -> dict[str, Any]:
    color = tokens["color"]
    typo = tokens["typography"]
    layout = tokens["layout"]
    motion = tokens["motion"]
    return {
        "surface_canvas": _require_hex(color["surface"], "canvas"),
        "surface_secondary": _require_hex(color["surface"], "secondary"),
        "surface_panel": _require_hex(color["surface"], "panel"),
        "surface_hover": _require_hex(color["surface"], "hover"),
        "border_hairline": _require_hex(color["border"], "hairline"),
        "border_interactive": _require_hex(color["border"], "interactive"),
        "border_interactive_strong": _require_hex(color["border"], "interactiveStrong"),
        "focus_ring": _require_hex(color["focus"], "ring"),
        "text_primary": _require_hex(color["text"], "primary"),
        "text_secondary": _require_hex(color["text"], "secondary"),
        "text_helper": _require_hex(color["text"], "helper"),
        "ink_on_accent": _require_hex(color["ink"], "onAccent"),
        "accent_cyan": _require_hex(color["accent"], "cyan"),
        "accent_violet": _require_hex(color["accent"], "violet"),
        "accent_violet_text": _require_hex(color["accent"], "violetText"),
        "accent_gold": _require_hex(color["accent"], "gold"),
        "accent_verified": _require_hex(color["accent"], "verified"),
        "accent_amber": _require_hex(color["accent"], "amber"),
        "accent_error": _require_hex(color["accent"], "error"),
        "accent_error_text": _require_hex(color["accent"], "errorText"),
        "font_sans": _token_value(typo, "fontSans", str),
        "font_mono": _token_value(typo, "fontMono", str),
        "body_size_px": _token_value(typo, "bodySizePx", int),
        "small_size_px": _token_value(typo, "smallSizePx", int),
        "space_unit_px": _token_value(layout, "spaceUnitPx", int),
        "panel_radius_px": _token_value(layout, "panelRadiusPx", int),
        "control_radius_px": _token_value(layout, "controlRadiusPx", int),
        "focus_ring_width_px": _token_value(layout, "focusRingWidthPx", int),
        "focus_ring_offset_px": _token_value(layout, "focusRingOffsetPx", int),
        "motion_normal_ms": _token_value(motion, "normalMs", int),
        "motion_reduced_ms": _token_value(motion, "reducedMs", int),
        "motion_verify_pulse_ms": _token_value(motion, "verifyPulseMs", int),
        "states": tokens["states"],
    }


def render_qml(tokens: dict[str, Any]) -> str:
    """Render hud/AiosTokens.qml singleton from validated DTCG tokens."""
    t = _extract_flat(tokens)
    accent_map = {
        "cyan": "accentCyan",
        "violet": "accentViolet",
        "violetText": "accentVioletText",
        "gold": "accentGold",
        "verified": "accentVerified",
        "amber": "accentAmber",
        "error": "accentError",
        "errorText": "accentErrorText",
    }

    state_labels = ",\n".join(
        f'        "{k}": {json.dumps(t["states"][k]["label"], ensure_ascii=False)}'
        for k in REQUIRED_STATES
    )
    state_icons = ",\n".join(
        f'        "{k}": {json.dumps(t["states"][k]["icon"], ensure_ascii=False)}'
        for k in REQUIRED_STATES
    )
    state_colors = "\n".join(
        f'        case "{k}": return {accent_map[t["states"][k]["colorToken"]]};'
        for k in REQUIRED_STATES
    )
    state_text_colors = "\n".join(
        f'        case "{k}": return {accent_map[t["states"][k]["textToken"]]};'
        for k in REQUIRED_STATES
    )

    qml_lines = [
        "// GENERATED FROM tokens/aios-dtcg.json by scripts/generate_ui_tokens.py — DO NOT EDIT BY HAND.",
        "pragma Singleton",
        "import QtQuick",
        "",
        "QtObject {",
        "    id: tokens",
        "",
        "    // Surfaces",
        f'    readonly property color surfaceCanvas: "{t["surface_canvas"]}"',
        f'    readonly property color surfaceSecondary: "{t["surface_secondary"]}"',
        f'    readonly property color surfacePanel: "{t["surface_panel"]}"',
        f'    readonly property color surfaceHover: "{t["surface_hover"]}"',
        "",
        "    // Borders & Focus",
        f'    readonly property color borderHairline: "{t["border_hairline"]}"',
        f'    readonly property color borderInteractive: "{t["border_interactive"]}"',
        f'    readonly property color borderInteractiveStrong: "{t["border_interactive_strong"]}"',
        f'    readonly property color focusRing: "{t["focus_ring"]}"',
        f'    readonly property int focusRingWidth: {t["focus_ring_width_px"]}',
        f'    readonly property int focusRingOffset: {t["focus_ring_offset_px"]}',
        "",
        "    // Text & Ink (dark ink mandatory on solid accent fills)",
        f'    readonly property color textPrimary: "{t["text_primary"]}"',
        f'    readonly property color textSecondary: "{t["text_secondary"]}"',
        f'    readonly property color textHelper: "{t["text_helper"]}"',
        f'    readonly property color inkOnAccent: "{t["ink_on_accent"]}"',
        "",
        "    // Accents",
        f'    readonly property color accentCyan: "{t["accent_cyan"]}"',
        f'    readonly property color accentViolet: "{t["accent_violet"]}"',
        f'    readonly property color accentVioletText: "{t["accent_violet_text"]}"',
        f'    readonly property color accentGold: "{t["accent_gold"]}"',
        f'    readonly property color accentVerified: "{t["accent_verified"]}"',
        f'    readonly property color accentAmber: "{t["accent_amber"]}"',
        f'    readonly property color accentError: "{t["accent_error"]}"',
        f'    readonly property color accentErrorText: "{t["accent_error_text"]}"',
        "",
        "    // Typography, Spacing & Motion",
        '    readonly property string fontSans: "Inter"',
        '    readonly property string fontMono: "JetBrains Mono"',
        f'    readonly property int bodySize: {t["body_size_px"]}',
        f'    readonly property int smallSize: {t["small_size_px"]}',
        f'    readonly property int spaceUnit: {t["space_unit_px"]}',
        f'    readonly property int panelRadius: {t["panel_radius_px"]}',
        f'    readonly property int controlRadius: {t["control_radius_px"]}',
        f'    readonly property int motionNormalMs: {t["motion_normal_ms"]}',
        f'    readonly property int motionReducedMs: {t["motion_reduced_ms"]}',
        f'    readonly property int motionVerifyPulseMs: {t["motion_verify_pulse_ms"]}',
        "",
        "    readonly property var stateLabels: ({",
        state_labels,
        "    })",
        "    readonly property var stateIcons: ({",
        state_icons,
        "    })",
        "",
        "    function stateLabel(stateKey) {",
        '        return stateLabels[stateKey] !== undefined ? stateLabels[stateKey] : stateLabels["idle"];',
        "    }",
        "",
        "    function stateIcon(stateKey) {",
        '        return stateIcons[stateKey] !== undefined ? stateIcons[stateKey] : stateIcons["idle"];',
        "    }",
        "",
        "    function stateColor(stateKey) {",
        "        switch (stateKey) {",
        state_colors,
        "        default: return accentCyan;",
        "        }",
        "    }",
        "",
        "    function stateTextColor(stateKey) {",
        "        switch (stateKey) {",
        state_text_colors,
        "        default: return accentCyan;",
        "        }",
        "    }",
        "}",
        "",
    ]
    return "\n".join(qml_lines)


def render_qmldir() -> str:
    """Render hud/qmldir registering AiosTokens singleton."""
    return "singleton AiosTokens 1.0 AiosTokens.qml\n"


def render_css(tokens: dict[str, Any]) -> str:
    """Render studio/public/tokens.css from validated DTCG tokens."""
    t = _extract_flat(tokens)
    css_lines = [
        "/* GENERATED FROM tokens/aios-dtcg.json by scripts/generate_ui_tokens.py — DO NOT EDIT BY HAND. */",
        ":root {",
        "  /* Canonical AI-OS DTCG tokens */",
        f'  --aios-surface-canvas: {t["surface_canvas"]};',
        f'  --aios-surface-secondary: {t["surface_secondary"]};',
        f'  --aios-surface-panel: {t["surface_panel"]};',
        f'  --aios-surface-hover: {t["surface_hover"]};',
        f'  --aios-border-hairline: {t["border_hairline"]};',
        f'  --aios-border-interactive: {t["border_interactive"]};',
        f'  --aios-border-interactive-strong: {t["border_interactive_strong"]};',
        f'  --aios-focus-ring: {t["focus_ring"]};',
        f'  --aios-focus-ring-width: {t["focus_ring_width_px"]}px;',
        f'  --aios-focus-ring-offset: {t["focus_ring_offset_px"]}px;',
        f'  --aios-text-primary: {t["text_primary"]};',
        f'  --aios-text-secondary: {t["text_secondary"]};',
        f'  --aios-text-helper: {t["text_helper"]};',
        f'  --aios-ink-on-accent: {t["ink_on_accent"]};',
        f'  --aios-accent-cyan: {t["accent_cyan"]};',
        f'  --aios-accent-violet: {t["accent_violet"]};',
        f'  --aios-accent-violet-text: {t["accent_violet_text"]};',
        f'  --aios-accent-gold: {t["accent_gold"]};',
        f'  --aios-accent-verified: {t["accent_verified"]};',
        f'  --aios-accent-amber: {t["accent_amber"]};',
        f'  --aios-accent-error: {t["accent_error"]};',
        f'  --aios-accent-error-text: {t["accent_error_text"]};',
        f'  --aios-font-sans: {t["font_sans"]};',
        f'  --aios-font-mono: {t["font_mono"]};',
        f'  --aios-body-size: {t["body_size_px"]}px;',
        f'  --aios-small-size: {t["small_size_px"]}px;',
        f'  --aios-space-unit: {t["space_unit_px"]}px;',
        f'  --aios-panel-radius: {t["panel_radius_px"]}px;',
        f'  --aios-control-radius: {t["control_radius_px"]}px;',
        f'  --aios-motion-normal: {t["motion_normal_ms"]}ms;',
        f'  --aios-motion-reduced: {t["motion_reduced_ms"]}ms;',
        f'  --aios-motion-verify-pulse: {t["motion_verify_pulse_ms"]}ms;',
        "",
        "  /* Studio Mission Control semantic aliases */",
        "  --bg: var(--aios-surface-canvas);",
        "  --surface: var(--aios-surface-panel);",
        "  --surface-hover: var(--aios-surface-hover);",
        "  --surface-sunk: var(--aios-surface-secondary);",
        "  --border: var(--aios-border-hairline);",
        "  --border-interactive: var(--aios-border-interactive);",
        "  --border-strong: var(--aios-border-interactive-strong);",
        "  --focus-ring: var(--aios-focus-ring);",
        "  --focus-ring-width: var(--aios-focus-ring-width);",
        "  --focus-ring-offset: var(--aios-focus-ring-offset);",
        "  --text: var(--aios-text-primary);",
        "  --text-soft: var(--aios-text-helper);",
        "  --text-helper: var(--aios-text-helper);",
        "  --muted: var(--aios-text-secondary);",
        "  --ink-on-accent: var(--aios-ink-on-accent);",
        "  --accent: var(--aios-accent-cyan);",
        "  --accent-strong: var(--aios-accent-cyan);",
        f'  --accent-dim: {_hex_to_rgba(t["accent_cyan"], 0.14)};',
        "  --violet: var(--aios-accent-violet);",
        "  --violet-text: var(--aios-accent-violet-text);",
        "  --gold: var(--aios-accent-gold);",
        "  --ok: var(--aios-accent-verified);",
        f'  --ok-dim: {_hex_to_rgba(t["accent_verified"], 0.14)};',
        "  --warn: var(--aios-accent-amber);",
        f'  --warn-dim: {_hex_to_rgba(t["accent_amber"], 0.14)};',
        "  --bad: var(--aios-accent-error-text);",
        "  --bad-accent: var(--aios-accent-error);",
        f'  --bad-dim: {_hex_to_rgba(t["accent_error"], 0.16)};',
        "  --indigo: var(--aios-accent-violet-text);",
        "",
        "  /* Back-compat aliases used by github-panel.js / app.js dynamic markup */",
        "  --bg-card: var(--surface);",
        "  --bg-input: var(--surface-sunk);",
        "  --cyan: var(--accent);",
        "  --emerald: var(--ok);",
        "  --amber: var(--warn);",
        "  --rose: var(--bad);",
        "",
        "  --font-sans: var(--aios-font-sans);",
        "  --font-mono: var(--aios-font-mono);",
        "  --radius: var(--aios-panel-radius);",
        "  --radius-sm: var(--aios-control-radius);",
        "  --space-unit: var(--aios-space-unit);",
        "  --motion-normal: var(--aios-motion-normal);",
        "  --motion-reduced: var(--aios-motion-reduced);",
        "  --ease: cubic-bezier(0.16, 1, 0.3, 1);",
        "}",
        "",
    ]
    return "\n".join(css_lines)


def _sync_outputs(
    outputs: list[tuple[Path, str]], *, check_only: bool
) -> list[str]:
    drifted: list[str] = []
    for path, content in outputs:
        expected = content.encode("utf-8")
        if check_only:
            if not path.is_file() or path.read_bytes() != expected:
                drifted.append(str(path))
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("wb") as stream:
            stream.write(expected)
    return drifted


def main(argv: list[str] | None = None) -> int:
    """CLI entry point supporting token generation and --check drift detection."""
    parser = argparse.ArgumentParser(description="Generate AI-OS QML and Studio CSS design tokens.")
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--qml-out", type=Path, default=DEFAULT_QML_OUT)
    parser.add_argument("--qmldir-out", type=Path, default=DEFAULT_QMLDIR_OUT)
    parser.add_argument("--css-out", type=Path, default=DEFAULT_CSS_OUT)
    parser.add_argument("--check", action="store_true", help="Verify generated outputs match DTCG source")
    args = parser.parse_args(argv)

    try:
        tokens = json.loads(args.source.read_text(encoding="utf-8"))
        validate_tokens(tokens)
        outputs = [
            (args.qml_out, render_qml(tokens)),
            (args.qmldir_out, render_qmldir()),
            (args.css_out, render_css(tokens)),
        ]
        drifted = _sync_outputs(outputs, check_only=args.check)
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    if drifted:
        print(f"FAIL: Generated token output drift detected: {', '.join(drifted)}", file=sys.stderr)
        return 1
    mode = "verified" if args.check else "generated"
    print(f"OK: {mode} {len(outputs)} token outputs from {args.source.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
