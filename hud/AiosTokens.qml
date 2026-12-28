// GENERATED FROM tokens/aios-dtcg.json by scripts/generate_ui_tokens.py — DO NOT EDIT BY HAND.
pragma Singleton
import QtQuick

QtObject {
    id: tokens

    // Surfaces
    readonly property color surfaceCanvas: "#03090D"
    readonly property color surfaceSecondary: "#07141C"
    readonly property color surfacePanel: "#101F29"
    readonly property color surfaceHover: "#162A37"

    // Borders & Focus
    readonly property color borderHairline: "#234552"
    readonly property color borderInteractive: "#417588"
    readonly property color borderInteractiveStrong: "#488095"
    readonly property color focusRing: "#55E5FF"
    readonly property int focusRingWidth: 2
    readonly property int focusRingOffset: 2

    // Text & Ink (dark ink mandatory on solid accent fills)
    readonly property color textPrimary: "#E5F4FA"
    readonly property color textSecondary: "#92ACB9"
    readonly property color textHelper: "#A6BFCC"
    readonly property color inkOnAccent: "#03090D"

    // Accents
    readonly property color accentCyan: "#55E5FF"
    readonly property color accentViolet: "#9286FF"
    readonly property color accentVioletText: "#B5ADFF"
    readonly property color accentGold: "#F2CA83"
    readonly property color accentVerified: "#44E59B"
    readonly property color accentAmber: "#FFB547"
    readonly property color accentError: "#FF596F"
    readonly property color accentErrorText: "#FF8F9E"

    // Typography, Spacing & Motion
    readonly property string fontSans: "Inter"
    readonly property string fontMono: "JetBrains Mono"
    readonly property int bodySize: 14
    readonly property int smallSize: 12
    readonly property int spaceUnit: 8
    readonly property int panelRadius: 14
    readonly property int controlRadius: 8
    readonly property int motionNormalMs: 220
    readonly property int motionReducedMs: 0
    readonly property int motionVerifyPulseMs: 420

    readonly property var stateLabels: ({
        "idle": "Ready",
        "listening": "Listening",
        "planning": "Planning",
        "executing": "Executing",
        "waiting_approval": "Approval Required",
        "completed": "Verified",
        "tainted": "External / Tainted",
        "failed_offline": "Offline / Failed",
        "gaming": "Gaming Yield"
    })
    readonly property var stateIcons: ({
        "idle": "◎",
        "listening": "◉",
        "planning": "◈",
        "executing": "▶",
        "waiting_approval": "▲",
        "completed": "✓",
        "tainted": "◆",
        "failed_offline": "✕",
        "gaming": "■"
    })

    function stateLabel(stateKey) {
        return stateLabels[stateKey] !== undefined ? stateLabels[stateKey] : stateLabels["idle"];
    }

    function stateIcon(stateKey) {
        return stateIcons[stateKey] !== undefined ? stateIcons[stateKey] : stateIcons["idle"];
    }

    function stateColor(stateKey) {
        switch (stateKey) {
        case "idle": return accentCyan;
        case "listening": return accentCyan;
        case "planning": return accentViolet;
        case "executing": return accentCyan;
        case "waiting_approval": return accentAmber;
        case "completed": return accentVerified;
        case "tainted": return accentAmber;
        case "failed_offline": return accentError;
        case "gaming": return accentGold;
        default: return accentCyan;
        }
    }

    function stateTextColor(stateKey) {
        switch (stateKey) {
        case "idle": return accentCyan;
        case "listening": return accentCyan;
        case "planning": return accentVioletText;
        case "executing": return accentCyan;
        case "waiting_approval": return accentAmber;
        case "completed": return accentVerified;
        case "tainted": return accentAmber;
        case "failed_offline": return accentErrorText;
        case "gaming": return accentGold;
        default: return accentCyan;
        }
    }
}
