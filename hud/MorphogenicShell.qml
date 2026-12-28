import QtQuick
import QtQuick.Layouts
import QtQuick.Effects
import Quickshell
import Quickshell.Wayland
import Quickshell.Io
import "HudPresentation.js" as HudPresentation

// AI-OS v3.0 stateless Morphogenic Spatial HUD overlay (Intel iGPU, 0 MB dGPU VRAM).
// Passive overlay: WlrKeyboardFocus.None, ExclusionMode.Ignore, scoped Region hit mask.
// Exclusive focus for intent entry and Tier-3 approvals lives in IntentApprovalModal.qml.
// Primary feed: `ai-ctl hud-watch` via Quickshell.Io.Process (NDJSON stream).
// Fallback: `ai-ctl hud-state` timer with exponential backoff (2000ms -> 5000ms -> 15000ms).
ShellRoot {
    id: shellRoot

    property bool gamingYieldActive: false
    property bool reducedMotion: false
    property bool backendVerified: false
    property bool localOfflineMode: true
    property bool micActive: false
    property real voiceLevel: 0.0
    property bool fixtureMode: false
    property bool modalOpen: false
    property bool ghostPillHidden: false
    property string ghostPillAnchor: "top-right" // "top-right" | "bottom-right" | "top-left"

    property string workspaceMode: "ambient" // "ambient" | "active" | "focused"
    property string coreState: "idle"        // idle | listening | planning | executing | waiting_approval | completed | tainted | failed_offline | gaming
    property string cancelState: "none"      // "none" | "cancelling" | "unknown"

    property int taintMask: 0
    property real elapsedSeconds: 0.0
    property uint schemaVersion: 1
    property ulong seq: 0
    property var presentation: HudPresentation.blank()
    property var cancellation: ({ requestId: "", requestSeq: -1, state: "none", deadline: 0 })
    property double lastHudContact: 0
    readonly property bool decisionTransportAvailable: false
    property bool approvalDismissed: false
    property string activeProfile: "unknown"
    property bool acOnline: true
    property string a2uiSceneType: "idle"
    property int a2uiSceneTransitionMs: 300
    property string a2uiSceneData: "{}"
    property string primaryPanel: "tasks"
    property var visiblePanels: ["project", "preview", "tasks", "system"]
    property var activeLinks: []

    // Tier-3 approval payload (authoritative backend data only)
    property string approvalActor: "system_gate"
    property string approvalVerb: ""
    property string approvalScope: ""
    property string approvalTarget: ""
    property string approvalDiff: ""

    // QUBO / telemetry metrics
    property real quboEnergy: 0.0
    property uint quboIterations: 0
    property ulong quboSolveTimeUs: 0
    property bool quboConverged: false
    property string taintDetailsJson: "[]"

    // Exponential backoff state for polling fallback
    property int retryInterval: 2000
    property int consecutiveFailures: 0

    // Quickshell per-instance IPC: presentation only, never daemon authorization.
    function applyHotkey(action) {
        var next = HudPresentation.hotkeyAction(action, shellRoot.gamingYieldActive,
            shellRoot.workspaceMode, shellRoot.ghostPillHidden);
        shellRoot.workspaceMode = next.mode;
        shellRoot.ghostPillHidden = next.hidden;
        return next.status;
    }

    IpcHandler {
        target: "aiosHud"
        function restore(): string { return shellRoot.applyHotkey("restore"); }
        function toggleGhostPill(): string { return shellRoot.applyHotkey("toggleGhostPill"); }
    }

    function panelVisible(panelKey) {
        if (shellRoot.workspaceMode !== "active") {
            return false;
        }
        return shellRoot.visiblePanels.indexOf(panelKey) !== -1;
    }

    function cycleGhostPillAnchor() {
        if (shellRoot.ghostPillAnchor === "top-right") {
            shellRoot.ghostPillAnchor = "bottom-right";
        } else if (shellRoot.ghostPillAnchor === "bottom-right") {
            shellRoot.ghostPillAnchor = "top-left";
        } else {
            shellRoot.ghostPillAnchor = "top-right";
        }
    }

    function resolveCoreState(sceneType, verified) {
        if (shellRoot.gamingYieldActive) {
            return "gaming";
        }
        if (shellRoot.consecutiveFailures >= 2) {
            return "failed_offline";
        }
        if (sceneType === "waiting_approval") {
            return "waiting_approval";
        }
        if (sceneType === "listening" || shellRoot.micActive) {
            return "listening";
        }
        if (sceneType === "planning") {
            return "planning";
        }
        if (sceneType === "executing") {
            return "executing";
        }
        if (sceneType === "tainted" && shellRoot.taintMask > 0) {
            return "tainted";
        }
        if (sceneType === "completed" && verified === true) {
            return "completed";
        }
        if (sceneType === "failed" || sceneType === "offline") {
            return "failed_offline";
        }
        return "idle";
    }

    function parseSceneMetadata(parsed) {
        if (parsed.mode === "ambient" || parsed.mode === "active" || parsed.mode === "focused") {
            shellRoot.workspaceMode = parsed.mode;
        }
        if (typeof parsed.primaryPanel === "string" && parsed.primaryPanel.length > 0) {
            shellRoot.primaryPanel = parsed.primaryPanel;
        }
        if (Array.isArray(parsed.panels)) {
            shellRoot.visiblePanels = parsed.panels.slice(0, 4);
        }
        if (Array.isArray(parsed.links)) {
            shellRoot.activeLinks = parsed.links;
        } else {
            shellRoot.activeLinks = [];
        }
        shellRoot.backendVerified = shellRoot.presentation.verified;
        shellRoot.localOfflineMode = parsed.localOffline !== false;
        shellRoot.micActive = parsed.micActive === true;
        shellRoot.voiceLevel = typeof parsed.voiceLevel === "number" ? parsed.voiceLevel : 0.0;
        shellRoot.cancellation = HudPresentation.cancelStatus(
            shellRoot.cancellation, HudPresentation.requestId(parsed.requestId),
            parsed.cancelRequestSeq === shellRoot.presentation.lastSeq ? parsed.cancelRequestSeq : -1,
            parsed.cancelState, parsed.cancellationReceipt, Date.now(), 5000, shellRoot.presentation.lastSeq);
        shellRoot.cancelState = shellRoot.cancellation.state === "acknowledged" ? "none" : shellRoot.cancellation.state;
        if (shellRoot.cancellation.requestId === parsed.requestId &&
                shellRoot.cancellation.state !== "none") shellRoot.backendVerified = false;
        var approval = shellRoot.presentation.approval;
        shellRoot.approvalActor = approval ? String(approval.actor ?? "system_gate") : "system_gate";
        shellRoot.approvalVerb = approval ? String(approval.verb ?? "") : "";
        shellRoot.approvalScope = approval ? String(approval.scope ?? "") : "";
        shellRoot.approvalTarget = approval ? String(approval.target ?? "") : "";
        shellRoot.approvalDiff = approval ? String(approval.diff ?? "") : "";
    }

    Timer {
        interval: 250
        repeat: true
        running: shellRoot.cancelState === "cancelling"
        onTriggered: {
            shellRoot.cancellation = HudPresentation.cancelStatus(
                shellRoot.cancellation, shellRoot.cancellation.requestId, shellRoot.cancellation.requestSeq,
                "cancelling", null, Date.now(), 5000, -1);
            shellRoot.cancelState = shellRoot.cancellation.state;
        }
    }

    // ── Reduced-motion sync with xdg-desktop-portal 1.21+ ──
    Process {
        id: reducedMotionProcess
        command: ["gdbus", "call", "--session", "--dest", "org.freedesktop.portal.Desktop",
            "--object-path", "/org/freedesktop/portal/desktop", "--method",
            "org.freedesktop.portal.Settings.Read", "org.freedesktop.appearance", "reduced-motion"]
        stdout: StdioCollector {
            onStreamFinished: shellRoot.reducedMotion = text.indexOf("uint32 1") !== -1
        }
    }

    Timer {
        interval: 30000
        running: !shellRoot.fixtureMode
        repeat: true
        triggeredOnStart: true
        onTriggered: reducedMotionProcess.running = true
    }

    Process {
        id: hudWatchProcess
        command: ["ai-ctl", "hud-watch"]
        running: !shellRoot.fixtureMode
        stdout: SplitParser {
            onRead: line => shellRoot.applyHudStateLine(line)
        }
        onExited: (exitCode, exitStatus) => shellRoot.handleWatchFailure()
    }

    Timer {
        id: hudStateTimer
        interval: shellRoot.retryInterval
        running: !shellRoot.fixtureMode
        repeat: true
        triggeredOnStart: true
        onTriggered: hudStateProcess.running = true
    }

    Process {
        id: hudStateProcess
        command: ["ai-ctl", "hud-state"]
        stdout: StdioCollector { id: pollOutput }
        onExited: (exitCode, exitStatus) => {
            if (exitCode === 0 && pollOutput.text.trim()) {
                shellRoot.applyHudStateLine(pollOutput.text.trim());
            } else {
                shellRoot.handlePollFailure();
            }
        }
    }

    function applyHudStateLine(line) {
        var oldId = shellRoot.presentation.activeId;
        var event = HudPresentation.decode(line, shellRoot.presentation);
        if (event.kind === "invalid") {
            shellRoot.presentation = event.next;
            shellRoot.handlePollFailure();
            return;
        }
        // Cached poll responses and heartbeats never reapply completion or clear failure counts.
        if (event.kind !== "snapshot") {
            if ((event.kind === "heartbeat" || event.kind === "duplicate") && shellRoot.consecutiveFailures === 0)
                shellRoot.lastHudContact = Date.now();
            return;
        }
        shellRoot.lastHudContact = Date.now();
        shellRoot.presentation = event.next;
        var state = event.state;
        if (oldId !== event.next.activeId) shellRoot.approvalDismissed = false;
        shellRoot.gamingYieldActive = state.gamingYieldActive;
        if (shellRoot.gamingYieldActive) shellRoot.modalOpen = false;
        shellRoot.taintMask = state.taintMask ?? 0;
        shellRoot.elapsedSeconds = state.elapsedSeconds ?? 0.0;
        shellRoot.activeProfile = state.activeProfile ?? "unknown";
        shellRoot.acOnline = state.acOnline !== false;
        shellRoot.a2uiSceneType = state.a2uiScene.sceneType;
        shellRoot.a2uiSceneTransitionMs = state.a2uiScene.transitionMs ?? 300;
        shellRoot.a2uiSceneData = state.a2uiScene.sceneData;
        shellRoot.quboEnergy = state.quboMetrics?.energy ?? 0.0;
        shellRoot.quboIterations = state.quboMetrics?.iterations ?? 0;
        shellRoot.quboSolveTimeUs = state.quboMetrics?.solveTimeUs ?? 0;
        shellRoot.quboConverged = state.quboMetrics?.converged ?? false;
        shellRoot.taintDetailsJson = JSON.stringify(state.taintDetails ?? []);
        shellRoot.parseSceneMetadata(event.metadata);
        shellRoot.handleWatchSuccess();
        shellRoot.coreState = shellRoot.resolveCoreState(shellRoot.a2uiSceneType, shellRoot.backendVerified);
        if (shellRoot.coreState === "waiting_approval" && !event.next.approval) {
            shellRoot.coreState = "failed_offline";
            shellRoot.modalOpen = false;
            shellRoot.cancelState = "unknown";
        }
    }

    Timer {
        interval: 1000
        repeat: true
        running: !shellRoot.fixtureMode && shellRoot.lastHudContact > 0 && shellRoot.consecutiveFailures === 0
        onTriggered: {
            if (Date.now() - shellRoot.lastHudContact > 15000) shellRoot.handlePollFailure();
        }
    }

    function handleWatchSuccess() {
        shellRoot.consecutiveFailures = 0;
        shellRoot.retryInterval = 2000;
    }

    function handleWatchFailure() {
        shellRoot.handlePollFailure();
    }

    function handlePollFailure() {
        shellRoot.presentation = HudPresentation.invalidate(shellRoot.presentation);
        shellRoot.backendVerified = false;
        shellRoot.approvalActor = "system_gate";
        shellRoot.approvalVerb = "";
        shellRoot.approvalScope = "";
        shellRoot.approvalTarget = "";
        shellRoot.approvalDiff = "";
        shellRoot.modalOpen = false;
        shellRoot.consecutiveFailures++;
        shellRoot.retryInterval = shellRoot.consecutiveFailures === 1 ? 5000 : 15000;
        shellRoot.coreState = shellRoot.gamingYieldActive ? "gaming" : "failed_offline";
        if (shellRoot.cancelState === "cancelling") {
            shellRoot.cancellation = { requestId: shellRoot.cancellation.requestId, requestSeq: shellRoot.cancellation.requestSeq, state: "unknown", deadline: 0 };
            shellRoot.cancelState = "unknown";
        }
    }

    FrameAnimation {
        running: !shellRoot.gamingYieldActive && !shellRoot.reducedMotion
        onTriggered: shellRoot.elapsedSeconds += frameTime
    }

    // ── Passive multi-monitor overlay (never steals keyboard focus) ──
    Variants {
        model: Quickshell.screens

        delegate: PanelWindow {
            id: root
            required property var modelData
            screen: modelData

            // Compatibility mirror properties on PanelWindow
            readonly property bool gamingYieldActive: shellRoot.gamingYieldActive
            readonly property int taintMask: shellRoot.taintMask
            readonly property real elapsedSeconds: shellRoot.elapsedSeconds
            readonly property string coreState: shellRoot.coreState
            readonly property string workspaceMode: shellRoot.workspaceMode

            visible: HudPresentation.overlayVisible(shellRoot.gamingYieldActive,
                shellRoot.workspaceMode, shellRoot.ghostPillHidden)
            color: "transparent"

            anchors {
                top: true
                bottom: true
                left: true
                right: true
            }

            WlrLayershell {
                layer: WlrLayer.Overlay
                exclusionMode: ExclusionMode.Ignore
                keyboardFocus: WlrKeyboardFocus.None
            }

            // Scoped hit-testing: only the active visible pill/panel captures pointer events.
            mask: Region {
                item: shellRoot.workspaceMode === "focused"
                    ? ghostPill
                    : (shellRoot.workspaceMode === "active" ? activeWorkspace : membraneCard)
            }

            // 4px-inset blur region avoids wl_region rounded-corner aliasing.
            BackgroundEffect.blurRegion: Region {
                x: shellRoot.workspaceMode === "ambient" && !shellRoot.gamingYieldActive ? membraneCard.x + 4 : 0
                y: shellRoot.workspaceMode === "ambient" && !shellRoot.gamingYieldActive ? membraneCard.y + 4 : 0
                width: shellRoot.workspaceMode === "ambient" && !shellRoot.gamingYieldActive ? Math.max(0, membraneCard.width - 8) : 0
                height: shellRoot.workspaceMode === "ambient" && !shellRoot.gamingYieldActive ? Math.max(0, membraneCard.height - 8) : 0
            }

            Item {
                id: screenRoot
                anchors.fill: parent

                // Explicit fixture watermark (only when opt-in fixtureMode is enabled)
                Rectangle {
                    visible: shellRoot.fixtureMode
                    anchors.top: parent.top
                    anchors.horizontalCenter: parent.horizontalCenter
                    anchors.topMargin: 12
                    height: 26
                    width: fixtureText.implicitWidth + 20
                    radius: AiosTokens.controlRadius
                    color: AiosTokens.accentGold

                    Text {
                        id: fixtureText
                        anchors.centerIn: parent
                        text: "■ FIXTURE — NOT LIVE DAEMON"
                        color: AiosTokens.inkOnAccent
                        font.family: AiosTokens.fontMono
                        font.pixelSize: AiosTokens.smallSize
                        font.bold: true
                    }
                }

                // ── MODE 1: AMBIENT (quiet cyan core, intent/PTT triggers, waveform only when listening) ──
                Item {
                    id: membraneCard
                    visible: shellRoot.workspaceMode === "ambient" && !shellRoot.gamingYieldActive
                    width: 380
                    height: 88
                    anchors.top: parent.top
                    anchors.right: parent.right
                    anchors.margins: 16

                    Rectangle {
                        anchors.fill: parent
                        radius: AiosTokens.panelRadius
                        color: AiosTokens.surfacePanel
                        border.width: 1
                        border.color: shellRoot.taintMask > 0 ? AiosTokens.accentAmber : AiosTokens.borderInteractive
                    }

                    // Single green pulse ONLY after backend verification
                    Rectangle {
                        id: verifyPulseRing
                        visible: HudPresentation.pulseVisible(shellRoot.gamingYieldActive, shellRoot.reducedMotion,
                            shellRoot.backendVerified, shellRoot.coreState === "completed")
                        anchors.fill: parent
                        radius: AiosTokens.panelRadius
                        color: "transparent"
                        border.width: 2
                        border.color: AiosTokens.accentVerified

                        SequentialAnimation on opacity {
                            running: verifyPulseRing.visible
                            loops: 1
                            NumberAnimation { from: 0.9; to: 0.0; duration: AiosTokens.motionVerifyPulseMs }
                        }
                    }

                    RowLayout {
                        anchors.fill: parent
                        anchors.margins: 10
                        spacing: 12

                        Item {
                            Layout.preferredWidth: 64
                            Layout.preferredHeight: 64

                            ShaderEffect {
                                anchors.fill: parent
                                property real uTime: shellRoot.elapsedSeconds
                                property real uTaintMask: shellRoot.taintMask
                                property vector2d uResolution: Qt.vector2d(width, height)
                                property real uQuboEnergy: shellRoot.quboEnergy
                                property uint uQuboIterations: shellRoot.quboIterations
                                property real uSceneTransitionMs: shellRoot.a2uiSceneTransitionMs
                                fragmentShader: "shaders/morphogenic_membrane.frag.qsb"
                            }
                        }

                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: 4

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 8

                                Text {
                                    text: shellRoot.cancelState === "unknown" ? "Result unknown. Please check for yourself."
                                        : AiosTokens.stateIcon(shellRoot.coreState) + " " + AiosTokens.stateLabel(shellRoot.coreState)
                                    color: AiosTokens.stateTextColor(shellRoot.coreState)
                                    font.family: AiosTokens.fontSans
                                    font.pixelSize: AiosTokens.bodySize
                                    font.bold: true
                                }

                                Text {
                                    text: shellRoot.localOfflineMode ? "Local" : "Edge"
                                    color: AiosTokens.textHelper
                                    font.family: AiosTokens.fontMono
                                    font.pixelSize: 11
                                }
                            }

                            // Waveform appears strictly during active voice listening
                            Row {
                                visible: shellRoot.coreState === "listening"
                                spacing: 3
                                height: 14

                                Repeater {
                                    model: 8
                                    Rectangle {
                                        width: 4
                                        radius: 2
                                        anchors.verticalCenter: parent.verticalCenter
                                        color: AiosTokens.accentCyan
                                        height: Math.max(4, Math.min(14, 4 + shellRoot.voiceLevel * (6 + (index % 3) * 3)))
                                    }
                                }
                            }

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 6

                                Rectangle {
                                    height: 24
                                    Layout.fillWidth: true
                                    radius: AiosTokens.controlRadius
                                    color: AiosTokens.accentCyan

                                    Text {
                                        anchors.centerIn: parent
                                        text: "◎ Intent preview"
                                        color: AiosTokens.inkOnAccent
                                        font.family: AiosTokens.fontSans
                                        font.pixelSize: 11
                                        font.bold: true
                                    }

                                    MouseArea {
                                        anchors.fill: parent
                                        onClicked: shellRoot.modalOpen = true
                                    }
                                }

                                Rectangle {
                                    height: 24
                                    width: 104
                                    radius: AiosTokens.controlRadius
                                    color: shellRoot.micActive ? AiosTokens.accentCyan : AiosTokens.surfaceSecondary
                                    border.width: 1
                                    border.color: AiosTokens.borderInteractive

                                    Text {
                                        anchors.centerIn: parent
                                        text: shellRoot.micActive ? "Mic active" : "PTT unavailable"
                                        color: shellRoot.micActive ? AiosTokens.inkOnAccent : AiosTokens.textPrimary
                                        font.family: AiosTokens.fontMono
                                        font.pixelSize: 11
                                    }

                                }

                                Rectangle {
                                    height: 24
                                    width: 30
                                    radius: AiosTokens.controlRadius
                                    color: AiosTokens.surfaceSecondary
                                    border.width: 1
                                    border.color: AiosTokens.borderInteractive

                                    Text {
                                        anchors.centerIn: parent
                                        text: "–"
                                        color: AiosTokens.textPrimary
                                        font.family: AiosTokens.fontMono
                                        font.pixelSize: 12
                                    }

                                    MouseArea {
                                        anchors.fill: parent
                                        onClicked: shellRoot.workspaceMode = "focused"
                                    }
                                }
                            }
                        }
                    }

                    Item {
                        id: interactiveCard
                        anchors.fill: parent
                    }
                }

                // ── MODE 2: ACTIVE (7.5s default composition: 1–4 contextual flat panels) ──
                Item {
                    id: activeWorkspace
                    visible: shellRoot.workspaceMode === "active" && !shellRoot.gamingYieldActive
                    width: Math.min(parent.width - 64, 960)
                    height: Math.min(parent.height - 96, 540)
                    anchors.centerIn: parent

                    // Connection filaments drawn ONLY for real sceneData.links relationships
                    Canvas {
                        id: filamentCanvas
                        visible: !shellRoot.reducedMotion && shellRoot.activeLinks.length > 0
                        anchors.fill: parent
                        onPaint: {
                            var ctx = getContext("2d");
                            ctx.clearRect(0, 0, width, height);
                            ctx.strokeStyle = AiosTokens.borderInteractive;
                            ctx.lineWidth = 1;
                            for (var i = 0; i < shellRoot.activeLinks.length; i++) {
                                var link = shellRoot.activeLinks[i];
                                if (typeof link !== "object" || link === null) continue;
                                ctx.beginPath();
                                ctx.moveTo(width * 0.5, height * 0.5);
                                ctx.lineTo(
                                    link.to === "project" || link.to === "tasks" ? width * 0.25 : width * 0.75,
                                    link.to === "project" || link.to === "preview" ? height * 0.28 : height * 0.72
                                );
                                ctx.stroke();
                            }
                        }
                    }

                    GridLayout {
                        anchors.fill: parent
                        columns: 2
                        rowSpacing: AiosTokens.spaceUnit * 2
                        columnSpacing: AiosTokens.spaceUnit * 2

                        // Panel 1: Project Context
                        Rectangle {
                            id: projectPanel
                            visible: shellRoot.panelVisible("project")
                            Layout.fillWidth: true
                            Layout.fillHeight: true
                            radius: AiosTokens.panelRadius
                            color: AiosTokens.surfacePanel
                            border.width: shellRoot.primaryPanel === "project" ? 2 : 1
                            border.color: shellRoot.primaryPanel === "project" ? AiosTokens.accentCyan : AiosTokens.borderHairline

                            ColumnLayout {
                                anchors.fill: parent
                                anchors.margins: 16
                                spacing: 8

                                Text {
                                    text: "◈ Project Context"
                                    color: AiosTokens.textPrimary
                                    font.family: AiosTokens.fontSans
                                    font.pixelSize: AiosTokens.bodySize
                                    font.bold: true
                                }
                                Text {
                                    text: "Profile: " + shellRoot.activeProfile + (shellRoot.acOnline ? " · AC" : " · Battery")
                                    color: AiosTokens.textHelper
                                    font.family: AiosTokens.fontMono
                                    font.pixelSize: AiosTokens.smallSize
                                }
                            }
                        }

                        // Panel 2: Live Preview
                        Rectangle {
                            id: previewPanel
                            visible: shellRoot.panelVisible("preview")
                            Layout.fillWidth: true
                            Layout.fillHeight: true
                            radius: AiosTokens.panelRadius
                            color: AiosTokens.surfacePanel
                            border.width: shellRoot.primaryPanel === "preview" ? 2 : 1
                            border.color: shellRoot.primaryPanel === "preview" ? AiosTokens.accentCyan : AiosTokens.borderHairline

                            ColumnLayout {
                                anchors.fill: parent
                                anchors.margins: 16
                                spacing: 8

                                Text {
                                    text: "◉ Live Preview"
                                    color: AiosTokens.textPrimary
                                    font.family: AiosTokens.fontSans
                                    font.pixelSize: AiosTokens.bodySize
                                    font.bold: true
                                }
                                Text {
                                    text: "Scene: " + shellRoot.a2uiSceneType
                                    color: AiosTokens.textHelper
                                    font.family: AiosTokens.fontMono
                                    font.pixelSize: AiosTokens.smallSize
                                }
                            }
                        }

                        // Panel 3: Active Tasks
                        Rectangle {
                            id: tasksPanel
                            visible: shellRoot.panelVisible("tasks")
                            Layout.fillWidth: true
                            Layout.fillHeight: true
                            radius: AiosTokens.panelRadius
                            color: AiosTokens.surfacePanel
                            border.width: shellRoot.primaryPanel === "tasks" ? 2 : 1
                            border.color: shellRoot.primaryPanel === "tasks" ? AiosTokens.accentCyan : AiosTokens.borderHairline

                            ColumnLayout {
                                anchors.fill: parent
                                anchors.margins: 16
                                spacing: 8

                                Text {
                                    text: "▶ Active Tasks"
                                    color: AiosTokens.textPrimary
                                    font.family: AiosTokens.fontSans
                                    font.pixelSize: AiosTokens.bodySize
                                    font.bold: true
                                }
                                Text {
                                    text: shellRoot.cancelState === "unknown" ? "Result unknown. Please check for yourself."
                                        : AiosTokens.stateIcon(shellRoot.coreState) + " " + AiosTokens.stateLabel(shellRoot.coreState)
                                    color: AiosTokens.stateTextColor(shellRoot.coreState)
                                    font.family: AiosTokens.fontMono
                                    font.pixelSize: AiosTokens.smallSize
                                }
                            }
                        }

                        // Panel 4: System & Security
                        Rectangle {
                            id: systemPanel
                            visible: shellRoot.panelVisible("system")
                            Layout.fillWidth: true
                            Layout.fillHeight: true
                            radius: AiosTokens.panelRadius
                            color: AiosTokens.surfacePanel
                            border.width: shellRoot.taintMask > 0 ? 2 : (shellRoot.primaryPanel === "system" ? 2 : 1)
                            border.color: shellRoot.taintMask > 0
                                ? AiosTokens.accentAmber
                                : (shellRoot.primaryPanel === "system" ? AiosTokens.accentCyan : AiosTokens.borderHairline)

                            ColumnLayout {
                                anchors.fill: parent
                                anchors.margins: 16
                                spacing: 8

                                Text {
                                    text: "◆ System & Security"
                                    color: AiosTokens.textPrimary
                                    font.family: AiosTokens.fontSans
                                    font.pixelSize: AiosTokens.bodySize
                                    font.bold: true
                                }
                                Text {
                                    text: shellRoot.taintMask > 0
                                        ? "◆ External / Tainted (Read-Only Quarantine · mask " + shellRoot.taintMask + ")"
                                        : "✓ Untainted · Local sovereign mode"
                                    color: shellRoot.taintMask > 0 ? AiosTokens.accentAmber : AiosTokens.accentVerified
                                    font.family: AiosTokens.fontMono
                                    font.pixelSize: AiosTokens.smallSize
                                    wrapMode: Text.WordWrap
                                    Layout.fillWidth: true
                                }
                                Text {
                                    text: "QUBO: " + shellRoot.quboIterations + " it · " + shellRoot.quboSolveTimeUs + " us"
                                    color: AiosTokens.textHelper
                                    font.family: AiosTokens.fontMono
                                    font.pixelSize: AiosTokens.smallSize
                                }
                            }
                        }
                    }
                }

                // ── MODE 3: FOCUSED (compact Ghost Pill with reposition/hide + global restore) ──
                Rectangle {
                    id: ghostPill
                    visible: shellRoot.workspaceMode === "focused" && !shellRoot.gamingYieldActive && !shellRoot.ghostPillHidden
                    height: 36
                    width: ghostRow.implicitWidth + 20
                    radius: 18
                    color: AiosTokens.surfacePanel
                    border.width: 1
                    border.color: shellRoot.taintMask > 0 ? AiosTokens.accentAmber : AiosTokens.borderInteractiveStrong
                    anchors.top: shellRoot.ghostPillAnchor !== "bottom-right" ? parent.top : undefined
                    anchors.bottom: shellRoot.ghostPillAnchor === "bottom-right" ? parent.bottom : undefined
                    anchors.right: shellRoot.ghostPillAnchor !== "top-left" ? parent.right : undefined
                    anchors.left: shellRoot.ghostPillAnchor === "top-left" ? parent.left : undefined
                    anchors.margins: 16

                    RowLayout {
                        id: ghostRow
                        anchors.centerIn: parent
                        spacing: 8

                        Text {
                            text: shellRoot.cancelState === "unknown" ? "Result unknown. Please check for yourself."
                                        : AiosTokens.stateIcon(shellRoot.coreState) + " " + AiosTokens.stateLabel(shellRoot.coreState)
                            color: AiosTokens.stateTextColor(shellRoot.coreState)
                            font.family: AiosTokens.fontMono
                            font.pixelSize: AiosTokens.smallSize
                            font.bold: true

                            MouseArea {
                                anchors.fill: parent
                                onClicked: shellRoot.modalOpen = true
                            }
                        }

                        Text {
                            text: "⇄"
                            color: AiosTokens.textHelper
                            font.family: AiosTokens.fontMono
                            font.pixelSize: 12

                            MouseArea {
                                anchors.fill: parent
                                onClicked: shellRoot.cycleGhostPillAnchor()
                            }
                        }

                        Text {
                            text: "×"
                            color: AiosTokens.textHelper
                            font.family: AiosTokens.fontMono
                            font.pixelSize: 12

                            MouseArea {
                                anchors.fill: parent
                                onClicked: shellRoot.ghostPillHidden = true
                            }
                        }
                    }
                }
            }
        }
    }

    // ── Exclusive-focus modal surface (intent entry & Tier-3 Approval Card) ──
    IntentApprovalModal {
        open: HudPresentation.modalVisible(shellRoot.gamingYieldActive, shellRoot.modalOpen,
            shellRoot.coreState === "waiting_approval" && !shellRoot.approvalDismissed)
        approvalActive: shellRoot.coreState === "waiting_approval"
        decisionTransportAvailable: shellRoot.decisionTransportAvailable
        localOfflineMode: shellRoot.localOfflineMode
        micActive: shellRoot.micActive
        reducedMotion: shellRoot.reducedMotion
        fixtureMode: shellRoot.fixtureMode
        taintMask: shellRoot.taintMask
        taintDetailsJson: shellRoot.taintDetailsJson
        activeProfile: shellRoot.activeProfile
        approvalActor: shellRoot.approvalActor
        approvalVerb: shellRoot.approvalVerb
        approvalScope: shellRoot.approvalScope
        approvalTarget: shellRoot.approvalTarget
        approvalDiff: shellRoot.approvalDiff
        cancelState: shellRoot.cancelState
        onCloseRequested: {
            shellRoot.modalOpen = false;
            shellRoot.approvalDismissed = true;
            shellRoot.ghostPillHidden = false;
            shellRoot.workspaceMode = "focused";
        }
        onIntentSubmitted: {
            shellRoot.modalOpen = false;
        }
        // No daemon approve/edit/deny RPC exists. Do not synthesize acknowledgement.
        onApproveRequested: shellRoot.cancelState = "unknown"
        onEditRequested: shellRoot.cancelState = "unknown"
        onDenyRequested: shellRoot.cancelState = "unknown"
    }
}
