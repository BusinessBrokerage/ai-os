import QtQuick
import QtQuick.Layouts
import Quickshell
import Quickshell.Wayland

// Separate exclusive-focus modal for keyboard intent entry, Tier-3 human approval,
// and cancellation uncertainty reporting. Mounted closed so it never steals focus
// while the passive MorphogenicShell overlay is active or hidden.
PanelWindow {
    id: modalRoot

    property bool open: false
    property bool approvalActive: false
    property bool decisionTransportAvailable: false
    readonly property bool decisionEnabled: approvalActive && decisionTransportAvailable
    property bool localOfflineMode: true
    property bool micActive: false
    property bool reducedMotion: false
    property bool fixtureMode: false
    property int taintMask: 0
    property string taintDetailsJson: "[]"
    property string activeProfile: "unknown"
    property string approvalActor: "system_gate"
    property string approvalVerb: ""
    property string approvalScope: ""
    property string approvalTarget: ""
    property string approvalDiff: ""
    property string cancelState: "none" // "none" | "cancelling" | "unknown"

    signal closeRequested()
    signal intentSubmitted(string intentText)
    signal pushToTalkToggled()
    signal approveRequested()
    signal editRequested()
    signal denyRequested()
    signal cancelRequested()

    visible: modalRoot.open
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
        keyboardFocus: modalRoot.open && (!modalRoot.approvalActive || modalRoot.decisionEnabled)
            ? WlrKeyboardFocus.Exclusive : WlrKeyboardFocus.None
    }

    onVisibleChanged: {
        if (visible && !approvalActive) {
            intentField.forceActiveFocus();
        } else if (visible && decisionEnabled) {
            denyButton.forceActiveFocus();
        }
    }

    Rectangle {
        id: scrim
        anchors.fill: parent
        color: "#B803090D"

        MouseArea {
            anchors.fill: parent
            onClicked: {
                if (!modalRoot.approvalActive || !modalRoot.decisionEnabled) {
                    modalRoot.closeRequested();
                }
            }
        }
    }

    Item {
        id: cardHost
        anchors.centerIn: parent
        width: Math.min(parent.width - 48, 640)
        implicitHeight: cardColumn.implicitHeight + 40
        height: implicitHeight

        Keys.onEscapePressed: {
            if (!modalRoot.approvalActive || !modalRoot.decisionEnabled) {
                modalRoot.closeRequested();
            } else {
                modalRoot.denyRequested();
            }
        }

        Rectangle {
            id: cardSurface
            anchors.fill: parent
            radius: AiosTokens.panelRadius
            color: AiosTokens.surfacePanel
            border.width: modalRoot.approvalActive ? 2 : 1
            border.color: modalRoot.approvalActive ? AiosTokens.accentAmber : AiosTokens.borderInteractiveStrong

            ColumnLayout {
                id: cardColumn
                anchors.fill: parent
                anchors.margins: 20
                spacing: AiosTokens.spaceUnit * 2

                // Explicit fixture watermark (only in opt-in preview mode)
                Rectangle {
                    visible: modalRoot.fixtureMode
                    Layout.fillWidth: true
                    height: 28
                    radius: AiosTokens.controlRadius
                    color: AiosTokens.accentGold

                    Text {
                        anchors.centerIn: parent
                        text: "■ FIXTURE — NOT LIVE DAEMON"
                        color: AiosTokens.inkOnAccent
                        font.family: AiosTokens.fontMono
                        font.pixelSize: AiosTokens.smallSize
                        font.bold: true
                    }
                }

                // Header row with CVD icon + label + offline/mic badges
                RowLayout {
                    Layout.fillWidth: true
                    spacing: AiosTokens.spaceUnit

                    Text {
                        text: modalRoot.approvalActive
                            ? AiosTokens.stateIcon("waiting_approval") + " Approval Required — Tier 3"
                            : AiosTokens.stateIcon("idle") + " Express Intent"
                        color: modalRoot.approvalActive ? AiosTokens.accentAmber : AiosTokens.textPrimary
                        font.family: AiosTokens.fontSans
                        font.pixelSize: 16
                        font.bold: true
                        Layout.fillWidth: true
                    }

                    Rectangle {
                        height: 24
                        implicitWidth: offlineLabel.implicitWidth + 16
                        width: implicitWidth
                        radius: AiosTokens.controlRadius
                        color: AiosTokens.surfaceSecondary
                        border.width: 1
                        border.color: AiosTokens.borderInteractive

                        Text {
                            id: offlineLabel
                            anchors.centerIn: parent
                            text: modalRoot.localOfflineMode ? "◎ Local / Offline" : "◉ Edge Optional"
                            color: AiosTokens.textHelper
                            font.family: AiosTokens.fontMono
                            font.pixelSize: 11
                        }
                    }

                    Rectangle {
                        height: 24
                        implicitWidth: micLabel.implicitWidth + 16
                        width: implicitWidth
                        radius: AiosTokens.controlRadius
                        color: modalRoot.micActive ? AiosTokens.accentCyan : AiosTokens.surfaceSecondary
                        border.width: 1
                        border.color: modalRoot.micActive ? AiosTokens.accentCyan : AiosTokens.borderInteractive

                        Text {
                            id: micLabel
                            anchors.centerIn: parent
                            text: modalRoot.micActive ? "◉ Mic On" : "◎ Mic Off"
                            color: modalRoot.micActive ? AiosTokens.inkOnAccent : AiosTokens.textHelper
                            font.family: AiosTokens.fontMono
                            font.pixelSize: 11
                            font.bold: modalRoot.micActive
                        }
                    }
                }

                // Persistent taint quarantine notice
                Rectangle {
                    visible: modalRoot.taintMask > 0
                    Layout.fillWidth: true
                    implicitHeight: taintNoticeText.implicitHeight + 16
                    height: implicitHeight
                    radius: AiosTokens.controlRadius
                    color: AiosTokens.surfaceSecondary
                    border.width: 1
                    border.color: AiosTokens.accentAmber

                    ColumnLayout {
                        id: taintNoticeText
                        anchors.fill: parent
                        anchors.margins: 8
                        spacing: 4

                        Text {
                            text: AiosTokens.stateIcon("tainted") + " External / Tainted — Read-Only Quarantine (mask " + modalRoot.taintMask + ")"
                            color: AiosTokens.accentAmber
                            font.family: AiosTokens.fontSans
                            font.pixelSize: AiosTokens.smallSize
                            font.bold: true
                            wrapMode: Text.WordWrap
                            Layout.fillWidth: true
                        }

                        Text {
                            text: "Provenance: " + modalRoot.taintDetailsJson
                            color: AiosTokens.textHelper
                            font.family: AiosTokens.fontMono
                            font.pixelSize: 11
                            wrapMode: Text.WrapAnywhere
                            Layout.fillWidth: true
                        }
                    }
                }

                // Cancellation uncertainty / in-flight state strip
                Rectangle {
                    visible: modalRoot.cancelState !== "none"
                    Layout.fillWidth: true
                    implicitHeight: cancelText.implicitHeight + 16
                    height: implicitHeight
                    radius: AiosTokens.controlRadius
                    color: AiosTokens.surfaceSecondary
                    border.width: 1
                    border.color: modalRoot.cancelState === "unknown" ? AiosTokens.accentErrorText : AiosTokens.accentAmber

                    Text {
                        id: cancelText
                        anchors.fill: parent
                        anchors.margins: 8
                        text: modalRoot.cancelState === "cancelling"
                            ? "▲ cancelling — waiting for authoritative backend stop verification"
                            : "✕ Result unknown. Please check for yourself."
                        color: modalRoot.cancelState === "unknown" ? AiosTokens.accentErrorText : AiosTokens.accentAmber
                        font.family: AiosTokens.fontSans
                        font.pixelSize: AiosTokens.bodySize
                        font.bold: true
                        wrapMode: Text.WordWrap
                    }
                }

                // Intent entry section (Ambient / Active / Focused restore)
                ColumnLayout {
                    visible: !modalRoot.approvalActive
                    Layout.fillWidth: true
                    spacing: AiosTokens.spaceUnit * 1.5

                    Item {
                        Layout.fillWidth: true
                        height: 44

                        // >= 2 px offset focus ring
                        Rectangle {
                            visible: intentField.activeFocus
                            anchors.fill: intentFrame
                            anchors.margins: -(AiosTokens.focusRingOffset + AiosTokens.focusRingWidth)
                            radius: AiosTokens.controlRadius + AiosTokens.focusRingOffset
                            color: "transparent"
                            border.width: AiosTokens.focusRingWidth
                            border.color: AiosTokens.focusRing
                        }

                        Rectangle {
                            id: intentFrame
                            anchors.fill: parent
                            radius: AiosTokens.controlRadius
                            color: AiosTokens.surfaceSecondary
                            border.width: 1
                            border.color: intentField.activeFocus ? AiosTokens.focusRing : AiosTokens.borderInteractiveStrong

                            TextInput {
                                id: intentField
                                anchors.fill: parent
                                anchors.leftMargin: 12
                                anchors.rightMargin: 12
                                verticalAlignment: TextInput.AlignVCenter
                                color: AiosTokens.textPrimary
                                selectionColor: AiosTokens.accentCyan
                                selectedTextColor: AiosTokens.inkOnAccent
                                font.family: AiosTokens.fontSans
                                font.pixelSize: AiosTokens.bodySize
                                KeyNavigation.tab: pttButton

                                Text {
                                    anchors.verticalCenter: parent.verticalCenter
                                    visible: intentField.text.length === 0
                                    text: "Type an intent (Enter to submit, Esc to collapse to Ghost Pill)"
                                    color: AiosTokens.textSecondary
                                    font.family: AiosTokens.fontSans
                                    font.pixelSize: AiosTokens.bodySize
                                }

                                onAccepted: {
                                    var trimmed = text.trim();
                                    if (trimmed.length > 0) {
                                        modalRoot.intentSubmitted(trimmed);
                                        text = "";
                                    }
                                }
                            }
                        }
                    }

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: AiosTokens.spaceUnit

                        Rectangle {
                            id: pttButton
                            Layout.fillWidth: true
                            height: 38
                            radius: AiosTokens.controlRadius
                            color: AiosTokens.surfaceSecondary
                            border.width: 1
                            border.color: AiosTokens.borderInteractive
                            activeFocusOnTab: true
                            KeyNavigation.tab: submitIntentButton

                            Rectangle {
                                visible: pttButton.activeFocus
                                anchors.fill: parent
                                anchors.margins: -(AiosTokens.focusRingOffset + AiosTokens.focusRingWidth)
                                radius: AiosTokens.controlRadius + AiosTokens.focusRingOffset
                                color: "transparent"
                                border.width: AiosTokens.focusRingWidth
                                border.color: AiosTokens.focusRing
                            }

                            Text {
                                anchors.centerIn: parent
                                text: modalRoot.micActive ? "◉ Stop Push-to-Talk (Super+Shift+V)" : "◎ Push-to-Talk (Super+Shift+V)"
                                color: AiosTokens.textPrimary
                                font.family: AiosTokens.fontSans
                                font.pixelSize: AiosTokens.smallSize
                                font.bold: true
                            }

                            Keys.onReturnPressed: modalRoot.pushToTalkToggled()
                            Keys.onSpacePressed: modalRoot.pushToTalkToggled()
                            MouseArea {
                                anchors.fill: parent
                                onClicked: modalRoot.pushToTalkToggled()
                            }
                        }

                        Rectangle {
                            id: submitIntentButton
                            Layout.fillWidth: true
                            height: 38
                            radius: AiosTokens.controlRadius
                            color: AiosTokens.accentCyan
                            border.width: 1
                            border.color: AiosTokens.accentCyan
                            activeFocusOnTab: true
                            KeyNavigation.tab: cancelCloseButton

                            Rectangle {
                                visible: submitIntentButton.activeFocus
                                anchors.fill: parent
                                anchors.margins: -(AiosTokens.focusRingOffset + AiosTokens.focusRingWidth)
                                radius: AiosTokens.controlRadius + AiosTokens.focusRingOffset
                                color: "transparent"
                                border.width: AiosTokens.focusRingWidth
                                border.color: AiosTokens.focusRing
                            }

                            Text {
                                anchors.centerIn: parent
                                text: "▶ Submit Intent"
                                color: AiosTokens.inkOnAccent
                                font.family: AiosTokens.fontSans
                                font.pixelSize: AiosTokens.smallSize
                                font.bold: true
                            }

                            function triggerSubmit() {
                                var trimmed = intentField.text.trim();
                                if (trimmed.length > 0) {
                                    modalRoot.intentSubmitted(trimmed);
                                    intentField.text = "";
                                }
                            }

                            Keys.onReturnPressed: triggerSubmit()
                            Keys.onSpacePressed: triggerSubmit()
                            MouseArea {
                                anchors.fill: parent
                                onClicked: submitIntentButton.triggerSubmit()
                            }
                        }

                        Rectangle {
                            id: cancelCloseButton
                            Layout.preferredWidth: 112
                            height: 38
                            radius: AiosTokens.controlRadius
                            color: AiosTokens.surfaceSecondary
                            border.width: 1
                            border.color: AiosTokens.borderInteractiveStrong
                            activeFocusOnTab: true
                            KeyNavigation.tab: intentField

                            Rectangle {
                                visible: cancelCloseButton.activeFocus
                                anchors.fill: parent
                                anchors.margins: -(AiosTokens.focusRingOffset + AiosTokens.focusRingWidth)
                                radius: AiosTokens.controlRadius + AiosTokens.focusRingOffset
                                color: "transparent"
                                border.width: AiosTokens.focusRingWidth
                                border.color: AiosTokens.focusRing
                            }

                            Text {
                                anchors.centerIn: parent
                                text: "✕ Close"
                                color: AiosTokens.textPrimary
                                font.family: AiosTokens.fontSans
                                font.pixelSize: AiosTokens.smallSize
                                font.bold: true
                            }

                            Keys.onReturnPressed: modalRoot.closeRequested()
                            Keys.onSpacePressed: modalRoot.closeRequested()
                            MouseArea {
                                anchors.fill: parent
                                onClicked: modalRoot.closeRequested()
                            }
                        }
                    }
                }

                // Tier-3 Neutral Non-Persuasive Approval Card
                ColumnLayout {
                    visible: modalRoot.approvalActive
                    Layout.fillWidth: true
                    spacing: AiosTokens.spaceUnit * 1.5

                    Rectangle {
                        Layout.fillWidth: true
                        implicitHeight: approvalMetaCol.implicitHeight + 20
                        height: implicitHeight
                        radius: AiosTokens.controlRadius
                        color: AiosTokens.surfaceSecondary
                        border.width: 1
                        border.color: AiosTokens.borderHairline

                        ColumnLayout {
                            id: approvalMetaCol
                            anchors.fill: parent
                            anchors.margins: 10
                            spacing: 6

                            Text {
                                text: "Actor: " + modalRoot.approvalActor + "  ·  Profile: " + modalRoot.activeProfile
                                color: AiosTokens.textPrimary
                                font.family: AiosTokens.fontMono
                                font.pixelSize: AiosTokens.smallSize
                                wrapMode: Text.WordWrap
                                Layout.fillWidth: true
                            }

                            Text {
                                text: "Scope / Verb: " + (modalRoot.approvalVerb || "unspecified")
                                    + (modalRoot.approvalScope.length > 0 ? " (" + modalRoot.approvalScope + ")" : "")
                                color: AiosTokens.textHelper
                                font.family: AiosTokens.fontMono
                                font.pixelSize: AiosTokens.smallSize
                                wrapMode: Text.WordWrap
                                Layout.fillWidth: true
                            }

                            Rectangle {
                                Layout.fillWidth: true
                                height: 1
                                color: AiosTokens.borderHairline
                            }

                            Text {
                                text: "Target: " + (modalRoot.approvalTarget || "none specified")
                                color: AiosTokens.textPrimary
                                font.family: AiosTokens.fontMono
                                font.pixelSize: AiosTokens.smallSize
                                wrapMode: Text.WrapAnywhere
                                Layout.fillWidth: true
                            }

                            Text {
                                visible: modalRoot.approvalDiff.length > 0
                                text: modalRoot.approvalDiff
                                color: AiosTokens.textSecondary
                                font.family: AiosTokens.fontMono
                                font.pixelSize: 11
                                wrapMode: Text.WrapAnywhere
                                Layout.fillWidth: true
                            }
                        }
                    }

                    // Equal-weight Approve / Edit / Deny buttons (zero persuasive wording)
                    RowLayout {
                        Layout.fillWidth: true
                        spacing: AiosTokens.spaceUnit * 1.5

                        Rectangle {
                            id: approveButton
                            enabled: modalRoot.decisionEnabled
                            Layout.fillWidth: true
                            height: 40
                            radius: AiosTokens.controlRadius
                            color: AiosTokens.accentAmber
                            border.width: 1
                            border.color: AiosTokens.accentAmber
                            activeFocusOnTab: true
                            KeyNavigation.tab: editButton

                            Rectangle {
                                visible: approveButton.activeFocus
                                anchors.fill: parent
                                anchors.margins: -(AiosTokens.focusRingOffset + AiosTokens.focusRingWidth)
                                radius: AiosTokens.controlRadius + AiosTokens.focusRingOffset
                                color: "transparent"
                                border.width: AiosTokens.focusRingWidth
                                border.color: AiosTokens.focusRing
                            }

                            Text {
                                anchors.centerIn: parent
                                text: "▲ Approve"
                                color: AiosTokens.inkOnAccent
                                font.family: AiosTokens.fontSans
                                font.pixelSize: AiosTokens.bodySize
                                font.bold: true
                            }

                            Keys.onReturnPressed: modalRoot.approveRequested()
                            Keys.onSpacePressed: modalRoot.approveRequested()
                            MouseArea {
                                anchors.fill: parent
                                onClicked: modalRoot.approveRequested()
                            }
                        }

                        Rectangle {
                            id: editButton
                            enabled: modalRoot.decisionEnabled
                            Layout.fillWidth: true
                            height: 40
                            radius: AiosTokens.controlRadius
                            color: AiosTokens.surfaceSecondary
                            border.width: 1
                            border.color: AiosTokens.borderInteractiveStrong
                            activeFocusOnTab: true
                            KeyNavigation.tab: denyButton

                            Rectangle {
                                visible: editButton.activeFocus
                                anchors.fill: parent
                                anchors.margins: -(AiosTokens.focusRingOffset + AiosTokens.focusRingWidth)
                                radius: AiosTokens.controlRadius + AiosTokens.focusRingOffset
                                color: "transparent"
                                border.width: AiosTokens.focusRingWidth
                                border.color: AiosTokens.focusRing
                            }

                            Text {
                                anchors.centerIn: parent
                                text: "◈ Edit"
                                color: AiosTokens.textPrimary
                                font.family: AiosTokens.fontSans
                                font.pixelSize: AiosTokens.bodySize
                                font.bold: true
                            }

                            Keys.onReturnPressed: modalRoot.editRequested()
                            Keys.onSpacePressed: modalRoot.editRequested()
                            MouseArea {
                                anchors.fill: parent
                                onClicked: modalRoot.editRequested()
                            }
                        }

                        Rectangle {
                            id: denyButton
                            enabled: modalRoot.decisionEnabled
                            Layout.fillWidth: true
                            height: 40
                            radius: AiosTokens.controlRadius
                            color: AiosTokens.surfaceSecondary
                            border.width: 1
                            border.color: AiosTokens.accentErrorText
                            activeFocusOnTab: true
                            KeyNavigation.tab: approveButton

                            Rectangle {
                                visible: denyButton.activeFocus
                                anchors.fill: parent
                                anchors.margins: -(AiosTokens.focusRingOffset + AiosTokens.focusRingWidth)
                                radius: AiosTokens.controlRadius + AiosTokens.focusRingOffset
                                color: "transparent"
                                border.width: AiosTokens.focusRingWidth
                                border.color: AiosTokens.focusRing
                            }

                            Text {
                                anchors.centerIn: parent
                                text: "✕ Deny"
                                color: AiosTokens.accentErrorText
                                font.family: AiosTokens.fontSans
                                font.pixelSize: AiosTokens.bodySize
                                font.bold: true
                            }

                            Keys.onReturnPressed: modalRoot.denyRequested()
                            Keys.onSpacePressed: modalRoot.denyRequested()
                            MouseArea {
                                anchors.fill: parent
                                onClicked: modalRoot.denyRequested()
                            }
                        }
                    }

                    Text {
                        text: modalRoot.decisionEnabled
                            ? "Decision is recorded only after authoritative backend acknowledgment. Animations do not grant approval."
                            : "Result unknown. Please check for yourself. Daemon decision transport unavailable; no decision sent."
                        color: AiosTokens.textHelper
                        font.family: AiosTokens.fontSans
                        font.pixelSize: AiosTokens.smallSize
                        wrapMode: Text.WordWrap
                        Layout.fillWidth: true
                    }
                }
            }
        }
    }
}
