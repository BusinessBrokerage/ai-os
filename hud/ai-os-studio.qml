// AI-OS v2.5 Studio Dashboard — Guided, Smart UX
// Real-time dashboard with expert/health/project pills, guided onboarding,
// ticket pipeline, one-click actions, and Varlink RPC status.
// Varlink RPC: /studio/dashboard, /studio/research_updated, /studio/upgrade_status, /studio/heal_alert

import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

Rectangle {
    id: root
    width: 720
    height: 900
    color: "#0f172a" // Slate-900

    // ── Application State ──────────────────────────────────────────────
    property string currentView: "dashboard"   // dashboard | onboarding | tickets | health | settings
    property string currentExpert: "Router"
    property string currentExpertColor: "#3b82f6" // Blue-500
    property string healthStatus: "healthy"
    property string healthColor: "#22c55e" // Green-500
    property string healthSubtitle: "All systems nominal"
    property string currentProject: "ai-os"
    property string projectSource: "local" // local, fresh-online, stale, none
    property int pendingTickets: 4
    property int runningTickets: 1
    property int passedTickets: 126
    property int failedTickets: 1
    property int blockedTickets: 3
    property int vramUsedMB: 4400
    property int vramCapMB: 5300
    property int localTokens: 312000
    property bool onboarded: false

    // Varlink RPC endpoints (dispatched by ai-osd, no business logic in HUD)
    property string varlinkDashboard: "/studio/dashboard"
    property string varlinkResearchUpdated: "/studio/research_updated"
    property string varlinkUpgradeStatus: "/studio/upgrade_status"
    property string varlinkHealAlert: "/studio/heal_alert"

    // ── Palette ────────────────────────────────────────────────────────
    readonly property string bg: "#0f172a"
    readonly property string surface: "#1e293b"
    readonly property string border: "#334155"
    readonly property string textPrimary: "#f8fafc"
    readonly property string textSecondary: "#94a3b8"
    readonly property string accent: "#3b82f6"
    readonly property string success: "#22c55e"
    readonly property string warning: "#f59e0b"
    readonly property string danger: "#ef4444"
    readonly property string muted: "#64748b"

    // ── Header ─────────────────────────────────────────────────────────
    Rectangle {
        id: header
        width: parent.width
        height: 72
        color: surface
        border.color: border
        border.width: 1

        Row {
            anchors.fill: parent
            anchors.leftMargin: 16
            anchors.rightMargin: 16
            anchors.verticalCenter: parent.verticalCenter
            spacing: 12

            Rectangle {
                width: 40
                height: 40
                color: accent
                radius: 10

                Text {
                    text: "AI"
                    color: "white"
                    font.bold: true
                    font.pixelSize: 20
                    anchors.centerIn: parent
                }
            }

            Column {
                anchors.verticalCenter: parent.verticalCenter
                spacing: 2

                Text {
                    text: "AI-OS Studio"
                    color: textPrimary
                    font.bold: true
                    font.pixelSize: 18
                }

                Text {
                    text: "Local-first AI OS build orchestrator"
                    color: textSecondary
                    font.pixelSize: 11
                }
            }

            Rectangle {
                width: 1
                height: 24
                color: border
                anchors.verticalCenter: parent.verticalCenter
            }

            // Quick status row
            Row {
                anchors.verticalCenter: parent.verticalCenter
                spacing: 8

                StatusChip {
                    label: "GPU"
                    value: "RTX 3060"
                    color: "#3b82f6"
                }

                StatusChip {
                    label: "VRAM"
                    value: root.vramUsedMB + " / " + root.vramCapMB + " MB"
                    color: root.vramUsedMB > root.vramCapMB * 0.8 ? warning : success
                }

                StatusChip {
                    label: "Tokens"
                    value: Math.floor(root.localTokens / 1000) + "k local"
                    color: accent
                }
            }

            Item { width: 0; height: 0; Layout.fillWidth: true }

            Button {
                text: "⌘K"
                width: 44
                height: 32
                color: surface
                border.color: border
                color: textPrimary
                font.pixelSize: 12
                onClicked: root.currentView = "dashboard"
            }
        }
    }

    // ── Guided Onboarding Overlay ──────────────────────────────────────
    Rectangle {
        id: onboardingOverlay
        visible: !root.onboarded
        color: "#000000cc"
        anchors.fill: parent
        z: 100

        Rectangle {
            width: 420
            height: 520
            color: surface
            border.color: border
            border.width: 1
            radius: 12
            anchors.centerIn: parent

            Column {
                anchors.centerIn: parent
                spacing: 20

                Text {
                    text: "Welcome to AI-OS Studio"
                    color: textPrimary
                    font.bold: true
                    font.pixelSize: 24
                }

                Text {
                    text: "Build and monitor your AI-OS ISO with guided steps."
                    color: textSecondary
                    font.pixelSize: 14
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                    width: 360
                }

                Column {
                    spacing: 12
                    width: 360

                    OnboardingStep {
                        number: 1
                        title: "Check health"
                        description: "Run 'ai-forge health' to verify local gateway and OS scripts."
                    }

                    OnboardingStep {
                        number: 2
                        title: "Review tickets"
                        description: "See pending, failed, and blocked tickets from tasks/queue.json."
                    }

                    OnboardingStep {
                        number: 3
                        title: "Run an upgrade"
                        description: "Select a ticket and apply it with local CI verification."
                    }
                }

                Button {
                    text: "Get Started"
                    width: 200
                    height: 40
                    color: accent
                    color: "white"
                    font.bold: true
                    onClicked: root.onboarded = true
                }
            }
        }
    }

    // ── Main Content (Stacked Views) ───────────────────────────────────
    StackView {
        id: contentStack
        anchors.top: header.bottom
        anchors.bottom: root.bottom
        anchors.left: parent.left
        anchors.right: parent.right
        initialItem: dashboardView
    }

    // ── Dashboard View ─────────────────────────────────────────────────
    Rectangle {
        id: dashboardView
        color: "transparent"

        Column {
            anchors.fill: parent
            anchors.leftMargin: 20
            anchors.rightMargin: 20
            anchors.topMargin: 16
            spacing: 16

            // ── Pill Row (Expert / Health / Project) ───────────────────
            Row {
                spacing: 12

                SmartPill {
                    title: "Active Expert"
                    value: root.currentExpert
                    color: root.currentExpertColor
                    icon: "🧠"
                    subtitle: "Routes intent to domain experts"
                }

                SmartPill {
                    title: "System Health"
                    value: root.healthStatus
                    color: root.healthColor
                    icon: "❤️"
                    subtitle: root.healthSubtitle
                }

                SmartPill {
                    title: "Project Source"
                    value: root.currentProject
                    color: root.projectSource === "local" ? success :
                           root.projectSource === "fresh-online" ? accent :
                           root.projectSource === "stale" ? warning : root.muted
                    icon: "📦"
                    subtitle: root.projectSource.toUpperCase()
                }
            }

            // ── VRAM Gauge ─────────────────────────────────────────────
            Rectangle {
                width: parent.width
                height: 96
                color: surface
                border.color: border
                border.width: 1
                radius: 10

                Column {
                    anchors.fill: parent
                    anchors.leftMargin: 16
                    anchors.rightMargin: 16
                    spacing: 8

                    Row {
                        Text {
                            text: "GPU VRAM Usage"
                            color: textPrimary
                            font.bold: true
                            font.pixelSize: 14
                        }
                        Item { width: 0; height: 0; Layout.fillWidth: true }
                        Text {
                            text: root.vramUsedMB + " / " + root.vramCapMB + " MB"
                            color: textSecondary
                            font.pixelSize: 12
                        }
                    }

                    Rectangle {
                        width: parent.width
                        height: 8
                        color: "#334155"
                        radius: 4

                        Rectangle {
                            width: (root.vramUsedMB / root.vramCapMB) * parent.width
                            height: parent.height
                            color: root.vramUsedMB > root.vramCapMB * 0.8 ? warning : success
                            radius: 4
                            Behavior on width { NumberAnimation { duration: 500 } }
                        }
                    }

                    Row {
                        Text {
                            text: "Cap: " + root.vramCapMB + " MB internal · 4,800 MB external"
                            color: textSecondary
                            font.pixelSize: 11
                        }
                        Item { width: 0; height: 0; Layout.fillWidth: true }
                        Text {
                            text: (root.vramUsedMB / root.vramCapMB * 100).toFixed(0) + "% used"
                            color: root.vramUsedMB > root.vramCapMB * 0.8 ? warning : success
                            font.pixelSize: 11
                            font.bold: true
                        }
                    }
                }
            }

            // ── Ticket Pipeline ────────────────────────────────────────
            SectionHeader {
                text: "Ticket Pipeline"
                subtitle: root.passedTickets + " passed · " + root.pendingTickets + " pending · " +
                          root.runningTickets + " running · " + root.failedTickets + " failed · " +
                          root.blockedTickets + " blocked"
            }

            Row {
                spacing: 12

                MetricCard {
                    label: "Passed"
                    value: root.passedTickets
                    color: success
                    icon: "✓"
                }

                MetricCard {
                    label: "Pending"
                    value: root.pendingTickets
                    color: accent
                    icon: "⏳"
                }

                MetricCard {
                    label: "Running"
                    value: root.runningTickets
                    color: warning
                    icon: "▶"
                }

                MetricCard {
                    label: "Failed"
                    value: root.failedTickets
                    color: danger
                    icon: "⚠"
                }

                MetricCard {
                    label: "Blocked"
                    value: root.blockedTickets
                    color: "#6366f1"
                    icon: "🔒"
                }
            }

            // ── Quick Actions ──────────────────────────────────────────
            SectionHeader {
                text: "Quick Actions"
                subtitle: "One-click commands for common operations"
            }

            Row {
                spacing: 12

                ActionButton {
                    label: "Health Check"
                    subtitle: "Verify gateway & OS scripts"
                    icon: "🏥"
                    onActivated: console.log("Running health check...")
                }

                ActionButton {
                    label: "Run Tickets"
                    subtitle: "Upgrade pending tickets"
                    icon: "🚀"
                    onActivated: console.log("Running ticket upgrades...")
                }

                ActionButton {
                    label: "Research"
                    subtitle: "Offline-first project analysis"
                    icon: "🔍"
                    onActivated: console.log("Opening research command...")
                }

                ActionButton {
                    label: "Heal"
                    subtitle: "Auto-remediate failures"
                    icon: "🩹"
                    onActivated: console.log("Running heal cycle...")
                }
            }

            // ── Varlink RPC Status ─────────────────────────────────────
            SectionHeader {
                text: "Varlink RPC Endpoints"
                subtitle: "Dispatched by ai-osd — HUD contains no business logic"
            }

            Row {
                spacing: 12

                RpcEndpoint {
                    name: "/studio/dashboard"
                    status: "active"
                }

                RpcEndpoint {
                    name: "/studio/research_updated"
                    status: "active"
                }

                RpcEndpoint {
                    name: "/studio/upgrade_status"
                    status: "active"
                }

                RpcEndpoint {
                    name: "/studio/heal_alert"
                    status: "active"
                }
            }

            Item { Layout.fillHeight: true }
        }
    }

    // ── Footer / Command Bar ───────────────────────────────────────────
    Rectangle {
        id: commandBar
        width: parent.width
        height: 64
        color: surface
        border.color: border
        border.width: 1
        anchors.bottom: parent.bottom

        Row {
            anchors.fill: parent
            anchors.leftMargin: 16
            anchors.rightMargin: 16
            anchors.verticalCenter: parent.verticalCenter
            spacing: 12

            TextField {
                id: commandInput
                width: 0
                height: 36
                Layout.fillWidth: true
                placeholderText: "Enter command (e.g., 'run L-123', 'check health', 'guide')..."
                color: textPrimary
                font.pixelSize: 13
                background: Rectangle { color: bg; border.color: border; border.width: 1; radius: 8 }
                padding: 8
            }

            Button {
                text: "Run"
                width: 72
                height: 36
                color: accent
                color: "white"
                font.bold: true
                radius: 8
                onClicked: {
                    if (commandInput.text.length > 0) {
                        console.log("Executing: " + commandInput.text)
                        commandInput.text = ""
                    }
                }
            }

            Button {
                text: "Guide"
                width: 72
                height: 36
                color: surface
                border.color: border
                color: textPrimary
                font.bold: true
                radius: 8
                onClicked: root.currentView = "onboarding"
            }
        }
    }
}

// ── Reusable Components ────────────────────────────────────────────────

component StatusChip {
    property string label: ""
    property string value: ""
    property string color: "#64748b"

    Row {
        spacing: 4
        Text {
            text: label
            color: "#64748b"
            font.pixelSize: 10
            font.bold: true
        }
        Text {
            text: value
            color: color
            font.pixelSize: 11
            font.bold: true
        }
    }
}

component SmartPill {
    property string title: ""
    property string value: ""
    property string color: "#64748b"
    property string icon: "●"
    property string subtitle: ""

    Rectangle {
        width: parent.width / 3 - 8
        height: 112
        color: surface
        border.color: border
        border.width: 1
        radius: 12

        Column {
            anchors.fill: parent
            anchors.leftMargin: 12
            anchors.rightMargin: 12
            anchors.topMargin: 12
            anchors.bottomMargin: 12
            spacing: 8

            Row {
                spacing: 6
                Text {
                    text: icon
                    font.pixelSize: 20
                }
                Item { width: 0; height: 0; Layout.fillWidth: true }
            }

            Text {
                text: title
                color: "#64748b"
                font.pixelSize: 11
                font.bold: true
            }

            Text {
                text: value
                color: color
                font.pixelSize: 16
                font.bold: true
                wrapMode: Text.WordWrap
            }

            Text {
                text: subtitle
                color: "#94a3b8"
                font.pixelSize: 10
                wrapMode: Text.WordWrap
            }
        }
    }
}

component SectionHeader {
    property string text: ""
    property string subtitle: ""

    Row {
        spacing: 8

        Rectangle {
            width: 4
            height: 16
            color: "#3b82f6"
            radius: 2
        }

        Column {
            spacing: 2
            Text {
                text: headerText
                color: "#f8fafc"
                font.bold: true
                font.pixelSize: 14
            }
            Text {
                text: headerSubtitle
                color: "#94a3b8"
                font.pixelSize: 11
            }
        }

        property string headerText: SectionHeader.text
        property string headerSubtitle: SectionHeader.subtitle
    }
}

component MetricCard {
    property string label: ""
    property int value: 0
    property string color: "#64748b"
    property string icon: "●"

    Rectangle {
        width: parent.width / 5 - 10
        height: 80
        color: surface
        border.color: border
        border.width: 1
        radius: 10

        Column {
            anchors.centerIn: parent
            spacing: 4

            Row {
                spacing: 6
                Text {
                    text: icon
                    font.pixelSize: 18
                }
                Item { width: 0; height: 0; Layout.fillWidth: true }
            }

            Text {
                text: String(value)
                color: color
                font.bold: true
                font.pixelSize: 24
            }

            Text {
                text: label
                color: "#94a3b8"
                font.pixelSize: 11
            }
        }
    }
}

component ActionButton {
    property string label: ""
    property string subtitle: ""
    property string icon: "●"
    signal onActivated

    Rectangle {
        width: parent.width / 4 - 15
        height: 88
        color: surface
        border.color: border
        border.width: 1
        radius: 10

        MouseArea {
            anchors.fill: parent
            onClicked: button.onActivated()
        }

        Column {
            anchors.centerIn: parent
            spacing: 6

            Text {
                text: icon
                font.pixelSize: 24
            }

            Text {
                text: label
                color: "#f8fafc"
                font.bold: true
                font.pixelSize: 13
            }

            Text {
                text: subtitle
                color: "#94a3b8"
                font.pixelSize: 10
                wrapMode: Text.WordWrap
                width: parent.width - 24
            }
        }
    }
}

component RpcEndpoint {
    property string name: ""
    property string status: "active" // active | inactive | error

    Rectangle {
        width: parent.width / 4 - 10
        height: 56
        color: surface
        border.color: border
        border.width: 1
        radius: 8

        Row {
            anchors.centerIn: parent
            spacing: 8

            Rectangle {
                width: 8
                height: 8
                color: status === "active" ? "#22c55e" : "#ef4444"
                radius: 4
            }

            Text {
                text: name
                color: "#f8fafc"
                font.pixelSize: 11
                font.bold: true
                wrapMode: Text.WordWrap
            }
        }
    }
}

component OnboardingStep {
    property int number: 0
    property string title: ""
    property string description: ""

    Row {
        spacing: 12

        Text {
            text: String(number)
            color: "#3b82f6"
            font.bold: true
            font.pixelSize: 16
            width: 24
        }

        Column {
            spacing: 2
            Text {
                text: title
                color: "#f8fafc"
                font.bold: true
                font.pixelSize: 13
            }
            Text {
                text: description
                color: "#94a3b8"
                font.pixelSize: 11
                wrapMode: Text.WordWrap
            }
        }
    }
}
