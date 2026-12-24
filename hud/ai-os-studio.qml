// AI-OS v2.5 Studio Dashboard QML Panel
// Real-time dashboard with expert/health/project pills and command palette

import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

Rectangle {
    width: 400
    height: 600
    color: "#0f172a" // Slate-900

    property string currentExpert: "Router"
    property string currentExpertColor: "#3b82f6" // Blue-500
    property string healthStatus: "healthy"
    property string healthColor: "#22c55e" // Green-500
    property string currentProject: "ai-os"
    property string projectSource: "local" // local, fresh-online, stale, none

    // Header
    Rectangle {
        width: parent.width
        height: 60
        color: "#1e293b" // Slate-800

        Text {
            text: "AI-OS Studio"
            color: "white"
            font.bold: true
            font.pixelSize: 18
            anchors.verticalCenter: parent.verticalCenter
            anchors.left: parent.left
            anchors.leftMargin: 16
        }

        Button {
            text: "Ctrl+K"
            anchors.right: parent.right
            anchors.rightMargin: 16
            anchors.verticalCenter: parent.verticalCenter
        }
    }

    // Expert Pill
    Rectangle {
        width: parent.width
        height: 40
        color: "#1e293b"
        anchors.top: 60

        Rectangle {
            width: 120
            height: 28
            color: currentExpertColor
            radius: 14
            anchors.verticalCenter: parent.verticalCenter
            anchors.left: parent.left
            anchors.leftMargin: 16

            Text {
                text: "Expert: " + currentExpert
                color: "white"
                font.pixelSize: 12
                anchors.centerIn: parent
            }
        }

        Text {
            text: "VRAM: 4,400 / 5,300 MB"
            color: "#94a3b8" // Slate-400
            font.pixelSize: 12
            anchors.verticalCenter: parent.verticalCenter
            anchors.left: 140
            anchors.leftMargin: 16
        }
    }

    // Health Pill
    Rectangle {
        width: parent.width
        height: 40
        color: "#1e293b"
        anchors.top: 100

        Rectangle {
            width: 120
            height: 28
            color: healthColor
            radius: 14
            anchors.verticalCenter: parent.verticalCenter
            anchors.left: parent.left
            anchors.leftMargin: 16

            Text {
                text: "Health: " + healthStatus
                color: "white"
                font.pixelSize: 12
                anchors.centerIn: parent
            }
        }

        Text {
            text: "Local tokens: 312,000"
            color: "#94a3b8"
            font.pixelSize: 12
            anchors.verticalCenter: parent.verticalCenter
            anchors.left: 140
            anchors.leftMargin: 16
        }
    }

    // Project Pill
    Rectangle {
        width: parent.width
        height: 40
        color: "#1e293b"
        anchors.top: 140

        Rectangle {
            width: 120
            height: 28
            color: projectSource === "local" ? "#22c55e" : projectSource === "fresh-online" ? "#3b82f6" : projectSource === "stale" ? "#f59e0b" : "#64748b"
            radius: 14
            anchors.verticalCenter: parent.verticalCenter
            anchors.left: parent.left
            anchors.leftMargin: 16

            Text {
                text: "Project: " + currentProject
                color: "white"
                font.pixelSize: 12
                anchors.centerIn: parent
            }
        }

        Text {
            text: "Source: " + projectSource
            color: "#94a3b8"
            font.pixelSize: 12
            anchors.verticalCenter: parent.verticalCenter
            anchors.left: 140
            anchors.leftMargin: 16
        }
    }

    // Command Palette Bar
    Rectangle {
        width: parent.width
        height: 50
        color: "#0f172a"
        anchors.bottom: parent.bottom

        TextField {
            width: parent.width - 32
            height: 36
            anchors.centerIn: parent
            placeholderText: "Enter command (e.g., 'run L-123', 'check health', 'run sprint')..."
            color: "white"
            font.pixelSize: 14
        }
    }

    // Activity Feed
    ListView {
        width: parent.width
        height: parent.height - 240
        anchors.top: 180
        anchors.bottom: 230
        anchors.left: parent.left
        anchors.right: parent.right

        model: [
            { text: "✓ L-01 passed via tier0_local (0 AI tokens)", time: "10:00:01" },
            { text: "✓ L-02 passed via tier0_local (0 AI tokens)", time: "10:00:05" },
            { text: "⚠ L-66 failed via gpu_gateway (verify_failed)", time: "10:02:15" },
            { text: "▶ L-126 running via cpu_router", time: "10:05:30" },
            { text: "⏳ L-127 queued", time: "10:05:31" }
        ]

        delegate: Rectangle {
            width: parent.width
            height: 30
            color: index % 2 === 0 ? "#1e293b" : "#0f172a"

            Row {
                anchors.fill: parent
                anchors.leftMargin: 16
                anchors.verticalCenter: parent.verticalCenter

                Text {
                    text: model.time
                    color: "#64748b" // Slate-500
                    font.pixelSize: 11
                    width: 60
                }

                Text {
                    text: model.text
                    color: model.text.startsWith("✓") ? "#22c55e" : model.text.startsWith("⚠") ? "#f59e0b" : model.text.startsWith("▶") ? "#3b82f6" : "#94a3b8"
                    font.pixelSize: 12
                }
            }
        }
    }
}
