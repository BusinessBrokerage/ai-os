import QtQuick
import Quickshell
import Quickshell.Wayland

// AI-OS v2.5 stateless Morphogenic A2UI HUD overlay (Intel iGPU, 0 MB dGPU VRAM).
PanelWindow {
    id: root

    property bool gamingYieldActive: false
    property int taintMask: 0
    property real elapsedSeconds: 0.0

    visible: !root.gamingYieldActive
    color: "transparent"

    anchors {
        top: true
        bottom: true
        left: true
        right: true
    }

    // Nested click-through mask: only interactive controls capture pointer events.
    mask: Region {
        item: interactiveCard
    }

    // 4px-inset blur region avoids wl_region rounded-corner aliasing.
    BackgroundEffect.blurRegion: Region {
        x: membraneCard.x + 4
        y: membraneCard.y + 4
        width: Math.max(0, membraneCard.width - 8)
        height: Math.max(0, membraneCard.height - 8)
    }

    FrameAnimation {
        running: !root.gamingYieldActive
        onTriggered: root.elapsedSeconds += frameTime
    }

    WlrLayershell {
        layer: WlrLayer.Overlay
        exclusionMode: ExclusionMode.Ignore
        keyboardFocus: WlrKeyboardFocus.None
    }

    Item {
        id: membraneCard
        width: 320
        height: 64
        anchors.top: parent.top
        anchors.right: parent.right
        anchors.margins: 16

        ShaderEffect {
            anchors.fill: parent
            property real uTime: root.elapsedSeconds
            property real uTaintMask: root.taintMask
            property vector2d uResolution: Qt.vector2d(width, height)
            fragmentShader: "shaders/morphogenic_membrane.frag.qsb"
        }

        Item {
            id: interactiveCard
            anchors.fill: parent
        }
    }
}
