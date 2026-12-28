// Pure presentation-state decoder. Never sends a decision or authorizes an intent.
// Imported by MorphogenicShell and exercised unchanged by the Node fixtures.
function record(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
}

function safeSeq(value) {
    return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function requestId(value) {
    return typeof value === "string" && /^[A-Za-z0-9._:-]{1,128}$/.test(value) ? value : "";
}

function blank() {
    return { lastSeq: -1, activeId: "", activeSeq: -1, verified: false, approval: null };
}

function invalidate(previous) {
    return { lastSeq: previous.lastSeq, activeId: "", activeSeq: -1, verified: false, approval: null };
}

function decode(line, previous) {
    var envelope;
    try {
        envelope = JSON.parse(line);
        if (!record(envelope) || envelope.ok !== true ||
                (envelope.method !== "org.aios.Engine.HudState" &&
                 envelope.method !== "org.aios.Engine.HudWatch") || !record(envelope.result)) {
            throw new Error("invalid HUD envelope");
        }
        var state = envelope.result;
        if (state.type === "heartbeat") {
            if (envelope.method !== "org.aios.Engine.HudWatch" || !safeSeq(state.seq)) {
                throw new Error("invalid HUD heartbeat");
            }
            return { kind: state.seq === previous.lastSeq ? "heartbeat" : "stale", next: previous };
        }
        if (state.schemaVersion !== 1 || !safeSeq(state.seq) || typeof state.gamingYieldActive !== "boolean" ||
                !record(state.a2uiScene) || typeof state.a2uiScene.sceneType !== "string" ||
                typeof state.a2uiScene.sceneData !== "string") {
            throw new Error("invalid HUD snapshot");
        }
        var parsed = JSON.parse(state.a2uiScene.sceneData);
        if (!record(parsed)) {
            throw new Error("invalid HUD metadata");
        }
        if (state.seq <= previous.lastSeq) {
            return { kind: state.seq === previous.lastSeq ? "duplicate" : "stale", next: previous };
        }
        var next = { lastSeq: state.seq, activeId: previous.activeId,
                     activeSeq: previous.activeSeq, verified: false, approval: null };
        var id = requestId(parsed.requestId);
        var scene = state.a2uiScene.sceneType;
        var executing = scene === "planning" || scene === "executing" || scene === "waiting_approval";
        if (state.gamingYieldActive || parsed.decision === "denied" || parsed.decision === "cancelled") {
            next.activeId = "";
            next.activeSeq = -1;
        } else if (executing && id) {
            // A new task supersedes the former one. Every pending snapshot is sequence-bound.
            next.activeId = id;
            next.activeSeq = state.seq;
            if (scene === "waiting_approval" && record(parsed.approval) &&
                    parsed.approval.requestId === id && parsed.approval.requestSeq === state.seq) {
                next.approval = parsed.approval;
            }
        } else if (scene === "completed") {
            var receipt = parsed.verificationReceipt;
            next.verified = Boolean(id && id === previous.activeId && previous.activeSeq >= 0 &&
                record(receipt) && receipt.requestId === id &&
                receipt.requestSeq === previous.activeSeq && receipt.seq === state.seq &&
                receipt.status === "verified" && parsed.verified === true);
            // Terminal events consume the tracked request regardless of outcome.
            next.activeId = "";
            next.activeSeq = -1;
        } else {
            next.activeId = "";
            next.activeSeq = -1;
        }
        return { kind: "snapshot", next: next, state: state, metadata: parsed };
    } catch (error) {
        var next = invalidate(previous);
        // Reject replay at a malformed but clearly sequenced newer snapshot.
        if (typeof state !== "undefined" && record(state) && state.schemaVersion === 1 &&
                safeSeq(state.seq) && state.seq > next.lastSeq) next.lastSeq = state.seq;
        return { kind: "invalid", next: next };
    }
}

// Cancellation is presentation-only; unknown is terminal until new request identity.
function cancelStatus(previous, request, requestSeq, report, receipt, now, timeoutMs, frameSeq) {
    var current = previous;
    if (request && request !== previous.requestId) {
        current = { requestId: request, requestSeq: -1, state: "none", deadline: 0 };
    }
    if (current.state === "unknown" || current.state === "acknowledged") return current;
    if (current.state === "cancelling") {
        if (now >= current.deadline || report === "unknown") {
            return { requestId: current.requestId, requestSeq: current.requestSeq, state: "unknown", deadline: 0 };
        }
        if (record(receipt) && receipt.requestId === current.requestId &&
                receipt.requestSeq === current.requestSeq && safeSeq(frameSeq) &&
                receipt.seq === frameSeq && frameSeq > current.requestSeq) {
            if (receipt.status === "cancelled") {
                return { requestId: current.requestId, requestSeq: current.requestSeq, state: "acknowledged", deadline: 0 };
            }
            if (receipt.status === "denied") {
                return { requestId: current.requestId, requestSeq: current.requestSeq, state: "unknown", deadline: 0 };
            }
        }
        return current;
    }
    if (request && safeSeq(requestSeq) && report === "cancelling") {
        return { requestId: request, requestSeq: requestSeq, state: "cancelling", deadline: now + timeoutMs };
    }
    if (request && report === "unknown") {
        return { requestId: request, requestSeq: requestSeq, state: "unknown", deadline: 0 };
    }
    return current;
}

function modalVisible(gamingYield, open, waiting) {
    return !gamingYield && (open || waiting);
}

function pulseVisible(gamingYield, reducedMotion, verified, completed) {
    return !gamingYield && !reducedMotion && verified && completed;
}

// These are local presentation actions, not daemon intents or approvals.
function hotkeyAction(action, gamingYield, workspaceMode, hidden) {
    var unchanged = { status: "unavailable", mode: workspaceMode, hidden: hidden };
    if (gamingYield) {
        unchanged.status = "gaming_yield";
        return unchanged;
    }
    if (action === "restore") {
        return { status: "restored", mode: "focused", hidden: false };
    }
    if (action === "toggleGhostPill") {
        var nextHidden = workspaceMode === "focused" && !hidden;
        return { status: nextHidden ? "hidden" : "restored", mode: "focused", hidden: nextHidden };
    }
    return unchanged;
}

function overlayVisible(gamingYield, workspaceMode, hidden) {
    return !gamingYield && !(workspaceMode === "focused" && hidden);
}
