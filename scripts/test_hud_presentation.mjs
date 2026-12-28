import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

// Load exactly the JS imported by production QML, not a second implementation.
const api = vm.createContext({});
vm.runInContext(readFileSync(new URL("../hud/HudPresentation.js", import.meta.url), "utf8"), api);
const { blank, decode, invalidate, cancelStatus, modalVisible, pulseVisible, hotkeyAction, overlayVisible } = api;
const wrap = (state, method = "HudWatch", ok = true) => JSON.stringify({
    method: "org.aios.Engine." + method, ok, result: state
});
const line = (seq, sceneType, metadata = {}, gaming = false, method = "HudWatch") =>
    wrap({ schemaVersion: 1, seq, gamingYieldActive: gaming,
        a2uiScene: { sceneType, sceneData: JSON.stringify(metadata) } }, method);
const pending = (seq = 1, id = "task-A") => decode(line(seq, "executing", {requestId: id}), blank()).next;
const completion = (seq, id, requestSeq, overrides = {}) => ({
    requestId: id, verified: true,
    verificationReceipt: { requestId: id, requestSeq, seq, status: "verified", ...overrides }
});

test("real daemon envelope and heartbeat use actual wire shape", () => {
    const first = decode(line(1, "idle_ferrofluid", {}, false, "HudState"), blank());
    assert.equal(first.kind, "snapshot");
    assert.equal(first.next.verified, false);
    assert.equal(decode(wrap({type: "heartbeat",seq:1}), first.next).kind,"heartbeat");
    assert.equal(decode(wrap({type: "heartbeat",seq:2}), first.next).kind,"stale");
    assert.equal(decode(wrap({}, "HudWatch", false), first.next).kind,"invalid");
});
test("no boolean-only, orphan, wrong-ID or wrong-sequence completion", () => {
    const active = pending();
    for (const body of [
        {requestId:"task-A",verified:true},
        completion(2,"task-B",1),
        completion(2,"task-A",0),
        completion(2,"task-A",1,{seq:1}),
        completion(2,"task-A",1,{status:"denied"}),
        {...completion(2,"task-A",1),decision:"denied"}
    ]) assert.equal(decode(line(2,"completed",body), active).next.verified,false);
    assert.equal(decode(line(2,"completed",completion(2,"task-A",1)),blank()).next.verified,false);
});
test("only matching receipt verifies and consumes request; duplicates do not reapply", () => {
    const completed = decode(line(2,"completed",completion(2,"task-A",1)),pending());
    assert.equal(completed.next.verified,true);
    assert.equal(completed.next.activeId,"");
    const repeat = decode(line(2,"completed",completion(2,"task-A",1)),completed.next);
    assert.equal(repeat.kind,"duplicate");
    assert.equal(decode(line(3,"completed",completion(3,"task-A",1)),completed.next).next.verified,false);
});
test("malformed frame clears all permission and completion state, cannot replay", () => {
    const active = pending();
    const bad = wrap({schemaVersion:1,seq:2,gamingYieldActive:false,
        a2uiScene:{sceneType:"completed",sceneData:"{"}});
    const result = decode(bad,active);
    assert.equal(result.kind,"invalid");
    assert.equal(result.next.activeId,"");
    assert.equal(result.next.lastSeq,2);
    assert.equal(result.next.verified,false);
    assert.equal(decode(line(2,"completed",completion(2,"task-A",1)),result.next).kind,"duplicate");
    assert.equal(decode(line(3,"executing",{requestId:"task-B"}), result.next).next.activeId,"task-B");
    assert.equal(invalidate(decode(line(2,"completed",completion(2,"task-A",1)),active).next).verified,false);
});
test("late old request cannot verify against new request or restart", () => {
    const newer=decode(line(2,"executing",{requestId:"task-B"}),pending()).next;
    assert.equal(decode(line(1,"completed",completion(1,"task-A",1)),newer).kind,"stale");
    assert.equal(decode(line(3,"completed",completion(3,"task-A",1)),newer).next.verified,false);
    assert.equal(decode(line(3,"completed",completion(3,"task-B",2)),invalidate(newer)).next.verified,false);
});
test("approval metadata must be request and sequence bound, denied clears", () => {
    const approval = {requestId:"task-A",requestSeq:1,verb:"example"};
    const bound=decode(line(1,"waiting_approval",{requestId:"task-A",approval}),blank()).next;
    assert.equal(bound.approval.verb,"example");
    assert.equal(decode(line(1,"waiting_approval",{requestId:"task-B",approval}),blank()).next.approval,null);
    assert.equal(decode(line(2,"waiting_approval",{requestId:"task-A",approval}),bound).next.approval,null);
    assert.equal(decode(line(2,"waiting_approval",{requestId:"task-A",approval,decision:"denied"}),bound).next.activeId,"");
});
test("gaming immediately suppresses modal, pulse and request continuity", () => {
    assert.equal(modalVisible(true,true,true),false);
    assert.equal(modalVisible(false,true,false),true);
    assert.equal(pulseVisible(true,false,true,true),false);
    assert.equal(pulseVisible(false,true,true,true),false);
    assert.equal(pulseVisible(false,false,false,true),false);
    assert.equal(pulseVisible(false,false,true,true),true);
    const yieldState=decode(line(2,"completed",completion(2,"task-A",1),true),pending()).next;
    assert.equal(yieldState.verified,false);
    assert.equal(yieldState.activeId,"");
});
test("missing and unsafe sequence does not count as a snapshot", () => {
    for (const seq of [undefined, -1, 1.5, "1", Number.MAX_SAFE_INTEGER+1])
        assert.equal(decode(line(seq,"executing",{requestId:"task-A"}),blank()).kind,"invalid");
});
const start = () => cancelStatus({requestId:"",requestSeq:-1,state:"none",deadline:0},
    "task-A",1,"cancelling",null,100,5000);
test("cancellation requires matching acknowledgement and does not extend timeout", () => {
    const first=start();
    assert.equal(first.state,"cancelling");
    const wrong=cancelStatus(first,"task-A",1,"cancelling",{requestId:"task-B",requestSeq:1,seq:2,status:"cancelled"},200,5000,2);
    assert.equal(wrong.state,"cancelling");
    assert.equal(wrong.deadline,5100);
    assert.equal(cancelStatus(first,"task-A",1,"cancelling",
        {requestId:"task-A",requestSeq:1,seq:99,status:"cancelled"},300,5000,2).state,"cancelling");
    assert.equal(cancelStatus(first,"task-A",1,"cancelling",{requestId:"task-A",requestSeq:1,seq:2,status:"cancelled"},400,5000,2).state,"acknowledged");
});
test("cancel timeout or denied ack is unknown; late ack cannot resurrect", () => {
    const first=start(), receipt={requestId:"task-A",requestSeq:1,seq:2,status:"cancelled"};
    const late=cancelStatus(first,"task-A",1,"cancelling",receipt,5101,5000,2);
    assert.equal(late.state,"unknown");
    assert.equal(cancelStatus(late,"task-A",1,"none",receipt,5200,5000,2).state,"unknown");
    assert.equal(cancelStatus(first,"task-A",1,"cancelling",{...receipt,status:"denied"},500,5000,2).state,"unknown");
});

test("restore is idempotent and restores a hidden Ghost Pill without authorizing anything", () => {
    for (const mode of ["ambient", "active", "focused"]) {
        for (const hidden of [false, true]) {
            const restored = hotkeyAction("restore", false, mode, hidden);
            assert.equal(restored.status, "restored");
            assert.equal(restored.mode, "focused");
            assert.equal(restored.hidden, false);
            assert.equal(overlayVisible(false, restored.mode, restored.hidden), true);
            assert.deepEqual(Object.keys(restored).sort(), ["hidden", "mode", "status"]);
        }
    }
});

test("hide removes the actual overlay input surface and repeated toggle restores it", () => {
    const hidden = hotkeyAction("toggleGhostPill", false, "focused", false);
    assert.equal(hidden.status, "hidden");
    assert.equal(overlayVisible(false, hidden.mode, hidden.hidden), false);
    const restored = hotkeyAction("toggleGhostPill", false, hidden.mode, hidden.hidden);
    assert.equal(restored.status, "restored");
    assert.equal(overlayVisible(false, restored.mode, restored.hidden), true);
    assert.equal(hotkeyAction("toggleGhostPill", false, "active", false).hidden, false);
});

test("yield always suppresses overlay and rejects local restore and toggle", () => {
    for (const action of ["restore", "toggleGhostPill"]) {
        const denied = hotkeyAction(action, true, "focused", true);
        assert.equal(denied.status, "gaming_yield");
        assert.equal(denied.hidden, true);
        assert.equal(overlayVisible(true, denied.mode, false), false);
        assert.equal(modalVisible(true, true, true), false);
    }
});

test("unknown, voice, intent and decision actions cannot modify HUD state", () => {
    for (const action of ["status", "pushToTalk", "approve", "deny", "submitIntent", "", null]) {
        const denied = hotkeyAction(action, false, "ambient", true);
        assert.equal(denied.status, "unavailable");
        assert.equal(denied.mode, "ambient");
        assert.equal(denied.hidden, true);
        assert.deepEqual(Object.keys(denied).sort(), ["hidden", "mode", "status"]);
    }
});
