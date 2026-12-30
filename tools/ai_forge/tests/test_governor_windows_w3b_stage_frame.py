"""Pure golden-vector tests; uses the test-only reference, no IPC, no native API."""
import json
from pathlib import Path
import unittest

from tools.ai_forge.tests.w3b_stage_frame_reference import (
    FrameRejected as Rejected, StageFrameSession as Session, tokenize,
)

V = json.loads((Path(__file__).resolve().parents[1] / "fixtures" /
                "windows_service_w3b_stage_frame_vectors.json").read_text(encoding="utf-8"))
FRAMES = V["valid_ordered_frames"]
BINDING = FRAMES[0]["frame"].split()[1:9]


def tick(index):
    record = FRAMES[index]
    kind = record["kind"]
    if kind == "CHALLENGE":
        return 0
    if kind == "READY":
        return 1
    if kind in ("GET", "STOP"):
        return FRAMES[index+1]["receiver_request_ms"]
    return record["receiver_verified_ms"]


def current(session, now, ram=None):
    session.require_current(now, (now,12000,1000,1000) if ram is None else ram)


def prefix(count, verify_high=True, check_live=True):
    session = Session(BINDING)
    for i, record in enumerate(FRAMES[:count]):
        raw = record["frame"].encode("ascii")
        assert session.accept(raw, tick(i)) == raw
        if record["kind"] in ("LIVE", "FINAL") and check_live:
            current(session, tick(i))
        if record["kind"] == "LIVE" and record["phase"] == 8 and verify_high:
            session.assert_synthetic_high_final_verified(tick(i), True)
    return session


class StageFrames(unittest.TestCase):
    def test_exact_golden_trace(self):
        for r in FRAMES:
            self.assertEqual(len(r["frame"].encode("ascii")), r["bytes"])
        s = prefix(len(FRAMES))
        self.assertTrue(s.shape_complete)
        self.assertFalse(s.authenticated_transport or s.native_evidence or
                         s.authorizes_dispatch or s.complete_inventory)
        self.assertLessEqual(V["maximum_width_bytes"], 512)
        with self.assertRaises(Rejected):
            s.accept(FRAMES[-1]["frame"].encode("ascii"), 9200)
        self.assertFalse(s.shape_complete)

    def test_negatives_at_exact_state_and_sticky_failure(self):
        prefixes = {"after READY": 2, "after phase1 GET": 3,
                    "after phase2 GET": 5, "after phase2 GET and phase1 elapsed1200": 5,
                    "after STOP": len(FRAMES)-1, "any state": 0}
        for r in V["reject_frames"]:
            with self.subTest(name=r["name"]):
                n = prefixes[r["context"]]
                s = prefix(n)
                raw = r["frame"].encode("utf-8")
                with self.assertRaises(Rejected):
                    s.accept(raw, tick(n))
                self.assertTrue(s.failed)
                with self.assertRaises(Rejected):
                    s.accept(FRAMES[n]["frame"].encode("ascii"), tick(n))

    def test_timing_and_replay_vectors(self):
        for r in V["reject_timing"]:
            with self.subTest(name=r["name"]):
                if r["name"] == "duplicate_nonce":
                    s = prefix(4)
                    bad = FRAMES[4]["frame"].split()
                    bad[-2] = r["request_nonce"]
                    with self.assertRaises(Rejected):
                        s.accept((" ".join(bad)+"\n").encode("ascii"), tick(4))
                else:
                    s = prefix(3)
                    arrival = tick(2) + r["full_transfer_ms"]
                    raw = FRAMES[3]["frame"].encode("ascii")
                    with self.assertRaises(Rejected):
                        if "subsequent_elapsed_ms" in r:
                            s.accept(raw, arrival)
                            current(s, arrival + r["subsequent_elapsed_ms"])
                        else:
                            s.accept(raw, arrival)
                self.assertTrue(s.failed)

    def test_repeat_does_not_renew_and_clock_regression(self):
        s = prefix(4)
        current(s, 1100)
        current(s, 5899)
        with self.assertRaises(Rejected):
            current(s, 5900)
        self.assertTrue(s.failed)
        s = prefix(4)
        with self.assertRaises(Rejected):
            current(s, 1099)
        s = prefix(1)
        with self.assertRaises(Rejected):
            s.accept(FRAMES[1]["frame"].encode("ascii"), 5000)

    def test_next_get_cannot_advance_after_previous_receipt_expiry(self):
        s = prefix(4)
        with self.assertRaises(Rejected):
            s.accept(FRAMES[4]["frame"].encode("ascii"), 5900)
        self.assertTrue(s.failed)

    def test_explicit_phase_and_high_final_check(self):
        s = prefix(4, check_live=False)
        with self.assertRaises(Rejected):
            s.accept(FRAMES[4]["frame"].encode("ascii"), tick(4))
        s = prefix(18, verify_high=False)
        with self.assertRaises(Rejected):
            s.accept(FRAMES[18]["frame"].encode("ascii"), tick(18))
        s = prefix(18, verify_high=False)
        with self.assertRaises(Rejected):
            s.assert_synthetic_high_final_verified(tick(17), False)
        for ram in ((1099,12000,1000,1000), (1100,12733,1000,1000),
                    (1100,12000,767,1000), (1100,12000,1000,767)):
            s = prefix(4, check_live=False)
            with self.assertRaises(Rejected):
                current(s, 1100, ram)
            self.assertTrue(s.failed)

    def test_final_age_and_nonce_reuse(self):
        for index, field, value in ((4,-2,FRAMES[0]["frame"].split()[-1]),
                                   (18,-2,FRAMES[2]["frame"].split()[-2]),
                                   (19,14,"9201"), (19,11,"7")):
            s = prefix(index)
            tokens = FRAMES[index]["frame"].split()
            tokens[field] = value
            with self.assertRaises(Rejected):
                s.accept((" ".join(tokens)+"\n").encode("ascii"), tick(index))
            self.assertTrue(s.failed)
    def test_noncanonical_and_wrong_binding(self):
        for bad in (BINDING[:2]+["10","100","10","101","12","102"],
                    BINDING[:2]+["10","105","11","101","12","102"],
                    BINDING[:2]+["4294967296","100","11","101","12","102"]):
            with self.assertRaises(Rejected):
                Session(bad)
        for raw in (b"\x00\n", b" A\n", b"A \n", b"A  B\n", b"A\tB\n", b"A\r\n"):
            with self.assertRaises(Rejected):
                tokenize(raw)


if __name__ == "__main__":
    unittest.main()
