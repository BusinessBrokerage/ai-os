import copy
import hashlib
import unittest

from tools.ai_forge.bench_parallel import compare


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


NS = 1_000_000_000


def run(mode):
    p = mode == "parallel"
    end = 5 if p else 7
    return dict(mode=mode, context_sha256=digest("context"), run_receipt_sha256=digest(mode),
                vram_ceiling_mib=4800, clock_scope="controller_monotonic_ns",
                start_ns=0, end_ns=end*NS, telemetry_scope="whole_host_sampled",
                samples=[dict(stamp_ns=i*NS, host_ram_mib=8000+i,
                              host_vram_mib=2000+i) for i in range(end+1)],
                tasks=[dict(task_id=str(i), input_sha256=digest(f"input-{i}"),
                            verifier_sha256=digest("verifier"),
                            verification_receipt_sha256=digest(f"{mode}-{i}"),
                            verification_status="PASS", input_tokens=100, output_tokens=10,
                            cost_usd_micros=0, start_ns=a*NS, end_ns=b*NS)
                       for i, (a, b) in enumerate(((1, 4), (2, 4)) if p else ((1, 4), (4, 6)))])


class PairedBenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.s = run("sequential")
        self.p = run("parallel")

    def test_comparable_overlap_elapsed_overhead_and_peaks(self):
        r = compare(self.s, self.p)
        self.assertEqual(r["status"], "COMPARABLE_SUPPLIED_EVIDENCE")
        self.assertEqual(r["wall_time_saved_ns"], 2*NS)
        self.assertEqual(r["sequential"]["wall_ns"], 7*NS)
        self.assertEqual(r["parallel"]["task_sum_ns"], 5*NS)
        self.assertEqual(r["parallel"]["task_union_ns"], 3*NS)
        self.assertEqual(r["parallel"]["overlap_task_ns"], 2*NS)
        self.assertEqual(r["parallel"]["host_ram_sampled_peak_mib"], 8005)
        self.assertEqual(r["input_tokens_saved"], 0)
        self.assertFalse(r["authorizes_dispatch"])
        self.assertFalse(r["evidence_authenticated"])

    def test_missing_and_failed_evidence_holds(self):
        for key in ("input_tokens", "cost_usd_micros", "verification_receipt_sha256"):
            mutated = copy.deepcopy(self.p)
            mutated["tasks"][0].pop(key)
            self.assertEqual(compare(self.s, mutated)["status"], "HOLD")
        self.p["tasks"][0]["verification_status"] = "FAIL"
        self.assertEqual(compare(self.s, self.p)["status"], "HOLD")

    def test_task_input_verifier_and_context_must_match(self):
        for key in ("task_id", "input_sha256", "verifier_sha256"):
            mutated = copy.deepcopy(self.p)
            mutated["tasks"][0][key] = digest("different")
            self.assertEqual(compare(self.s, mutated)["status"], "HOLD")
        self.p["context_sha256"] = digest("changed")
        self.assertEqual(compare(self.s, self.p)["status"], "HOLD")

    def test_intervals_must_prove_overlap_and_no_overlap(self):
        self.p["tasks"][1]["start_ns"] = 4*NS
        self.p["tasks"][1]["end_ns"] = 5*NS
        self.assertEqual(compare(self.s, self.p)["status"], "HOLD")
        self.s["tasks"][1]["start_ns"] = 3*NS
        self.assertEqual(compare(self.s, run("parallel"))["status"], "HOLD")

    def test_telemetry_gap_missing_metric_or_ceiling_holds(self):
        for mutator in (lambda p: p["samples"].pop(2),
                        lambda p: p["samples"][2].pop("host_vram_mib"),
                        lambda p: p["samples"][2].update(host_vram_mib=4801),
                        lambda p: p["samples"].pop(0),
                        lambda p: p["samples"][2].update(host_ram_mib=True)):
            mutated = copy.deepcopy(self.p)
            mutator(mutated)
            self.assertEqual(compare(self.s, mutated)["status"], "HOLD")

    def test_receipt_reuse_and_duplicate_identity_hold(self):
        self.p["tasks"][0]["verification_receipt_sha256"] = self.s["tasks"][0]["verification_receipt_sha256"]
        self.assertEqual(compare(self.s, self.p)["status"], "HOLD")
        self.p = run("parallel")
        self.p["tasks"][1]["task_id"] = self.p["tasks"][0]["task_id"]
        self.assertEqual(compare(self.s, self.p)["status"], "HOLD")

    def test_faster_run_may_cost_more(self):
        self.p["tasks"][0]["cost_usd_micros"] = 25
        self.p["tasks"][0]["output_tokens"] = 20
        r = compare(self.s, self.p)
        self.assertEqual(r["wall_time_saved_ns"], 2*NS)
        self.assertEqual(r["cost_usd_micros_saved"], -25)
        self.assertEqual(r["output_tokens_saved"], -10)

    def test_wrong_shape_holds_without_exception(self):
        self.assertEqual(compare(None, {} )["status"], "HOLD")
        self.p["tasks"][0]["input_tokens"] = float("nan")
        self.assertEqual(compare(self.s, self.p)["status"], "HOLD")
