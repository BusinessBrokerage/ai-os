"""Deterministic tests for offline held-out EAA choice evaluation preparation."""
import ast
import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

from scripts import eaa_choice_eval as ev
from scripts.eaa_choice import MAX_REPLY_BYTES

EXPECTED_BENCHMARK_SHA256 = (
    "36a985e6576078b18ac630e4131ae040b5abe5f4739acc2c4e7f73617c0f1d66"
)
CASE_FIELDS = {
    "case_id", "symbol", "goal", "function_source_sha256", "old_sha256",
    "choice_count", "choices", "catalog_sha256", "choice_grammar",
    "choice_reply_max_bytes", "choice_prompt", "baseline_prompt",
    "estimated_choice_prompt_tokens", "estimated_baseline_prompt_tokens",
}


def observation(arm="choice", **overrides):
    obs = {
        "model": dict(ev.MODEL_PIN),
        "runtime": dict(ev.RUNTIME_PINS[arm]),
        "model_invocations": len(ev.CASES),
        "input_tokens": 1200,
        "output_tokens": 120,
        "setup_wall_seconds": 2.0,
        "ttft_seconds": 0.5,
        "decode_wall_seconds": 3.0,
        "verification_wall_seconds": 0.25,
        "total_wall_seconds": 12.0,
        "host_peak_ram_mib": 9000.0,
        "host_peak_vram_mib": 700.0,
        "display": "external",
        "failure_reason": None,
        "receipt_sha256": ["a" * 64, "b" * 64],
    }
    obs.update(overrides)
    return obs


def walk_keys(value):
    if isinstance(value, dict):
        for key, child in value.items():
            yield key
            yield from walk_keys(child)
    elif isinstance(value, list):
        for child in value:
            yield from walk_keys(child)


class ChoiceEvalTests(unittest.TestCase):
    def test_fixed_plan_pins_arms_grammar_and_no_answers(self):
        plan = ev.build_plan()
        self.assertEqual(plan["kind"], "EAA_HELD_OUT_CHOICE_EVALUATION_PLAN_NOT_DISPATCH")
        self.assertEqual(plan["schema_version"], 1)
        self.assertEqual(plan["benchmark_sha256"], EXPECTED_BENCHMARK_SHA256)
        self.assertEqual(plan["fixture_target"], "tools/ai_forge/layers.py")
        self.assertRegex(plan["fixture_revision"], r"^[0-9a-f]{40}$")
        self.assertEqual(plan["host_limits_mib"],
                         {"ram": 13500, "vram_internal": 5300, "vram_external": 4800})
        self.assertEqual(plan["pinned_prompt_token_budget"], 896)
        self.assertFalse(plan["model_run"])
        self.assertFalse(plan["execution_authorized"])
        self.assertFalse(plan["applied"])
        self.assertFalse(plan["dispatch_authorized"])
        self.assertFalse(plan["release_authorized"])
        self.assertEqual(plan["actual_local_model_invocations"], 0)
        self.assertEqual(plan["decision"], "HOLD")
        self.assertEqual(plan["approval"], "AWAITING_HUMAN")
        self.assertNotIn("expected", set(walk_keys(plan)))

        self.assertEqual(plan["model_pin"], {
            "id": "Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF",
            "quantization": "Q4_K_M",
            "sha256": "cc324af070c2ecbfd324a30884d2f951a7ff756aba85cb811a6ec436933bb046",
            "role": "structured_scout_candidate",
        })
        baseline = plan["runtime_pins"]["baseline"]
        choice = plan["runtime_pins"]["choice"]
        self.assertEqual(baseline, {**choice, "grammar": "none"})
        self.assertEqual(choice["grammar"], "GBNF")
        self.assertEqual(choice["id"], "llama.cpp b11960")
        self.assertEqual(choice["sha256"],
                         "31cc3a6bc638ac6c48dc4b1b74888f1eaadf3d14227c1e5f67daf9a49541d97a")
        self.assertEqual(choice["context_tokens"], 1024)
        self.assertEqual(choice["max_generated_tokens"], 128)
        self.assertEqual(choice["cpu_threads"], 2)
        self.assertEqual(choice["n_gpu_layers"], 0)
        self.assertEqual(choice["temperature"], 0)
        self.assertEqual(choice["seed"], 0)
        self.assertIn("no embedded chat template evaluation", choice["prompt_format"])
        self.assertFalse(choice["gpu_required"])
        self.assertFalse(choice["downloads_allowed"])

        cases = plan["cases"]
        self.assertEqual([case["case_id"] for case in cases],
                         [f"H{i:02d}" for i in range(1, 9)])
        self.assertEqual(len({case["symbol"] for case in cases}), len(cases))
        self.assertEqual({case.expected for case in ev.CASES}, {1, 2, 3, 4})
        for case, spec in zip(ev.CASES, cases, strict=True):
            self.assertEqual(set(spec), CASE_FIELDS)
            self.assertEqual(spec["symbol"], case.symbol)
            self.assertEqual(spec["goal"], case.goal)
            self.assertEqual(spec["choice_count"], len(case.alternatives))
            self.assertTrue(2 <= spec["choice_count"] <= 4)
            self.assertEqual(spec["old_sha256"],
                             hashlib.sha256(case.old.encode()).hexdigest())
            self.assertEqual(spec["function_source_sha256"],
                             hashlib.sha256(ev.FUNCTION_SOURCES[case.symbol].encode()).hexdigest())
            self.assertEqual(spec["choice_reply_max_bytes"], MAX_REPLY_BYTES)
            self.assertEqual([row["number"] for row in spec["choices"]],
                             list(range(1, spec["choice_count"] + 1)))
            replacements = [row["replacement"] for row in spec["choices"]]
            self.assertEqual(replacements, list(case.alternatives))
            self.assertEqual(len(set(replacements)), len(replacements))
            self.assertNotIn(case.old, replacements)
            for row in spec["choices"]:
                self.assertEqual(row["replacement_sha256"],
                                 hashlib.sha256(row["replacement"].encode()).hexdigest())
            self.assertLessEqual(spec["estimated_choice_prompt_tokens"],
                                 plan["pinned_prompt_token_budget"])
            self.assertLessEqual(spec["estimated_baseline_prompt_tokens"],
                                 plan["pinned_prompt_token_budget"])
            self.assertLess(spec["estimated_choice_prompt_tokens"], choice["context_tokens"])
            self.assertIn("GBNF grammar", spec["choice_prompt"])
            self.assertIn("No grammar is applied", spec["baseline_prompt"])
            self.assertTrue(spec["choice_prompt"].startswith(spec["baseline_prompt"].split(
                "Matched unconstrained baseline:")[0]))

            grammar = spec["choice_grammar"]
            self.assertTrue(grammar.startswith("root ::= "))
            self.assertTrue(grammar.endswith("\n"))
            literals = grammar.removeprefix("root ::= ").strip().split(" | ")
            reply_texts = [json.loads(literal) for literal in literals]
            replies = [json.loads(text) for text in reply_texts]
            self.assertEqual([reply["choice"] for reply in replies],
                             list(range(spec["choice_count"] + 1)))
            self.assertTrue(all(set(reply) == {"choice", "scope"} for reply in replies))
            self.assertTrue(all(reply["scope"] == spec["catalog_sha256"] for reply in replies))
            self.assertEqual(
                [ev._canonical(reply).decode("ascii") for reply in replies],
                reply_texts,
            )
            self.assertTrue(all(len(text.encode("ascii")) <= MAX_REPLY_BYTES
                                for text in reply_texts))

        self.assertEqual(ev.build_plan(), plan)

    def test_known_good_and_negative_scorer_controls(self):
        check = ev.self_check()
        self.assertTrue(check["controls_passed"])
        self.assertEqual(check["benchmark_sha256"], EXPECTED_BENCHMARK_SHA256)
        self.assertFalse(check["model_run"])
        self.assertFalse(check["execution_authorized"])
        self.assertFalse(check["dispatch_authorized"])
        self.assertEqual(check["actual_local_model_invocations"], 0)
        self.assertEqual(check["decision"], "HOLD")
        self.assertEqual(check["approval"], "AWAITING_HUMAN")

        for arm in ("baseline", "choice"):
            known = check["known_good_control"][arm]
            self.assertEqual(known["verified_correct"], len(ev.CASES))
            self.assertEqual(known["not_verified"], 0)
            for key in ("incorrect_choice", "abstained", "invalid_format", "missing_reply"):
                self.assertEqual(known[key], 0)
            self.assertEqual(known["arm"], arm)
            self.assertIsNone(known["verified_tasks_per_minute"])
            self.assertFalse(known["model_run"])
            self.assertFalse(known["execution_authorized"])
            self.assertFalse(known["applied"])
            self.assertEqual(known["decision"], "HOLD")

            negative = check["negative_fixture_control"][arm]
            self.assertEqual(negative["verified_correct"], len(ev.CASES) - 4)
            self.assertEqual(negative["incorrect_choice"], 1)
            self.assertEqual(negative["abstained"], 1)
            self.assertEqual(negative["invalid_format"], 1)
            self.assertEqual(negative["missing_reply"], 1)
            self.assertEqual(negative["not_verified"], 4)
            by_case = {row["case_id"]: row for row in negative["cases"]}
            self.assertEqual(by_case["H01"]["classification"], "incorrect_choice")
            self.assertEqual(by_case["H02"]["classification"], "abstained")
            self.assertEqual(by_case["H02"]["reason"], "abstained")
            self.assertEqual(by_case["H03"]["classification"], "invalid_format")
            self.assertEqual(by_case["H04"]["classification"], "missing_reply")
            self.assertEqual(by_case["H04"]["reason"], "reply absent")
            for row in negative["cases"]:
                self.assertFalse(row["execution_authorized"])
        self.assertEqual(ev.self_check(), check)

    def test_exact_reply_validation_wrong_mismatch_abstain_and_baseline(self):
        _, prepared = ev._prepared()
        case, catalog = prepared[0]
        expected = case.expected
        good = catalog.reply(expected)
        wrong = expected % len(case.alternatives) + 1
        self.assertNotEqual(wrong, expected)
        out = ev._classify("choice", case, catalog, good)
        self.assertEqual(out, {
            "case_id": "H01", "classification": "verified_correct",
            "status": "SHADOW_CANDIDATE", "choice": expected, "reason": None,
            "execution_authorized": False,
        })
        out = ev._classify("choice", case, catalog, catalog.reply(wrong))
        self.assertEqual(out["classification"], "incorrect_choice")
        self.assertEqual(out["status"], "SHADOW_CANDIDATE")
        self.assertEqual(out["choice"], wrong)
        self.assertEqual(out["reason"], "valid_choice_not_expected")
        self.assertFalse(out["execution_authorized"])
        out = ev._classify("choice", case, catalog, catalog.reply(0))
        self.assertEqual(out["classification"], "abstained")
        self.assertEqual(out["status"], "HOLD")
        self.assertIsNone(out["choice"])
        self.assertEqual(out["reason"], "abstained")

        other_case, other_catalog = prepared[1]
        mismatch = other_catalog.reply(other_case.expected)
        for reply in (
            mismatch, b"", b" " + good, good + b"\n", good + good,
            good.decode("ascii"), bytearray(good), memoryview(good),
            b"x" * (MAX_REPLY_BYTES + 1), b"null",
            good.replace(b'"choice":2', b'"choice":true'),
            good.replace(b'"choice":2', b'"choice":5'),
            good[:-1] + b',"new":"evil"}',
            b'{"choice":2}',
        ):
            with self.subTest(reply=str(reply)[:80]):
                out = ev._classify("choice", case, catalog, reply)
                self.assertEqual(out["classification"], "invalid_format")
                self.assertEqual(out["status"], "HOLD")
                self.assertIsNone(out["choice"])
                self.assertFalse(out["execution_authorized"])
        self.assertEqual(ev._classify("choice", case, catalog, mismatch)["reason"],
                         "unrecognized choice or mismatched catalog")

        out = ev._classify("baseline", case, catalog, b"2")
        self.assertEqual(out["classification"], "verified_correct")
        self.assertEqual(out["status"], "BASELINE_INDEX")
        self.assertEqual(out["choice"], 2)
        out = ev._classify("baseline", case, catalog, b"4")
        self.assertEqual(out["classification"], "incorrect_choice")
        self.assertEqual(out["reason"], "valid_choice_not_expected")
        out = ev._classify("baseline", case, catalog, b"0")
        self.assertEqual(out["classification"], "abstained")
        self.assertEqual(out["status"], "HOLD")
        self.assertEqual(out["reason"], "abstained")
        for reply in (b"", b" 2", b"2\n", b"01", b"5", b"x", b"\xff",
                      "2", 2, None, bytearray(b"2"), memoryview(b"2"),
                      b"2" * (MAX_REPLY_BYTES + 1)):
            with self.subTest(baseline_reply=repr(reply)[:40]):
                out = ev._classify("baseline", case, catalog, reply)
                self.assertEqual(out["classification"], "invalid_format")
                self.assertEqual(out["status"], "HOLD")
                self.assertEqual(out["reason"], "expected exact ascii index bytes")
                self.assertIsNone(out["choice"])
                self.assertFalse(out["execution_authorized"])

    def test_score_accounting_missing_and_mapping_validation(self):
        for arm in ("baseline", "choice"):
            known = ev.known_good_replies(arm)
            original = dict(known)
            score = ev.score_replies(arm, known)
            self.assertEqual(known, original)
            self.assertEqual(score["case_count"], len(ev.CASES))
            self.assertEqual(score["verified_correct"], len(ev.CASES))
            self.assertEqual(score["not_verified"], 0)
            self.assertEqual(sum(score[key] for key in (
                "verified_correct", "incorrect_choice", "abstained",
                "invalid_format", "missing_reply")), len(ev.CASES))
            self.assertIsNone(score["verified_tasks_per_minute"])
            self.assertFalse(score["model_run"])
            self.assertFalse(score["execution_authorized"])
            self.assertFalse(score["applied"])
            self.assertEqual(score["decision"], "HOLD")
            self.assertEqual(score["scoring_definition"], ev.SCORE_DEFINITION)

            empty = ev.score_replies(arm, {})
            self.assertEqual(empty["missing_reply"], len(ev.CASES))
            self.assertEqual(empty["verified_correct"], 0)
            self.assertEqual(empty["not_verified"], len(ev.CASES))
            self.assertTrue(all(row["status"] == "MISSING"
                                and row["reason"] == "reply absent"
                                and row["choice"] is None
                                for row in empty["cases"]))

            negative = ev.score_replies(arm, ev.negative_fixture_replies(arm))
            self.assertEqual(negative["verified_correct"], len(ev.CASES) - 4)
            self.assertEqual(negative["not_verified"], 4)
            self.assertEqual(sum(negative[key] for key in (
                "verified_correct", "incorrect_choice", "abstained",
                "invalid_format", "missing_reply")), len(ev.CASES))
            self.assertEqual(negative["verified_correct"] + negative["not_verified"],
                             len(ev.CASES))

        case, catalog = ev._prepared()[1][0]
        for bad_arm in ("both", "", None, 1):
            with self.assertRaises(ValueError):
                ev.score_replies(bad_arm, {})
            with self.assertRaises(ValueError):
                ev.known_good_replies(bad_arm)
            with self.assertRaises(ValueError):
                ev.negative_fixture_replies(bad_arm)
            with self.assertRaises(ValueError):
                ev._classify(bad_arm, case, catalog, b"1")
        for bad_replies in (None, [], "H01", set()):
            with self.assertRaises(ValueError):
                ev.score_replies("choice", bad_replies)
        for bad_mapping in ({"H99": b"1"}, {"H01 ": b"1"}, {1: b"1"}, {"h01": b"1"}):
            with self.assertRaises(ValueError):
                ev.score_replies("baseline", bad_mapping)

    def test_cli_plan_self_check_score_and_errors(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            self.assertEqual(ev.main(["--plan"]), 0)
        self.assertEqual(json.loads(buffer.getvalue()), ev.build_plan())
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            self.assertEqual(ev.main(["--self-check"]), 0)
        self.assertTrue(json.loads(buffer.getvalue())["controls_passed"])

        _, prepared = ev._prepared()
        case, catalog = prepared[0]
        for argv, stdin_bytes, classification in (
            (["--score", case.id], catalog.reply(case.expected), "verified_correct"),
            (["--score", case.id, "--arm", "baseline"], b"2", "verified_correct"),
        ):
            buffer = io.StringIO()
            fake_stdin = types.SimpleNamespace(buffer=io.BytesIO(stdin_bytes))
            with patch.object(sys, "stdin", fake_stdin), contextlib.redirect_stdout(buffer):
                self.assertEqual(ev.main(argv), 0)
            out = json.loads(buffer.getvalue())
            self.assertEqual(out["classification"], classification)
            self.assertEqual(out["arm"], argv[-1] if "--arm" in argv else "choice")
            self.assertFalse(out["execution_authorized"])
            self.assertFalse(out["applied"])
            self.assertFalse(out["model_run"])
            self.assertFalse(out["dispatch_authorized"])
            self.assertFalse(out["release_authorized"])
            self.assertEqual(out["decision"], "HOLD")
            self.assertEqual(out["approval"], "AWAITING_HUMAN")
            self.assertEqual(out["rate_definition"], ev.RATE_DEFINITION)
            self.assertEqual(out["benchmark_sha256"], EXPECTED_BENCHMARK_SHA256)

        for argv in ([], ["--plan", "--self-check"], ["--plan", "--arm", "baseline"],
                     ["--score", "H99"]):
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
                ev.main(argv)
            self.assertNotEqual(ctx.exception.code, 0)

    def test_run_record_measured_not_run_and_null_telemetry(self):
        for arm in ("baseline", "choice"):
            replies = ev.known_good_replies(arm)
            obs = observation(arm)
            before = copy.deepcopy(obs)
            record = ev.build_run_record(arm, replies, obs)
            self.assertEqual(obs, before)
            self.assertEqual(record["kind"], "EAA_HELD_OUT_CHOICE_EVALUATION_RECORD")
            self.assertEqual(record["evaluation_status"], "MEASURED")
            self.assertTrue(record["model_run"])
            self.assertEqual(record["actual_model"], ev.MODEL_PIN)
            self.assertEqual(record["actual_runtime"], ev.RUNTIME_PINS[arm])
            self.assertEqual(record["model_invocations"], len(ev.CASES))
            self.assertEqual(record["input_tokens"], 1200)
            self.assertEqual(record["output_tokens"], 120)
            self.assertEqual(record["setup_wall_seconds"], 2.0)
            self.assertEqual(record["ttft_seconds"], 0.5)
            self.assertEqual(record["decode_wall_seconds"], 3.0)
            self.assertEqual(record["verification_wall_seconds"], 0.25)
            self.assertEqual(record["total_wall_seconds"], 12.0)
            self.assertEqual(record["host_peak_ram_mib"], 9000.0)
            self.assertEqual(record["host_peak_vram_mib"], 700.0)
            self.assertEqual(record["display"], "external")
            self.assertIsNone(record["failure_reason"])
            self.assertEqual(record["receipt_sha256"], ["a" * 64, "b" * 64])
            self.assertEqual(record["verified_tasks_per_minute"], 40.0)
            self.assertEqual(record["null_measurement_fields"], [])
            self.assertEqual(record["telemetry_gaps"], [])
            self.assertFalse(record["execution_authorized"])
            self.assertFalse(record["applied"])
            self.assertFalse(record["dispatch_authorized"])
            self.assertFalse(record["release_authorized"])
            self.assertEqual(record["decision"], "HOLD")
            self.assertEqual(record["evidence_trust"], "CALLER_SUPPLIED_UNVERIFIED_RECORD")

        record["actual_model"]["id"] = "mutated"
        record["actual_runtime"]["grammar"] = "mutated"
        record["receipt_sha256"].append("c" * 64)
        self.assertEqual(ev.MODEL_PIN["id"], "Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF")
        self.assertEqual(ev.RUNTIME_PINS["choice"]["grammar"], "GBNF")
        self.assertEqual(len(before["receipt_sha256"]), 2)

        baseline_fail = ev.build_run_record(
            "baseline", ev.negative_fixture_replies("baseline"),
            observation("baseline", total_wall_seconds=60.0,
                        failure_reason="fixed fixture accounting failure"),
        )
        self.assertEqual(baseline_fail["verified_correct"], len(ev.CASES) - 4)
        self.assertEqual(baseline_fail["verified_tasks_per_minute"], 4.0)
        self.assertEqual(baseline_fail["actual_runtime"]["grammar"], "none")
        self.assertEqual(baseline_fail["evaluation_status"], "MEASURED")
        self.assertEqual(baseline_fail["failure_reason"], "fixed fixture accounting failure")

        partial = observation(
            "choice", input_tokens=None, ttft_seconds=None,
            host_peak_vram_mib=None, display=None,
        )
        partial_record = ev.build_run_record(
            "choice", ev.known_good_replies("choice"), partial,
        )
        self.assertEqual(partial_record["evaluation_status"], "INCOMPLETE_TELEMETRY")
        self.assertEqual(partial_record["null_measurement_fields"],
                         ["input_tokens", "ttft_seconds", "host_peak_vram_mib", "display"])
        self.assertEqual(partial_record["telemetry_gaps"],
                         partial_record["null_measurement_fields"])
        self.assertIsNone(partial_record["input_tokens"])
        self.assertIsNone(partial_record["ttft_seconds"])
        self.assertIsNone(partial_record["host_peak_vram_mib"])
        self.assertIsNone(partial_record["display"])
        self.assertEqual(partial_record["verified_tasks_per_minute"], 40.0)
        self.assertEqual(partial_record["decision"], "HOLD")

        no_wall = observation("choice", total_wall_seconds=None, output_tokens=None)
        no_wall_record = ev.build_run_record(
            "choice", ev.known_good_replies("choice"), no_wall,
        )
        self.assertEqual(no_wall_record["evaluation_status"], "INCOMPLETE_TELEMETRY")
        self.assertIn("total_wall_seconds", no_wall_record["telemetry_gaps"])
        self.assertIn("output_tokens", no_wall_record["telemetry_gaps"])
        self.assertIsNone(no_wall_record["verified_tasks_per_minute"])

        not_run = ev.build_run_record("choice", ev.known_good_replies("choice"))
        self.assertEqual(not_run["evaluation_status"], "NOT_RUN")
        self.assertFalse(not_run["model_run"])
        self.assertIsNone(not_run["actual_model"])
        self.assertIsNone(not_run["actual_runtime"])
        self.assertEqual(not_run["model_invocations"], 0)
        self.assertEqual(not_run["receipt_sha256"], [])
        self.assertEqual(not_run["null_measurement_fields"],
                         list(ev.NULLABLE_MEASUREMENTS))
        self.assertEqual(not_run["telemetry_gaps"], list(ev.NULLABLE_MEASUREMENTS))
        self.assertTrue(all(not_run[key] is None for key in ev.NULLABLE_MEASUREMENTS))
        self.assertEqual(not_run["evidence_trust"], "NO_RUN_RECORD")
        self.assertEqual(not_run["decision"], "HOLD")
        self.assertFalse(not_run["execution_authorized"])
        self.assertFalse(not_run["dispatch_authorized"])

    def test_observation_schema_pins_types_limits_and_receipts(self):
        good_replies = ev.known_good_replies("choice")
        bad_replies = ev.negative_fixture_replies("choice")

        def rejects(obs, replies=good_replies, arm="choice"):
            score = ev.score_replies(arm, replies)
            with self.subTest(obs=str(obs)[:120]):
                with self.assertRaises(ValueError):
                    ev._validate_observation(obs, score, arm)

        base = observation("choice")
        for shape in (None, [], {}, "obs",
                      {**base, "extra": 1},
                      {key: value for key, value in base.items() if key != "failure_reason"}):
            rejects(shape)

        for model in ("model", None, [],
                      {**ev.MODEL_PIN, "id": "other"},
                      {**ev.MODEL_PIN, "quantization": "Q8_0"},
                      {**ev.MODEL_PIN, "role": "builder"},
                      {**ev.MODEL_PIN, "extra": 1}):
            rejects({**base, "model": model})

        for runtime in ("runtime", None, [],
                        {**ev.RUNTIME_PINS["baseline"]},
                        {**ev.RUNTIME_PINS["choice"], "grammar": "none"},
                        {**ev.RUNTIME_PINS["choice"], "max_generated_tokens": 512},
                        {**ev.RUNTIME_PINS["choice"], "context_tokens": 2048},
                        {**ev.RUNTIME_PINS["choice"], "n_gpu_layers": 99},
                        {**ev.RUNTIME_PINS["choice"], "temperature": 0.7},
                        {**ev.RUNTIME_PINS["choice"], "seed": 1},
                        {**ev.RUNTIME_PINS["choice"], "prompt_format": "chat template"},
                        {**ev.RUNTIME_PINS["choice"], "sha256": "0" * 64},
                        {**ev.RUNTIME_PINS["choice"], "extra": 1}):
            rejects({**base, "runtime": runtime})
        rejects(observation("baseline"), arm="choice")
        rejects({**base, "runtime": ev.BASELINE_RUNTIME_PIN}, arm="choice")

        for invocations in (0, -1, len(ev.CASES) + 1, True, False,
                            8.0, "8", None):
            rejects({**base, "model_invocations": invocations})
        rejects({**base, "model_invocations": 3})

        for key in ("input_tokens", "output_tokens"):
            for value in (True, False, -1, 1.5, "1", [], {}):
                rejects({**base, key: value})
        for key in ("setup_wall_seconds", "ttft_seconds", "decode_wall_seconds",
                    "verification_wall_seconds", "total_wall_seconds",
                    "host_peak_ram_mib", "host_peak_vram_mib"):
            for value in (-0.1, float("nan"), float("inf"), float("-inf"),
                          True, False, "1", [], {}):
                rejects({**base, key: value})
        rejects({**base, "total_wall_seconds": 0})
        rejects({**base, "total_wall_seconds": 0.0})
        rejects({**base, "total_wall_seconds": -1.0})
        rejects({**base, "ttft_seconds": 12.01})
        rejects({**base, "setup_wall_seconds": 13.0})

        rejects({**base, "host_peak_ram_mib": 13500.1})
        rejects({**base, "host_peak_vram_mib": 4800.1})
        rejects({**base, "display": "hdmi"})
        rejects({**base, "display": True})
        rejects({**base, "display": None, "host_peak_vram_mib": 4800.1})
        rejects({**base, "host_peak_vram_mib": 5300.1, "display": "internal"})
        for display, vram, ram in (
            ("internal", 5300.0, 13500.0),
            ("external", 4800.0, 13500.0),
            (None, 4800.0, 13500.0),
        ):
            accepted = ev.build_run_record(
                "choice", good_replies,
                {**base, "display": display, "host_peak_vram_mib": vram,
                 "host_peak_ram_mib": ram},
            )
            self.assertEqual(accepted["display"], display)
            self.assertEqual(accepted["host_peak_vram_mib"], vram)

        for reason in ("", "   ", " bad", "bad ", "a\nb", "a\r", "a\x00",
                       "a\tb", "x" * 241, 1, True, []):
            rejects({**base, "failure_reason": reason})
        rejects({**base, "failure_reason": "unexpected failure"})
        rejects({**base, "failure_reason": None}, replies=bad_replies)
        for reason in ("", "   ", " bad", "bad ", "a\nb", "a\x00", "x" * 241, 1, True):
            rejects({**base, "failure_reason": reason}, replies=bad_replies)
        failed = ev.build_run_record(
            "choice", bad_replies, {**base, "failure_reason": "fixed failure accounting"},
        )
        self.assertEqual(failed["failure_reason"], "fixed failure accounting")

        receipt_list = ["a" * 64, "b" * 64]
        for receipts in ([], receipt_list + [receipt_list[0]],
                         ["A" * 64], ["a" * 63], ["a" * 65], ["g" * 64],
                         [1], [True], ["a" * 64 + " "], "a" * 64,
                         {receipt_list[0]}, None,
                         [f"{index:064x}" for index in range(1, 18)]):
            rejects({**base, "receipt_sha256": receipts})
        tuple_record = ev.build_run_record(
            "choice", good_replies, {**base, "receipt_sha256": tuple(receipt_list)},
        )
        self.assertEqual(tuple_record["receipt_sha256"], receipt_list)

    def test_warm_plan_scoring_and_records_do_not_run_candidates_or_write(self):
        # Cold preparation creates only a disposable temp Git fixture; once
        # prepared, public plan/scoring/record paths need no subprocess/write.
        ev.build_plan()
        with patch("scripts.eaa_choice_eval.subprocess.check_output",
                   side_effect=AssertionError("unexpected subprocess")), \
                patch("scripts.eaa_choice_eval.subprocess.run",
                      side_effect=AssertionError("unexpected subprocess")), \
                patch("scripts.eaa_choice.deterministic_replacement",
                      side_effect=AssertionError("unexpected compiler")), \
                patch.object(Path, "write_bytes",
                             side_effect=AssertionError("unexpected write")), \
                patch.object(Path, "write_text",
                             side_effect=AssertionError("unexpected write")), \
                patch("socket.socket", side_effect=AssertionError("unexpected network")):
            plan = ev.build_plan()
            self.assertEqual(plan["actual_local_model_invocations"], 0)
            self.assertTrue(ev.self_check()["controls_passed"])
            record = ev.build_run_record(
                "choice", ev.known_good_replies("choice"), observation("choice"),
            )
            self.assertEqual(record["verified_correct"], len(ev.CASES))
            self.assertEqual(record["verified_tasks_per_minute"], 40.0)

    def test_module_has_no_network_or_dynamic_execution_imports(self):
        tree = ast.parse(Path(ev.__file__).read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertNotIn("socket", imported)
        self.assertNotIn("urllib", imported)
        self.assertNotIn("requests", imported)
        calls = {
            node.func.id for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        for forbidden in ("eval", "exec", "compile", "__import__"):
            self.assertNotIn(forbidden, calls)


if __name__ == "__main__":
    unittest.main()
