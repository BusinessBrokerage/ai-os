import unittest

from scripts import eaa_fim as f


class TestFIM(unittest.TestCase):
    def test_reference_vectors(self):
        self.assertEqual(len(f.CASES), 20)
        self.assertEqual(len(f.BY_ID), 20)
        for case in f.CASES:
            with self.subTest(case=case.id):
                self.assertGreaterEqual(len(case.vectors), 4)
                result = f.score(case, case.reference)
                self.assertTrue(result["fixture_pass"], result)
                self.assertFalse(result["dispatch_authorized"])
                self.assertFalse(result["model_run"])

    def test_semantically_equivalent_not_exact(self):
        result = f.score(f.BY_ID["F01"], "cap-used if used < cap else 0")
        self.assertTrue(result["fixture_pass"])
        self.assertFalse(result["reference_exact"])

    def test_wrong_boundary_and_wrong_type(self):
        self.assertFalse(f.score(f.BY_ID["F02"], "used+need < cap")["fixture_pass"])
        self.assertFalse(f.score(f.BY_ID["F05"], "1 if ok and not stale else 0")["fixture_pass"])
        self.assertFalse(f.score(f.BY_ID["F01"], "cap-used")["fixture_pass"])

    def test_no_execution_or_unsupported_nodes_even_dead_branch(self):
        case = f.BY_ID["F01"]
        for text in ("__import__('os').system('whoami')", "0 if True else open('x')",
                     "cap.__class__", "[x for x in (1,2)]", "max(*[0, cap])",
                     "(x:=0)", "2**100000", "cap # comment", "0; 1", "0\n1",
                     "min(cap)", "abs(cap,used)", "max", "0 if True else max", "0"*513,
                     "1000000001", "999999999*999999999", "cap//0", "True", "\ud800"):
            with self.subTest(text=repr(text)):
                self.assertFalse(f.score(case, text)["fixture_pass"])

    def test_public_prompts_do_not_include_references_or_vectors(self):
        prompts = f.public_cases()
        self.assertEqual(len(prompts), 20)
        for item, case in zip(prompts, f.CASES):
            self.assertEqual(set(item), {"case_id", "prefix", "suffix", "prompt", "prompt_sha256"})
            self.assertIn("<|fim_suffix|>", item["prompt"])
            self.assertTrue(item["prompt"].endswith("<|fim_middle|>"))
            self.assertNotIn(case.reference, item["prompt"])
            self.assertEqual(len(item["prompt_sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
