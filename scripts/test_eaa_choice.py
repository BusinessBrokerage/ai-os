"""Deterministic tests for controller-owned alternatives; no model invocation."""
import json
import unittest
from unittest.mock import patch

from scripts.eaa_choice import MAX_REPLY_BYTES, prepare_catalog, resolve_choice
from scripts import test_eaa_edit


class ChoiceTests(unittest.TestCase):
    # Reuse the pinned fixture without inheriting its test suite.
    setUp = test_eaa_edit.EaaEditTests.setUp
    git = test_eaa_edit.EaaEditTests.git

    def prepare(self, rules=None):
        if rules is None:
            rules = ((self.request["old"], "    value = x + 2\n"),
                     (self.request["old"], "    value = x - 1\n"))
        return prepare_catalog(self.cto, self.rev, self.ticket, "work", rules)

    def test_exact_choice_and_wrong_choice_are_only_previews(self):
        before = self.target.read_bytes()
        catalog = self.prepare()
        for i, expected in ((1, "x + 2"), (2, "x - 1")):
            out = resolve_choice(catalog, catalog.reply(i))
            self.assertEqual(out["status"], "SHADOW_CANDIDATE")
            self.assertIn(expected, out["diff"])
            self.assertFalse(out["applied"])
            self.assertFalse(out["execution_authorized"])
            self.assertIsNone(out["verified_success"])
            self.assertEqual(out["catalog_sha256"], catalog.scope)
        self.assertEqual(before, self.target.read_bytes())
        self.assertEqual(self.git("status", "--porcelain"), "")

    def test_abstain_and_invalid_replies(self):
        catalog = self.prepare()
        valid = catalog.reply(1)
        for reply in (catalog.reply(0), b"", b" " + valid, valid + b"\n",
                      b"{} align", valid + valid, valid.replace(b'"choice":1', b'"choice":true'),
                      valid.replace(b'"choice":1', b'"choice":3'),
                      valid.replace(b'"choice":1', b'"choice":1,"choice":2'),
                      valid[:-1] + b',"new":"evil"}',
                      b"x" * (MAX_REPLY_BYTES + 1), valid.decode()):
            with self.subTest(reply=reply[:100]):
                out = resolve_choice(catalog, reply)
                self.assertEqual(out["status"], "HOLD")
                self.assertFalse(out["execution_authorized"])
                self.assertFalse(out["applied"])
                self.assertIsNone(out["verified_success"])

    def test_grammar_exactly_matches_whole_literals(self):
        catalog = self.prepare()
        # Verify the generated literal alternatives, not llama.cpp runtime support.
        grammar = catalog.grammar
        self.assertTrue(grammar.startswith("root ::= "))
        literals = grammar.removeprefix("root ::= ").strip().split(" | ")
        self.assertEqual([json.loads(x).encode("ascii") for x in literals],
                         [catalog.reply(i) for i in range(3)])
        self.assertLessEqual(max(map(len, (catalog.reply(i) for i in range(3)))),
                             MAX_REPLY_BYTES)

    def test_reject_stale_catalog_even_when_choice_id_matches(self):
        catalog = self.prepare()
        reversed_rules = ((self.request["old"], "    value = x - 1\n"),
                          (self.request["old"], "    value = x + 2\n"))
        changed = self.prepare(reversed_rules)
        self.assertNotEqual(catalog.scope, changed.scope)
        self.assertEqual(resolve_choice(changed, catalog.reply(1))["status"], "HOLD")
        self.ticket.verify_cmd = "python -m unittest extra"
        changed_verifier = self.prepare()
        self.assertNotEqual(catalog.scope, changed_verifier.scope)
        self.assertEqual(resolve_choice(changed_verifier, catalog.reply(1))["status"], "HOLD")

    def test_catalog_bounds_duplicate_and_invalid_alternative(self):
        valid = (self.request["old"], "    value = x + 2\n")
        invalid = (self.request["old"], "    return x\n\ndef injected():\n    pass\n")
        for rules in ((), (valid,), (valid, valid), (valid,) * 5,
                      (valid, invalid), (valid, ("bad", "entry")), (valid, (1, 2))):
            with self.subTest(rules=rules), self.assertRaises(ValueError):
                self.prepare(rules)

    def test_selection_does_not_read_repo_or_call_compiler(self):
        catalog = self.prepare()
        with patch("scripts.eaa_choice.deterministic_replacement", side_effect=AssertionError):
            self.assertEqual(resolve_choice(catalog, catalog.reply(2))["choice"], 2)

    def test_protected_target_rejected_before_choice(self):
        self.ticket.target_files = ["docs/adr/protected.py"]
        with self.assertRaises(ValueError):
            self.prepare()


if __name__ == "__main__":
    unittest.main()
