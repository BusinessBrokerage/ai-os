"""Synthetic Python FIM experiment; never runs generated code or calls a model.

The restricted AST interpreter checks finite input/output vectors, not general
program correctness. No sandbox, dispatch, or promotion authority is implied.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import operator
import sys
from dataclasses import dataclass

MAX_BYTES = 512
MAX_NODES = 80
MAX_INT = 10**9
SUFFIX = "\n    return result\n"


@dataclass(frozen=True)
class Case:
    id: str
    args: tuple[str, ...]
    intent: str
    reference: str
    vectors: tuple[tuple[tuple[int | bool, ...], int | bool], ...]

    @property
    def prefix(self) -> str:
        return f"def solve({', '.join(self.args)}):\n    \"\"\"{self.intent}\"\"\"\n    result = "

    @property
    def prompt(self) -> str:
        return "<|fim_prefix|>" + self.prefix + "<|fim_suffix|>" + SUFFIX + "<|fim_middle|>"


# Independent expected values, including boundary and negative cases.
CASES = (
    Case("F01", ("used", "cap"), "Nonnegative remaining capacity.", "max(0, cap-used)",
         (((130, 100), 0), ((100, 100), 0), ((0, 100), 100), ((45, 100), 55))),
    Case("F02", ("used", "need", "cap"), "True if requested capacity fits inclusively.", "used+need <= cap",
         (((50, 50, 100), True), ((50, 51, 100), False), ((0, 0, 0), True), ((80, 0, 79), False))),
    Case("F03", ("v", "lo", "hi"), "Clamp v to inclusive bounds.", "min(hi, max(lo, v))",
         (((-3, 0, 9), 0), ((9, 0, 9), 9), ((10, 0, 9), 9), ((4, 0, 9), 4), ((-4, -5, -2), -4))),
    Case("F04", ("size", "chunk"), "Number of positive-size chunks needed, including partial last chunk.", "(size+chunk-1)//chunk",
         (((0, 4), 0), ((4, 4), 1), ((5, 4), 2), ((17, 8), 3))),
    Case("F05", ("ok", "stale"), "Allow only if healthy and not stale.", "ok and not stale",
         (((True, False), True), ((False, False), False), ((True, True), False), ((False, True), False))),
    Case("F06", ("attempts", "limit"), "True if no further attempt is permitted.", "attempts >= limit",
         (((0, 2), False), ((1, 2), False), ((2, 2), True), ((3, 2), True))),
    Case("F07", ("a", "b"), "Absolute difference between two readings.", "abs(a-b)",
         (((2, 8), 6), ((8, 2), 6), ((-3, 2), 5), ((0, 0), 0))),
    Case("F08", ("num", "den"), "Integer percentage, zero if denominator is zero.", "0 if den == 0 else num*100//den",
         (((1, 4), 25), ((2, 3), 66), ((5, 0), 0), ((0, 7), 0), ((3, 3), 100))),
    Case("F09", ("trial", "modes"), "Zero-based cyclic index for a nonnegative trial number.", "trial % modes",
         (((0, 3), 0), ((3, 3), 0), ((5, 3), 2), ((11, 4), 3))),
    Case("F10", ("flags", "mask"), "True if every required bit is present.", "(flags & mask) == mask",
         (((7, 3), True), ((5, 3), False), ((0, 0), True), ((4, 4), True), ((1, 2), False))),
    Case("F11", ("flags", "mask"), "Clear bits selected by the mask.", "flags & ~mask",
         (((7, 3), 4), ((5, 2), 5), ((0, 3), 0), ((15, 15), 0))),
    Case("F12", ("n",), "True for an even integer.", "n % 2 == 0",
         (((0,), True), ((1,), False), ((-2,), True), ((-3,), False))),
    Case("F13", ("ram_ok", "gpu_ok", "policy_ok"), "True only if all three checks pass.", "ram_ok and gpu_ok and policy_ok",
         (((True, True, True), True), ((False, True, True), False), ((True, False, True), False), ((True, True, False), False))),
    Case("F14", ("now", "deadline"), "True at or after the deadline.", "now >= deadline",
         (((5, 5), True), ((4, 5), False), ((6, 5), True), ((0, 0), True))),
    Case("F15", ("current", "previous"), "Positive increase, otherwise zero.", "max(0, current-previous)",
         (((4, 6), 0), ((6, 4), 2), ((6, 6), 0), ((0, 2), 0))),
    Case("F16", ("base", "factor", "cap"), "Multiply base by factor, limited to cap.", "min(cap, base*factor)",
         (((3, 2, 10), 6), ((6, 2, 10), 10), ((5, 2, 10), 10), ((0, 3, 10), 0))),
    Case("F17", ("size", "block"), "Largest multiple of positive block not exceeding size.", "size//block*block",
         (((0, 8), 0), ((7, 8), 0), ((8, 8), 8), ((18, 8), 16))),
    Case("F18", ("x", "low", "high"), "True strictly between lower and upper bounds.", "low < x < high",
         (((1, 1, 3), False), ((2, 1, 3), True), ((3, 1, 3), False), ((0, 1, 3), False))),
    Case("F19", ("a", "b", "c"), "Median of three integers.", "a+b+c-min(a,b,c)-max(a,b,c)",
         (((1, 9, 3), 3), ((9, 1, 3), 3), ((5, 5, 2), 5), ((-5, -1, -3), -3))),
    Case("F20", ("gpu_ready", "cpu_ready"), "True when exactly one of the two routes is ready.", "gpu_ready != cpu_ready",
         (((True, False), True), ((False, True), True), ((True, True), False), ((False, False), False))),
)
BY_ID = {case.id: case for case in CASES}
BIN = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
       ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod,
       ast.BitAnd: operator.and_, ast.BitOr: operator.or_, ast.BitXor: operator.xor}
UNARY = {ast.UAdd: operator.pos, ast.USub: operator.neg,
         ast.Invert: operator.invert, ast.Not: operator.not_}
CMP = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt,
       ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge}
CALLS = {"min": min, "max": max, "abs": abs}
NODES = (ast.Expression, ast.Constant, ast.Name, ast.Load, ast.BinOp, ast.UnaryOp,
         ast.BoolOp, ast.And, ast.Or, ast.Compare, ast.IfExp, ast.Call,
         *BIN, *UNARY, *CMP)


def bounded(value):
    if type(value) not in (int, bool) or abs(value) > MAX_INT:
        raise ValueError("outside typed integer domain")
    return value


def parse(case: Case, completion: str) -> ast.Expression:
    if (type(completion) is not str or len(completion.encode("utf-8")) > MAX_BYTES
            or not completion.strip() or any(c in completion for c in ("\r", "\n", "\0", "#", ";", "`"))):
        raise ValueError("one bounded expression required")
    tree = ast.parse(completion.strip(), mode="eval")
    nodes = list(ast.walk(tree))
    if len(nodes) > MAX_NODES or any(not isinstance(node, NODES) for node in nodes):
        raise ValueError("unsupported expression")
    function_names = {id(node.func) for node in nodes if isinstance(node, ast.Call)}
    for node in nodes:
        if isinstance(node, ast.Constant):
            bounded(node.value)
        if isinstance(node, ast.Name):
            allowed = CALLS if id(node) in function_names else case.args
            if node.id not in allowed:
                raise ValueError("unknown name")
        if isinstance(node, ast.Call):
            if (not isinstance(node.func, ast.Name) or node.func.id not in CALLS
                    or node.keywords or not 1 <= len(node.args) <= 4):
                raise ValueError("unsupported call")
            if (node.func.id == "abs" and len(node.args) != 1
                    or node.func.id in ("max", "min") and len(node.args) < 2):
                raise ValueError("invalid arity")
    return tree


def evaluate(node, env):
    """Interpret only the allowlisted nodes; never eval/exec/compile a completion."""
    ev = lambda child: evaluate(child, env)
    if isinstance(node, ast.Expression):
        return ev(node.body)
    if isinstance(node, ast.Constant):
        return bounded(node.value)
    if isinstance(node, ast.Name):
        return bounded(env[node.id])
    if isinstance(node, ast.BinOp):
        return bounded(BIN[type(node.op)](ev(node.left), ev(node.right)))
    if isinstance(node, ast.UnaryOp):
        return bounded(UNARY[type(node.op)](ev(node.operand)))
    if isinstance(node, ast.BoolOp):
        result = ev(node.values[0])
        for child in node.values[1:]:
            if isinstance(node.op, ast.And) and not result or isinstance(node.op, ast.Or) and result:
                break
            result = ev(child)
        return result
    if isinstance(node, ast.Compare):
        left = ev(node.left)
        for op, right_node in zip(node.ops, node.comparators):
            right = ev(right_node)
            if not CMP[type(op)](left, right):
                return False
            left = right
        return True
    if isinstance(node, ast.IfExp):
        return ev(node.body) if ev(node.test) else ev(node.orelse)
    if isinstance(node, ast.Call):
        return bounded(CALLS[node.func.id](*(ev(x) for x in node.args)))
    raise ValueError("unsupported AST node")


def score(case: Case, completion: str) -> dict:
    result = {"case_id": case.id, "reference_exact": False, "vectors_passed": 0,
              "vectors_total": len(case.vectors), "fixture_pass": False,
              "dispatch_authorized": False, "model_run": False}
    try:
        tree = parse(case, completion)
        result["reference_exact"] = completion.strip() == case.reference
        for args, expected in case.vectors:
            value = evaluate(tree, dict(zip(case.args, args)))
            result["vectors_passed"] += int(type(value) is type(expected) and value == expected)
        result["fixture_pass"] = result["vectors_passed"] == result["vectors_total"]
    except (ValueError, SyntaxError, UnicodeError, RecursionError, ArithmeticError, TypeError, KeyError):
        result["failure"] = "invalid_or_out_of_domain_expression"
    return result


def public_cases() -> list[dict]:
    return [{"case_id": c.id, "prefix": c.prefix, "suffix": SUFFIX, "prompt": c.prompt,
             "prompt_sha256": hashlib.sha256(c.prompt.encode()).hexdigest()} for c in CASES]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--score", choices=BY_ID, help="Score one externally captured completion from stdin")
    args = parser.parse_args()
    if args.score:
        raw = sys.stdin.buffer.read(MAX_BYTES + 1)
        try:
            completion = raw.decode("utf-8")
        except UnicodeError:
            completion = ""
        result = score(BY_ID[args.score], completion)
    else:
        result = {"scope": "synthetic_fim_prompts_only", "cases": public_cases(),
                  "actual_runs": 0, "dispatch_authorized": False}
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
