"""Offline bounded choice adapter for EAA exact-edit previews.

Only the supervisor supplies the alternative exact replacements, pinned
revision, ticket and symbol. Model output is a tiny canonical choice, never
a path, code, command, argument or authority. No writes or execution.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json

from scripts.eaa_edit import deterministic_replacement

MAX_CHOICES = 4
MAX_REPLY_BYTES = 112


def _canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


@dataclass(frozen=True)
class ChoiceCatalog:
    """Controller-local prepared catalog; never deserialize from model output."""

    previews: tuple[bytes, ...]

    @property
    def scope(self) -> str:
        # Binds revisions, ticket, policy, verifier, target and every alternative.
        return hashlib.sha256(_canonical([p.decode("ascii") for p in self.previews])).hexdigest()

    def reply(self, number: int) -> bytes:
        if type(number) is not int or not 0 <= number <= len(self.previews):
            raise ValueError("invalid choice number")
        return _canonical({"choice": number, "scope": self.scope})

    @property
    def grammar(self) -> str:
        # Fixed ASCII literals: no arbitrary grammar fragment from the model.
        alternatives = [json.dumps(self.reply(i).decode("ascii"))
                        for i in range(len(self.previews) + 1)]
        return "root ::= " + " | ".join(alternatives) + "\n"


def prepare_catalog(cto, revision, ticket, symbol,
                    rules: tuple[tuple[str, str], ...]) -> ChoiceCatalog:
    """Prevalidate all controller-owned alternatives; single rule needs no AI."""
    if type(rules) is not tuple or not 2 <= len(rules) <= MAX_CHOICES:
        raise ValueError("two to four alternatives required; one rule is deterministic")
    previews = []
    hashes = set()
    for rule in rules:
        if type(rule) is not tuple or len(rule) != 2 or any(type(v) is not str for v in rule):
            raise ValueError("invalid controller rule")
        result = deterministic_replacement(cto, revision, ticket, symbol, *rule)
        digest = result["candidate_sha256"]
        if digest in hashes:
            raise ValueError("duplicate candidate")
        hashes.add(digest)
        previews.append(_canonical(result))
    return ChoiceCatalog(tuple(previews))


def resolve_choice(catalog: ChoiceCatalog, reply: bytes) -> dict:
    """Resolve only a whole, exact emitted literal; never execute or apply it."""
    hold = {"status": "HOLD", "execution_authorized": False, "applied": False,
            "verified_success": None}
    if type(reply) is not bytes or len(reply) > MAX_REPLY_BYTES:
        return hold | {"reason": "invalid choice format"}
    if reply == catalog.reply(0):
        return hold | {"reason": "abstained"}
    for i, preview in enumerate(catalog.previews, 1):
        if reply == catalog.reply(i):
            return json.loads(preview) | {"method": "constrained_choice_preview",
                                          "choice": i, "catalog_sha256": catalog.scope,
                                          "status": "SHADOW_CANDIDATE",
                                          "execution_authorized": False, "applied": False,
                                          "verified_success": None}
    return hold | {"reason": "unrecognized choice or mismatched catalog"}
