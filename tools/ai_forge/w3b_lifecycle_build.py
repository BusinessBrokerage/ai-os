"""Pure build-input binding for the distinct W3-B lifecycle package.

No subprocess, file write, staging, runtime entry, native call or authority.
The reviewed build wrapper supplies the exact source bytes and artifact hashes.
"""
from __future__ import annotations

import hashlib
import re

PURPOSE = "AIOS_GOVERNOR_W3B_LIFECYCLE_V1"
RESOURCE_NAME = "Aios.Governor.Stage.ps1"
HELPER_NAME = "AiosGovernorStageNativeV1.cs"
SCRIPT_SHA256 = "6a492dc09e8c69b36cc462a6b5a62eb2c62fc66d3332712adb70b7753788b1e8"
HELPER_SHA256 = "50ce628bedbccd27cb1ef4639008c67306a57354e3a1e704a307b63dc86a8a74"
HELPER_BYTES = 5675
ARTIFACT_NAMES = ("startup-bootstrap.exe", "stage-control.exe", "lifecycle-control.exe", "fixture.exe")


def extract_precompiled_helper(script: bytes) -> bytes:
    """Accept only the existing pinned literal; preserve the exact source span."""
    if type(script) is not bytes or not 0 < len(script) <= 65536 or hashlib.sha256(script).hexdigest() != SCRIPT_SHA256:
        raise ValueError("exact embedded stage script required")
    matches = re.findall(rb'^    Add-Type -TypeDefinition @"\r?\n(.*?)^"@ -ErrorAction Stop\r?$', script, re.M | re.S)
    if (len(matches) != 1 or len(matches[0]) != HELPER_BYTES or
            hashlib.sha256(matches[0]).hexdigest() != HELPER_SHA256 or
            matches[0].count(b"public static class AiosGovernorStageNativeV1") != 1):
        raise ValueError("precompiled stage helper differs")
    return matches[0]


def _hex(value: object, size: int) -> bool:
    return type(value) is str and len(value) == size and value != "0" * size and re.fullmatch(r"[0-9a-f]+", value) is not None


def manifest_bytes(*, run: str, bootstrap_sha256: str, actor_sha256: str,
                   controller_sha256: str, fixture_sha256: str) -> bytes:
    """Canonical producer only; native retained-file parsers must verify independently."""
    digests = (bootstrap_sha256, actor_sha256, controller_sha256, fixture_sha256)
    if not _hex(run, 32) or not all(_hex(v, 64) for v in digests) or len(set(digests)) != 4:
        raise ValueError("distinct exact lifecycle run/artifact pins required")
    raw = (f"{PURPOSE}\nrun {run}\nstage_control_sha256 {actor_sha256}\n"
           f"lifecycle_control_sha256 {controller_sha256}\nfixture_sha256 {fixture_sha256}\n"
           f"bootstrap_sha256 {bootstrap_sha256}\n").encode("ascii")
    if len(raw) > 512 or hashlib.sha256(raw).hexdigest() in digests:
        raise ValueError("manifest identity collision or size mismatch")
    return raw
