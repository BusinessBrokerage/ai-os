"""Fail-closed daemon consent check for Forge's online discovery and research."""

from __future__ import annotations

import json
import secrets
import socket
import sys
import time
import urllib.request
from collections.abc import Callable
from typing import Any

DAEMON_SOCKET = "/run/ai-os/ai-osd.sock"
EGRESS_METHOD = "org.aios.Engine.GetEgressPolicy"
CONTEXT_TTL_MS = 1000
MAX_FRAME_BYTES = 4096
OPT_IN_FLAGS = (
    "discovery_opt_in",
    "huggingface_opt_in",
    "overflow_opt_in",
    "telemetry_opt_in",
)
ContextProvider = Callable[[str], dict[str, Any] | None]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def query_daemon(nonce: str) -> dict[str, Any] | None:
    if sys.platform != "linux":
        return None
    request = json.dumps({"method": EGRESS_METHOD, "priority": 2, "params": {"nonce": nonce}})
    deadline = time.monotonic() + CONTEXT_TTL_MS / 1000
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(CONTEXT_TTL_MS / 1000)
        conn.connect(DAEMON_SOCKET)
        conn.sendall((request + "\n").encode("utf-8"))
        frame = bytearray()
        while len(frame) < MAX_FRAME_BYTES:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            conn.settimeout(remaining)
            chunk = conn.recv(MAX_FRAME_BYTES - len(frame))
            if not chunk:
                return None
            frame.extend(chunk)
            if b"\n" in chunk:
                return json.loads(frame.partition(b"\n")[0])
    return None


def require_discovery_consent(provider: ContextProvider) -> None:
    """Consume one fresh, clean daemon response immediately before opening the URL."""
    nonce = secrets.token_hex(16)
    started_ms = time.time_ns() // 1_000_000
    started = time.monotonic()
    try:
        frame = provider(nonce)
    except Exception as exc:
        raise PermissionError("egress_policy_unavailable") from exc
    if not isinstance(frame, dict) or frame.get("method") != EGRESS_METHOD or frame.get("ok") is not True:
        raise PermissionError("egress_policy_unavailable")
    context = frame.get("result")
    if not isinstance(context, dict) or context.get("nonce") != nonce:
        raise PermissionError("egress_policy_unavailable")
    version = context.get("version")
    seq = context.get("seq")
    issued = context.get("issued_at_ms")
    expires = context.get("expires_at_ms")
    taint = context.get("taint_mask")
    now_ms = time.time_ns() // 1_000_000
    if (
        type(version) is not int or version != 1
        or type(seq) is not int or seq < 1
        or type(issued) is not int or not started_ms <= issued <= now_ms
        or type(expires) is not int or not now_ms < expires <= issued + CONTEXT_TTL_MS
        or time.monotonic() - started >= CONTEXT_TTL_MS / 1000
        or type(taint) is not int or not 0 <= taint <= 3
        or type(context.get("airgap_active")) is not bool
        or any(type(context.get(flag)) is not bool for flag in OPT_IN_FLAGS)
    ):
        raise PermissionError("egress_policy_unavailable")
    if context["airgap_active"]:
        raise PermissionError("airgap_blocked")
    if taint & 2:
        raise PermissionError("taint_secret_read_blocked")
    if taint:
        raise PermissionError("tainted_context_blocked")
    if not context["discovery_opt_in"]:
        raise PermissionError("discovery_disabled")
