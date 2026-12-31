"""Paired synthetic MCP status benchmark; no socket, service, inference or release evidence."""
from __future__ import annotations

from collections import Counter
import hashlib
from io import BytesIO
import json
from pathlib import Path
import socket
import statistics
import sys
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import studio_mcp  # noqa: E402

SAMPLES = 20
LEGACY_URL = "http://127.0.0.1:8795"
COMPACT_URL = "http://127.0.0.1:3000"


def _encode(payload):
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def fixture():
    """Fixed synthetic snapshot; no repository/user/runtime data."""
    tickets = [
        {"id": f"T-{i:03}", "title": f"Fixture task {i}", "tier": "T1",
         "status": ("passed", "pending", "failed", "escalated")[i % 4],
         "attempts": i % 3, "goal": "Synthetic verification context: " + ("\u03b1\u03b2\u03b3 " * 16),
         "last_error": None}
        for i in range(128)
    ]
    state = {"model": "fixture-model", "health": {"healthy": True, "detail": "ready"}, "tickets": tickets}
    sprint = {"running": False, "stage": "idle", "summary": "fixture ready",
              "current_ticket_id": None, "completed_count": 32, "total_count": len(tickets)}
    counts = dict(Counter(t["status"] for t in tickets))
    compact = {"schema_version": 1, "dispatch_authorized": False, "model": state["model"],
               "health": state["health"], "counts": counts, "sprint": sprint}
    bodies = {LEGACY_URL + "/api/state": _encode(state),
              LEGACY_URL + "/api/sprint/live": _encode(sprint),
              COMPACT_URL + "/api/mcp/status": _encode(compact)}
    expected = {"model": state["model"], "health": state["health"], "counts": counts, "sprint": sprint}
    return bodies, expected


class FixtureOpener:
    """Replace the entire transport. Unknown URL or policy changes fail."""
    def __init__(self, bodies):
        self.bodies = bodies
        self.requests = []
        self.read_sizes = []
        self.bytes_read = 0

    def open(self, request, *, timeout):
        url = request.full_url
        if url not in self.bodies or request.get_method() != "GET" or timeout != 12:
            raise ValueError("unexpected fixture request")
        self.requests.append(url)
        body = self.bodies[url]
        # get_json uses a bounded read. Count actual bytes consumed, not bytes allocated.
        owner = self

        class Response(BytesIO):
            def read(self, size=-1):
                owner.read_sizes.append(size)
                data = super().read(size)
                owner.bytes_read += len(data)
                return data

        return Response(body)


def run_sample(mode, bodies, expected):
    target = LEGACY_URL if mode == "legacy" else COMPACT_URL
    opener = FixtureOpener(bodies)
    with (patch.object(studio_mcp, "_opener", opener),
          patch.object(socket.socket, "connect", side_effect=AssertionError("network prohibited")),
          patch.object(socket.socket, "connect_ex", side_effect=AssertionError("network prohibited")),
          patch.object(socket, "create_connection", side_effect=AssertionError("network prohibited"))):
        started = time.perf_counter_ns()
        result = studio_mcp._studio_status(target)
        elapsed = time.perf_counter_ns() - started
    if result != {"studio_url": target, **expected}:
        raise ValueError("MCP status projection mismatch")
    routes = ([target + "/api/state", target + "/api/sprint/live"] if mode == "legacy"
              else [target + "/api/mcp/status"])
    sizes = [4_000_001, 4_000_001] if mode == "legacy" else [2049]
    if (opener.requests != routes or opener.read_sizes != sizes
            or opener.bytes_read != sum(len(bodies[r]) for r in routes)):
        raise ValueError("MCP status request/payload mismatch")
    return {"wall_ns": elapsed, "payload_bytes": opener.bytes_read, "calls": len(routes)}


def benchmark():
    bodies, expected = fixture()
    pairs = []
    for i in range(SAMPLES):
        order = ("legacy", "compact") if i % 2 == 0 else ("compact", "legacy")
        results = {mode: run_sample(mode, bodies, expected) for mode in order}
        pairs.append({"sample": i + 1, "order": list(order), **results})
    summary = {}
    for mode in ("legacy", "compact"):
        rows = [p[mode] for p in pairs]
        summary[mode] = {"median_wall_ns": statistics.median(r["wall_ns"] for r in rows),
                         "payload_bytes": rows[0]["payload_bytes"], "calls": rows[0]["calls"]}
    return {
        "scope": "synthetic Python MCP client through in-memory transport; bytes are response bodies only; no actual HTTP or Node state assembly",
        "sample_count": SAMPLES,
        "fixture_sha256": {url: hashlib.sha256(body).hexdigest() for url, body in bodies.items()},
        "identical_projected_outputs": True,
        "summary": summary, "pairs": pairs,
        "production_latency": None, "model_tokens": None, "release_evidence": False,
        "dispatch_authorized": False,
    }


if __name__ == "__main__":
    print(json.dumps(benchmark(), indent=2, allow_nan=False))
