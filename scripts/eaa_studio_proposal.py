"""Offline Studio local proposal contract; deliberately no executor/endpoint/admission.
The future authenticated controller owns atomic claim, deadline and reconciliation.
These checks validate evidence shape/binding, NOT its authenticity or authority.
"""
from dataclasses import dataclass
import hashlib
import json
import re
from scripts.eaa_context import pinned_text, POLICIES
from scripts.eaa_task_manifest import _inspect_manifest
from scripts.eaa_edit import validate_candidate, MAX_REQUEST_BYTES
from tools.ai_forge.queue import TaskTicket

HEX = re.compile(r"[0-9a-f]{64}")
ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
ROUTES = {"cpu_router", "gpu_gateway"}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate key")
        value[key] = item
    return value

def reject_constant(value):
    raise ValueError("nonfinite JSON")

def load(raw, limit):
    if type(raw) is not bytes or not 1 <= len(raw) <= limit:
        raise ValueError("invalid bounded bytes")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                      parse_constant=reject_constant)

def exact(row, fields):
    if type(row) is not dict or set(row) != set(fields.split()):
        raise ValueError("closed fields mismatch")

def natural(n, limit):
    return type(n) is int and 0 <= n <= limit

def digest(value):
    return type(value) is str and HEX.fullmatch(value) is not None

def ident(value):
    return type(value) is str and ID.fullmatch(value) is not None

@dataclass(frozen=True)
class Scope:
    revision: str
    manifest_sha256: str
    ticket_id: str
    queue_sha256: str
    ticket_sha256: str
    path: str
    symbol: str
    base_sha256: str
    capsule_sha256: str
    verify_cmd_sha256: str
    input_sha256: str
    route: str
    runtime_sha256: str  # digest of independently pinned runtime/model/quantization/endpoint
    request_id: str
    context_limit: int
    output_limit: int


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def pinned_ticket(cto, revision, tid):
    queue_blob = pinned_text(cto, revision, "tasks/queue.json")
    queue = load(queue_blob["text"].encode(), 8*1024*1024)
    rows = [row for row in queue["tickets"] if row["id"] == tid]
    if len(rows) != 1:
        raise ValueError("unexpected pinned ticket count")
    row = rows[0]
    schema = TaskTicket("", "", "", [], "").to_dict()
    if set(row) != set(schema) or any(type(row[k]) is not type(v) for k,v in schema.items()):
        raise ValueError("complete typed queue row required")
    if any(type(x) is not str for key in ("target_files", "constraints") for x in row[key]):
        raise ValueError("bad typed list")
    if (row["status"] != "pending" or row["attempts"] != 0 or row["max_attempts"] != 1
            or not natural(row["vram_req_mb"], 5300) or not natural(row["estimated_tokens"], 8192)):
        raise ValueError("fresh one-attempt pinned ticket required")
    return TaskTicket.from_dict(row), queue_blob["sha256"], sha(canonical(row))


def prepare(cto, manifest_bytes, route, runtime_sha256, request_id,
            context_limit, output_limit):
    """Offline pinning; canonical public prompt only, never a launch permit.
    Reviewed task goal/constraints and source must not contain private verifier material.
    The future controller must independently attest that content review and real tokenizer cap.
    No caller prompt, verifier command, entire compact capsule or private test is included.
    """
    if (type(route) is not str or route not in ROUTES or not digest(runtime_sha256) or not ident(request_id)
            or type(context_limit) is not int or not 4096 <= context_limit <= 8192
            or type(output_limit) is not int or not 1 <= output_limit <= 1024):
        raise ValueError("bad route or bounded input")
    manifest = load(manifest_bytes, 65536)
    report, snapshot = _inspect_manifest(cto, manifest, historical=False)
    entries = manifest["tasks"]
    if (len(entries) != 1 or len(entries[0]["required_symbols"]) != 1
            or entries[0]["depends_on"] or report["tasks"][0]["split_required"]):
        raise ValueError("ambiguous task or unresolved split/dependency")
    entry, task = entries[0], report["tasks"][0]
    if report["dispatch_allowed"] is not False:
        raise ValueError("manifest is not a suitable offline input")
    rev, tid, path = manifest["revision"], entry["ticket_id"], task["allowed_files"][0]
    ticket, queue_sha, row_sha = pinned_ticket(cto, rev, tid)
    if queue_sha != report["queue_sha256"] or ticket.target_files != [path]:
        raise ValueError("manifest queue binding mismatch")
    # Reuse only source and policy bytes already SHA-verified for this exact
    # invocation/commit. The strict queue re-read and final HEAD check remain.
    source = snapshot.read(path)
    prompt_bytes = canonical({"schema":"studio_proposal_v1", "revision":rev,
        "ticket_id":tid,"path":path,"base_sha256":source["sha256"],
        "symbol":entry["required_symbols"][0], "goal":ticket.goal,
        "constraints":ticket.constraints, "source":source["text"],
        "policy_sha256":{name:snapshot.read(name)["sha256"] for name in POLICIES},
        "public_policy":"Single scoped local builder proposal only; preserve signature and unrelated code; never modify protected paths, tests, verifier, or release controls; no tool, system, or network operations; independent verifier decides.",
        "output":"One exact LF complete-line JSON edit with commit,path,base_sha256,first_line,last_line,old,new; max 40 lines each, 4096 bytes each. No tools, no execution, no apply."})
    # Byte count is a conservative planning bound, not a measured tokenizer result.
    if len(prompt_bytes) + output_limit + 512 > context_limit:
        raise ValueError("canonical public prompt exceeds conservative byte budget")
    if cto._git("rev-parse", "HEAD").decode("ascii").strip() != rev:
        raise ValueError("revision changed during prepare")
    scope = Scope(rev, sha(manifest_bytes), tid, queue_sha, row_sha, path, entry["required_symbols"][0],
                  source["sha256"], task["capsule_sha256"], sha(ticket.verify_cmd.encode()),
                  sha(prompt_bytes), route, runtime_sha256, request_id, context_limit, output_limit)
    return scope, prompt_bytes


def validate_receipts(scope, admission, observed, candidate_bytes):
    """Pure receipt consistency. All inputs supplied by a future authenticated controller.
    Require a durable single-use broker claim and release proof, not a shadow preview.
    Missing governor or any field mismatch fails closed. No callable executor exists here.
    """
    exact(admission, "source request_id manifest_sha256 input_sha256 route runtime_sha256 reservation_id claim_id owner_sha256 admitted_ms expires_ms inventory_sha256 telemetry_sha256")
    exact(observed, "source request_id manifest_sha256 input_sha256 route runtime_sha256 reservation_id claim_id owner_sha256 started_ms finished_ms input_tokens output_tokens external_requests cost_microunits attempts applied fallback inference_executed output_sha256 release_sha256")
    if admission["source"] != "protected_atomic_controller" or observed["source"] != "studio_authenticated_controller":
        raise ValueError("shadow or unknown source")
    for key in ("request_id", "manifest_sha256", "input_sha256", "route", "runtime_sha256"):
        if admission[key] != getattr(scope, key) or observed[key] != getattr(scope, key):
            raise ValueError("scope/route substitution")
    for key in ("reservation_id", "claim_id", "owner_sha256"):
        if not digest(admission[key]) or observed[key] != admission[key]:
            raise ValueError("reservation/owner substitution")
    for key in ("inventory_sha256", "telemetry_sha256"):
        if not digest(admission[key]):
            raise ValueError("missing admission evidence")
    for key in ("admitted_ms", "expires_ms"):
        if not natural(admission[key], 2**53-1):
            raise ValueError("missing admission time")
    for key in ("started_ms", "finished_ms"):
        if not natural(observed[key], 2**53-1):
            raise ValueError("missing execution time")
    if not (admission["admitted_ms"] <= observed["started_ms"] <= observed["finished_ms"] <= admission["expires_ms"]
            and 0 < admission["expires_ms"]-admission["admitted_ms"] <= 120000):
        raise ValueError("execution deadline mismatch")
    if (not natural(observed["input_tokens"], scope.context_limit)
            or not natural(observed["output_tokens"], scope.output_limit)
            or observed["input_tokens"] == 0 or observed["output_tokens"] == 0
            or observed["input_tokens"] + observed["output_tokens"] > scope.context_limit
            or not natural(observed["external_requests"], 0)
            or not natural(observed["cost_microunits"], 0)
            or not natural(observed["attempts"], 1) or observed["attempts"] != 1
            or observed["applied"] is not False or observed["fallback"] is not False
            or observed["inference_executed"] is not True
            or not digest(observed["release_sha256"])
            or type(candidate_bytes) is not bytes or not 1 <= len(candidate_bytes) <= MAX_REQUEST_BYTES
            or observed["output_sha256"] != sha(candidate_bytes)):
        raise ValueError("incomplete/forbidden execution evidence")


def finish(cto, scope, manifest_bytes, admission, observed, candidate_bytes):
    """Reconstruct all immutable pins, inspect output, and return shape-only HOLD."""
    rebuilt, _ = prepare(cto, manifest_bytes, scope.route, scope.runtime_sha256,
                         scope.request_id, scope.context_limit, scope.output_limit)
    if rebuilt != scope:
        raise ValueError("stale or substituted immutable scope")
    ticket, queue_sha, row_sha = pinned_ticket(cto, scope.revision, scope.ticket_id)
    if (queue_sha != scope.queue_sha256 or row_sha != scope.ticket_sha256
            or sha(ticket.verify_cmd.encode()) != scope.verify_cmd_sha256):
        raise ValueError("changed immutable queue row")
    validate_receipts(scope, admission, observed, candidate_bytes)
    candidate = validate_candidate(cto, scope.revision, ticket, scope.symbol,
                                   load(candidate_bytes, MAX_REQUEST_BYTES))
    return {"decision": "HOLD", "proposal_shape_valid": True,
            "receipt_shape_valid": True, "native_authenticated": False,
            "dispatch_authorized": False, "applied": False, "verified_success": None,
            "release_authorized": False, "candidate": candidate}
