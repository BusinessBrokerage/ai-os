"""Offline R4 shadow scoring; never selects production traffic."""
from math import isfinite, log, sqrt
import hashlib
import json
import re

from .policy import MAX_LOCAL_ATTEMPTS, LOCAL_TICKET_WALL_BUDGET_MS, LOCAL_TICKET_TOKEN_BUDGET

LOCAL={"gpu_gateway","cpu_router"}
EXCLUDED={"policy_blocked","budget_exceeded","offline","backend_offline","infra_offline","no_model","sandbox_unavailable"}
def _eligible(row):
    reward=row.get("reward")
    return (row.get("inference_executed") is True
            and row.get("error_kind") not in EXCLUDED
            and isinstance(reward,(int,float)) and not isinstance(reward,bool)
            and isfinite(reward))

def shadow_metrics(rows, alpha=0.18):
    if not 0 < alpha <= 1:
        raise ValueError("alpha must be in (0,1]")
    rows=list(rows)
    valid=[r for r in rows if _eligible(r)]
    if not valid:
        return dict(count=0,excluded=len(rows),first_pass_rate=None,pass_rate=None,ema_reward=None)
    ema=valid[0]["reward"]
    for row in valid[1:]:
        ema=alpha*row["reward"]+(1-alpha)*ema
    return dict(count=len(valid),excluded=len(rows)-len(valid),
                first_pass_rate=sum(r.get("first_pass") is True and r.get("outcome")=="passed" for r in valid)/len(valid),
                pass_rate=sum(r.get("outcome")=="passed" for r in valid)/len(valid),ema_reward=ema)

def shadow_route(rows, healthy_routes, tier, gamma=0.90, c=0.30):
    if not 0 < gamma <= 1 or c<0:
        raise ValueError("invalid discount/exploration")
    arms=sorted(LOCAL.intersection(healthy_routes))
    if not arms:
        return None
    data=[r for r in rows if _eligible(r) and r.get("tier")==tier and r.get("route") in arms]
    tried={r["route"] for r in data}
    untried=[a for a in arms if a not in tried]
    if untried:
        return untried[0]
    ns={a:0. for a in arms}; rs=ns.copy()
    for i,r in enumerate(data):
        w=gamma**(len(data)-1-i)
        ns[r["route"]]+=w; rs[r["route"]]+=w*r["reward"]
    total=sum(ns.values())
    def score(a):
        return (rs[a]/ns[a] if ns[a] else 0)+c*sqrt(log(total+1)/(ns[a]+1))
    return max(arms,key=lambda a:(score(a),a=="gpu_gateway"))

# Narrow local-only evidence comparison; no provider/network or live scheduler.
# Admission and trace flags are supplied by reviewed callers, not established here.
_EFFORT_GATES = frozenset({"policy_eligible", "scope_pinned", "verifier_pinned",
    "dependencies_ready", "resource_admitted", "context_fits", "arms_qualified"})
_ARM_FIELDS = frozenset({"route", "provider", "model", "runtime_sha256",
    "quantization", "model_weight_sha256", "context_tokens", "requested_effort", "effective_effort"})
_ROW_FIELDS = frozenset({"ticket_id", "trial", "revision", "fixture_sha256",
    "verifier_sha256", "fixture_id", "episode_receipt_id", "episode_receipt_sha256",
    "elapsed_ms", "trace_verified", "cleanup_verified", "attempts"})
_ATTEMPT_FIELDS = frozenset({"arm", "inference_executed", "outcome",
    "error_kind", "verifier_passed", "duration_ms", "tokens", "attempt_receipt_id",
    "attempt_receipt_sha256"})
_RETRYABLE = frozenset({"bad_output", "verify_failed"})
_EFFORTS = frozenset({"none", "low", "medium", "high"})
# Match pinned local gateway role limits (CPU 4096, GPU 8192); no cap learning.
_CONTEXT_LIMITS = {"cpu_router":4096,"gpu_gateway":8192}


def _identity(value, size=128):
    return type(value) is str and bool(value) and len(value)<=size and re.fullmatch(r"[A-Za-z0-9_.:/@+-]+", value) is not None


def _hex(value, size):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{"+str(size)+r"}",value) is not None


def _arm(arm):
    return (type(arm) is dict and set(arm)==_ARM_FIELDS
            and type(arm["route"]) is str and arm["route"] in LOCAL
            and all(_identity(arm[k]) for k in ("provider","model","quantization"))
            and _hex(arm["runtime_sha256"],64) and _hex(arm["model_weight_sha256"],64)
            and type(arm["context_tokens"]) is int
            and 0<arm["context_tokens"]<=_CONTEXT_LIMITS[arm["route"]]
            and type(arm["requested_effort"]) is str and arm["requested_effort"] in _EFFORTS
            and type(arm["effective_effort"]) is str
            and arm["effective_effort"]==arm["requested_effort"])


def _attempt(item, expected_arm):
    return (type(item) is dict and set(item)==_ATTEMPT_FIELDS
            and _arm(item["arm"]) and item["arm"]==expected_arm
            and _hex(item["attempt_receipt_id"],64) and _hex(item["attempt_receipt_sha256"],64)
            and item["inference_executed"] is True
            and type(item["duration_ms"]) is int and 0<item["duration_ms"]<=LOCAL_TICKET_WALL_BUDGET_MS
            and type(item["outcome"]) is str and type(item["error_kind"]) is str
            and type(item["tokens"]) is int
            and 0<item["tokens"]<=min(LOCAL_TICKET_TOKEN_BUDGET,expected_arm["context_tokens"])
            and ((item["outcome"]=="passed" and item["verifier_passed"] is True and item["error_kind"]=="")
                 or (item["outcome"]=="failed" and item["verifier_passed"] is False
                     and type(item["error_kind"]) is str and item["error_kind"] in _RETRYABLE)))


def _receipt_hash(payload):
    """Canonical JSON contract binding, not signature or provenance attestation."""
    return hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(",",":"),
                                     ensure_ascii=True,allow_nan=False).encode("ascii")).hexdigest()


def _attempt_receipt_hash(row, mode, ordinal, item):
    binding={k:row[k] for k in ("ticket_id","fixture_id","trial","revision",
        "fixture_sha256","verifier_sha256","episode_receipt_id")}
    return _receipt_hash(dict(binding=binding,mode=mode,ordinal=ordinal,
        attempt={k:v for k,v in item.items() if k!="attempt_receipt_sha256"}))


def _episode_receipt_hash(row, mode):
    return _receipt_hash(dict(mode=mode,episode={k:v for k,v in row.items()
        if k!="episode_receipt_sha256"}))


def _unique_receipts(*groups):
    ids=set()
    digests=set()
    for group in groups:
        for row in group.values():
            pairs=[(row["episode_receipt_id"],row["episode_receipt_sha256"])]
            pairs.extend((a["attempt_receipt_id"],a["attempt_receipt_sha256"]) for a in row["attempts"])
            for identity,digest in pairs:
                if identity in ids or digest in digests:
                    raise ValueError("receipt reused")
                ids.add(identity)
                digests.add(digest)


def _matched_arm_rows(rows, direct, cheap_arm, strong_arm):
    if type(rows) is not list or not 1<=len(rows)<=512:
        raise ValueError("invalid trace count")
    result={}
    trials={}
    for row in rows:
        if (type(row) is not dict or set(row)!=_ROW_FIELDS
                or not _identity(row["ticket_id"]) or not _identity(row["fixture_id"])
                or not _hex(row["episode_receipt_id"],64) or not _hex(row["episode_receipt_sha256"],64)
                or type(row["trial"]) is not int or row["trial"] not in (1,2)
                or not _hex(row["revision"],40) or not _hex(row["fixture_sha256"],64)
                or not _hex(row["verifier_sha256"],64)
                or type(row["elapsed_ms"]) is not int or not 0<row["elapsed_ms"]<=LOCAL_TICKET_WALL_BUDGET_MS
                or row["trace_verified"] is not True or row["cleanup_verified"] is not True
                or type(row["attempts"]) is not list
                or not 1<=len(row["attempts"])<=MAX_LOCAL_ATTEMPTS):
            raise ValueError("invalid trace")
        attempts=row["attempts"]
        if direct:
            valid=len(attempts)==1 and _attempt(attempts[0],strong_arm)
        else:
            valid=(_attempt(attempts[0],cheap_arm)
                   and (len(attempts)==1 or (attempts[0]["outcome"]=="failed"
                        and _attempt(attempts[1],strong_arm))))
        if (not valid or sum(a["duration_ms"] for a in attempts)>row["elapsed_ms"]
                or sum(a["tokens"] for a in attempts)>LOCAL_TICKET_TOKEN_BUDGET):
            raise ValueError("attempt identity, outcome or budget mismatch")
        mode="direct" if direct else "cascade"
        if (row["episode_receipt_sha256"]!=_episode_receipt_hash(row,mode)
                or any(item["attempt_receipt_sha256"]!=_attempt_receipt_hash(row,mode,i,item)
                       for i,item in enumerate(attempts))):
            raise ValueError("receipt binding mismatch")
        key=(row["ticket_id"],row["trial"])
        if key in result:
            raise ValueError("duplicate trial")
        pins=(row["fixture_id"],row["revision"],row["fixture_sha256"],row["verifier_sha256"])
        prior=trials.setdefault(row["ticket_id"],(pins,set()))
        if prior[0]!=pins:
            raise ValueError("inconsistent ticket pins")
        prior[1].add(row["trial"])
        result[key]=row
    if (len(trials)<20 or len({pins[0] for pins,_ in trials.values()})!=len(trials)
            or len({pins[2] for pins,_ in trials.values()})!=len(trials)
            or any(trial_set!={1,2} for _,trial_set in trials.values())):
        raise ValueError("insufficient matched trials")
    return result


def _effort_metrics(rows):
    n=len(rows)
    passed=sum(row["attempts"][-1]["verifier_passed"] is True for row in rows)
    elapsed=sum(row["elapsed_ms"] for row in rows)
    tokens=sum(a["tokens"] for row in rows for a in row["attempts"])
    first=sum(row["attempts"][0]["verifier_passed"] is True for row in rows)
    escalated=[row["attempts"][1] for row in rows if len(row["attempts"])==2]
    recovered=sum(a["verifier_passed"] is True for a in escalated)
    return dict(trials=n,verified=passed,first_pass_rate=first/n,
                pass_rate=passed/n,elapsed_ms_per_verified=elapsed/passed if passed else None,
                tokens_per_verified=tokens/passed if passed else None,
                recovery_attempts=len(escalated),first_failures=n-first,
                conditional_recovery_rate=recovered/(n-first) if n>first else None,
                recovery_attempt_pass_rate=recovered/len(escalated) if escalated else None,
                recovery_mean_ms=sum(a["duration_ms"] for a in escalated)/len(escalated) if escalated else None,
                failed_first_episode_mean_ms=sum(r["elapsed_ms"] for r in rows if not r["attempts"][0]["verifier_passed"])/(n-first) if n>first else None)


def shadow_effort_decision(gates, cheap_arm, strong_arm, direct_rows, cascade_rows):
    """Compare matched, independently reviewed local episodes. Never authorize dispatch.

    One direct strong attempt versus one cheap attempt and at most one strong
    recovery after a genuine model failure. Failed terminal episodes count in
    elapsed and tokens. No imputed counterfactual, synthetic promotion, or
    reuse of legacy aggregated route confidence as an effort measurement.
    Supplied flags/digests are contractual evidence inputs, not attestations.
    Canonical receipt bindings prevent accidental reuse or drift, not fabrication
    by callers able to mint new IDs. Recommendations remain unqualified.
    """
    base=dict(decision="HOLD",dispatch_allowed=False,release_evidence=False,
              qualified=False,evidence_scope="CALLER_ASSERTED_CONTRACT_ONLY",
              recommendation=None,reason="admission_veto",metrics=None)
    if type(gates) is not dict or set(gates)!=_EFFORT_GATES or any(v is not True for v in gates.values()):
        return base
    if not _arm(cheap_arm) or not _arm(strong_arm) or cheap_arm==strong_arm:
        return {**base,"reason":"invalid_arm_identity"}
    try:
        direct=_matched_arm_rows(direct_rows,True,cheap_arm,strong_arm)
        cascade=_matched_arm_rows(cascade_rows,False,cheap_arm,strong_arm)
        if set(direct)!=set(cascade) or any(
                any(direct[k][p]!=cascade[k][p] for p in ("fixture_id","revision","fixture_sha256","verifier_sha256"))
                for k in direct):
            raise ValueError("unmatched exact fixtures")
        _unique_receipts(direct,cascade)
    except (ValueError,TypeError,KeyError):
        return {**base,"reason":"invalid_or_insufficient_trace"}
    d=_effort_metrics(list(direct.values()))
    c=_effort_metrics(list(cascade.values()))
    reg=sum(direct[k]["attempts"][-1]["verifier_passed"] is True
            and cascade[k]["attempts"][-1]["verifier_passed"] is False for k in direct)
    metrics=dict(direct=d,cascade=c,paired_regressions=reg)
    if not d["verified"]:
        return {**base,"reason":"no_verified_baseline","metrics":metrics}
    if not c["recovery_attempts"]:
        return {**base,"reason":"no_observed_recovery","metrics":metrics}
    # Fixed conservative threshold for this advisory experiment, not promotion.
    win=(not reg and c["verified"]>=d["verified"] and c["verified"]>0
         and c["elapsed_ms_per_verified"]<=0.9*d["elapsed_ms_per_verified"]
         and c["tokens_per_verified"]<=d["tokens_per_verified"])
    return {**base,"reason":"matched_cascade_gain" if win else "direct_baseline_retained",
            "recommendation":"cascade" if win else "direct","metrics":metrics}
