"""Offline R4 shadow scoring; never selects production traffic."""
from math import isfinite, log, sqrt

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
