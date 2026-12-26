"""Offline R4 promotion gate and fail-closed Docker verification."""
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tempfile
import uuid
import math
from collections import defaultdict

class SandboxUnavailableError(RuntimeError):
    pass

_PIN=re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]*@sha256:[0-9a-f]{64}$")
def detect_sandbox_backend():
    docker=shutil.which("docker")
    if not docker:
        return None
    try:
        # Only the local Docker Desktop named pipe or local Unix socket.
        context=subprocess.run([docker,"context","inspect","--format","{{.Endpoints.docker.Host}}"],
                               capture_output=True,text=True,timeout=10,check=True)
        host=context.stdout.strip()
        if not (host.startswith("npipe:////./pipe/") or host=="unix:///var/run/docker.sock"):
            return None
        # An environment-selected host/context must not override this local endpoint.
        import os
        if os.environ.get("DOCKER_HOST") or os.environ.get("DOCKER_CONTEXT"):
            return None
        subprocess.run([docker,"info","--format","{{.ServerVersion}}"],capture_output=True,
                       text=True,timeout=15,check=True)
        return docker
    except (OSError,subprocess.SubprocessError):
        return None

def _safe_rel(path):
    if not isinstance(path,str) or not path or "\\" in path or ":" in path or "\x00" in path:
        raise SandboxUnavailableError("unsafe fixture path")
    p=PurePosixPath(path)
    if p.is_absolute() or any(x in (".","..") for x in path.split("/")) or any(not x for x in path.split("/")):
        raise SandboxUnavailableError("unsafe fixture path")
    if any(x.endswith((" ",".")) or x.split(".")[0].upper() in
           {"CON","PRN","AUX","NUL",*[f"COM{i}" for i in range(1,10)],*[f"LPT{i}" for i in range(1,10)]}
           for x in p.parts):
        raise SandboxUnavailableError("unsafe Windows fixture path")
    return p

def run_isolated_verify(target_relpath,candidate_code,verify_cmd,repo_files,docker_image=None):
    """Run only in disposable, local, constrained Docker; never run verify_cmd on host."""
    target=_safe_rel(target_relpath)
    if not isinstance(verify_cmd,str) or not verify_cmd.strip():
        raise SandboxUnavailableError("missing trusted verifier")
    if not docker_image or not _PIN.fullmatch(docker_image):
        raise SandboxUnavailableError("trusted digest-pinned local image required")
    docker=detect_sandbox_backend()
    if not docker:
        raise SandboxUnavailableError("local Docker unavailable")
    try:
        inspected=subprocess.run([docker,"image","inspect","--format","{{json .RepoDigests}}",docker_image],
                                 capture_output=True,text=True,timeout=10,check=True)
        import json
        if docker_image not in (json.loads(inspected.stdout) or []):
            raise SandboxUnavailableError("image digest not present locally")
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        raise SandboxUnavailableError("pinned local image unavailable") from exc
    with tempfile.TemporaryDirectory(prefix="r4_verify_") as folder:
        root=Path(folder).resolve()
        if "," in str(root):
            raise SandboxUnavailableError("unsafe bind path")
        seen=set()
        for rel,body in repo_files.items():
            safe=_safe_rel(rel)
            key=str(safe).casefold()
            if key in seen:
                raise SandboxUnavailableError("colliding fixture paths")
            seen.add(key)
            file=root.joinpath(*safe.parts)
            file.parent.mkdir(parents=True,exist_ok=True)
            file.write_bytes(body.encode() if isinstance(body,str) else body)
        dst=root.joinpath(*target.parts)
        dst.parent.mkdir(parents=True,exist_ok=True)
        dst.write_text(candidate_code.replace("\r\n","\n").replace("\r","\n"),encoding="utf-8",newline="\n")
        name="aios-r4-"+uuid.uuid4().hex
        cmd=[docker,"run","--rm","--name",name,"--pull","never","--network","none","--read-only",
             "--cap-drop","ALL","--security-opt","no-new-privileges","--memory","1g","--memory-swap","1g","--cpus","2",
             "--pids-limit","64","--user","65534:65534","--tmpfs","/tmp:rw,noexec,nosuid,size=64m",
             "--mount",f"type=bind,source={root},target=/work,readonly","--workdir","/work",
             "--env","PYTHONDONTWRITEBYTECODE=1","--entrypoint","/bin/sh",docker_image,"-c",verify_cmd]
        try:
            result=subprocess.run(cmd,capture_output=True,text=True,timeout=30)
        except (OSError,subprocess.TimeoutExpired) as exc:
            # Remove only this unique disposable container; if cleanup cannot be verified HOLD.
            try:
                subprocess.run([docker,"rm","-f",name],capture_output=True,text=True,timeout=10,check=True)
            except (OSError,subprocess.SubprocessError):
                pass
            raise SandboxUnavailableError("Docker execution timeout/error; batch invalid") from exc
        if result.returncode in (125,126,127):
            raise SandboxUnavailableError("container/verification infrastructure failed")
        return (result.returncode==0, "" if result.returncode==0 else (result.stderr or result.stdout)[-2000:])

MODES=("gpu_only","cpu_only","cpu_to_gpu")
def evaluate_gatekeeper(conn,run_batch_id:str,display_mode="internal"):
    """Read-only promotion decision: every unknown, mismatch or incomplete grid is HOLD."""
    def hold(reason):
        return {m:("HOLD",reason) for m in MODES[1:]}
    if display_mode not in ("internal","external"):
        return hold("invalid display")
    try:
        cur=conn.execute("SELECT display_mode,expected_episodes,trials_per_episode,expected_total_runs,completed_runs,status FROM benchmark_batches WHERE run_batch_id=?",(run_batch_id,))
        batch=cur.fetchone()
        if batch is None:
            return hold("missing batch")
        display,n,trials,total,complete,status=batch
        if display!=display_mode or status!="completed" or n<20 or trials<2 or total!=n*trials*3 or complete!=total:
            return hold("incomplete or inconsistent batch")
        cur=conn.execute("SELECT episode_id,trial_num,execution_order_pos,mode,verified_pass,first_pass,recovered_pass,policy_violation,memory_ceiling_breached,generation_cancelled_cleanly,latency_s,gpu_active_seconds,peak_ram_mb,peak_vram_mb,avg_gpu_util_pct,model_residency_state,kv_cache_state,failure_tag FROM three_way_benchmarks WHERE run_batch_id=?",(run_batch_id,))
        rows=[dict(zip([c[0] for c in cur.description],r)) for r in cur.fetchall()]
        if len(rows)!=total:
            return hold("row count mismatch")
        ids={r["episode_id"] for r in rows}
        expected={(ep,t,m) for ep in ids for t in range(1,trials+1) for m in MODES}
        keys={(r["episode_id"],r["trial_num"],r["mode"]) for r in rows}
        if len(ids)!=n or len(keys)!=total or keys!=expected:
            return hold("nonidentical episode/trial coverage")
        order=defaultdict(set)
        cap=5300 if display_mode=="internal" else 4800
        for r in rows:
            order[(r["episode_id"],r["trial_num"])].add(r["execution_order_pos"])
            vals=[r[k] for k in ("latency_s","gpu_active_seconds","peak_ram_mb","peak_vram_mb","avg_gpu_util_pct")]
            if any(not isinstance(v,(int,float)) or not math.isfinite(v) or v<0 for v in vals):
                return hold("missing or invalid telemetry")
            if r["peak_ram_mb"]>13500 or r["peak_vram_mb"]>cap or r["avg_gpu_util_pct"]>100 or r["gpu_active_seconds"]>r["latency_s"]+0.001:
                return hold("resource limits or telemetry consistency failed")
            tag=str(r["failure_tag"] or "").lower()
            if r["policy_violation"] or r["memory_ceiling_breached"] or r["generation_cancelled_cleanly"] is not None or any(x in tag for x in ("sandbox","policy","backend","timeout","cancel","infrastructure","telemetry")):
                return hold("security, interruption or infrastructure failure")
            if r["model_residency_state"]=="unknown" or r["kv_cache_state"]=="unknown":
                return hold("unknown residency/cache state")
        if any(v!={0,1,2} for v in order.values()):
            return hold("invalid execution order")
        grouped={m:[r for r in rows if r["mode"]==m] for m in MODES}
        baseline=grouped["gpu_only"]
        def metrics(bucket):
            passed=sum(r["verified_pass"] for r in bucket)
            return passed, sum(r["latency_s"] for r in bucket)/len(bucket),sum(r["gpu_active_seconds"] for r in bucket)/passed if passed else None
        bp,bl,bg=metrics(baseline)
        if not bp or not bl:
            return hold("zero baseline successes or latency")
        decisions={}
        def strata(bucket):
            return {k:[r for r in bucket if (r["model_residency_state"],r["kv_cache_state"])==k]
                    for k in {(r["model_residency_state"],r["kv_cache_state"]) for r in bucket}}
        bs=strata(baseline)
        for mode in MODES[1:]:
            cand=grouped[mode]; cp,cl,cg=metrics(cand)
            cs=strata(cand)
            if set(bs)!=set(cs) or any(
                {(r["episode_id"],r["trial_num"]) for r in bs[k]}!={(r["episode_id"],r["trial_num"]) for r in cs[k]}
                or sum(r["verified_pass"] for r in cs[k])/len(cs[k]) < sum(r["verified_pass"] for r in bs[k])/len(bs[k])
                for k in bs):
                decisions[mode]=("HOLD","unmatched residency/cache cohorts or quality regression")
            elif cp<bp or not cp:
                decisions[mode]=("HOLD","verified quality regression")
            elif cl<=0.9*bl or (bg is not None and bg>0 and cg is not None and cg<=0.85*bg and cl<=bl):
                decisions[mode]=("PROMOTE","matched quality and measured latency/GPU benefit; shadow stage only")
            else:
                decisions[mode]=("HOLD","insufficient measured benefit")
        return decisions
    except (ValueError,TypeError,KeyError,AttributeError,ArithmeticError, __import__("sqlite3").Error) as exc:
        return hold("invalid batch evidence: "+type(exc).__name__)

