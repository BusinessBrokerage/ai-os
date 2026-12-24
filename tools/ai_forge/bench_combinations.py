"""R4 read-only replay planner. No inference, Docker or live router changes."""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sqlite3
import subprocess

LEDGER_PATH=Path("tools/ai_forge/state/ledger.db")
MODES=("gpu_only","cpu_only","cpu_to_gpu")

def schedule_modes(episode_index:int,trial_num:int):
    if not isinstance(episode_index,int) or episode_index<0 or not isinstance(trial_num,int) or trial_num<1:
        raise ValueError("invalid index or trial")
    i=episode_index%3
    rotated=list(MODES[i:]+MODES[:i])
    return rotated if trial_num%2 else rotated[::-1]

def _safe_path(value):
    if not isinstance(value,str) or not value or "\\" in value or ":" in value or "\x00" in value:
        return False
    if PurePosixPath(value).is_absolute() or any(v in ("",".","..") for v in value.split("/")):
        return False
    if value.startswith(("docs/adr/",".github/","infra/")) or value=="crates/ai-osd-core/src/intent.rs" or value.endswith(".sql"):
        return False
    return True

def _git(repo,*args):
    return subprocess.run(["git","-C",str(repo),*args],capture_output=True,timeout=10,check=True).stdout

def _validate_episode(repo,row,entry):
    if not isinstance(entry,dict):
        return "missing pinned fixture manifest"
    rev=entry.get("git_rev")
    if not isinstance(rev,str) or not re.fullmatch("[0-9a-f]{40}",rev):
        return "missing exact Git commit"
    if entry.get("ticket_id")!=row["ticket_id"]:
        return "ticket identity mismatch"
    try:
        steps=json.loads(row["steps_json"])
        policy=next(x for x in steps if x.get("step")==1)
        verify=next(x for x in steps if x.get("step")==4)
    except (ValueError,TypeError,StopIteration):
        return "unreproducible plan"
    target=entry.get("target_file")
    if not _safe_path(target) or policy.get("status")!="ready":
        return "protected, unsafe or blocked target"
    if f"targets={target})" not in str(policy.get("detail","")):
        return "multi-file or target mismatch in original plan"
    if not entry.get("verify_cmd") or verify.get("detail")!=entry["verify_cmd"]:
        return "missing or mismatched verifier"
    src=entry.get("source_files"); fixtures=entry.get("fixture_files")
    if not isinstance(src,dict) or not isinstance(fixtures,dict) or target not in src or not fixtures or set(src)&set(fixtures):
        return "missing source or test fixtures"
    try:
        if _git(repo,"cat-file","-t",rev).strip()!=b"commit":
            return "revision not a commit"
        for name,digest in {**src,**fixtures}.items():
            if not _safe_path(name) or not isinstance(digest,str) or not re.fullmatch("[0-9a-f]{64}",digest):
                return "unsafe fixture or missing SHA256"
            if hashlib.sha256(_git(repo,"show",f"{rev}:{name}")).hexdigest()!=digest:
                return "pinned fixture hash mismatch"
    except (OSError,subprocess.SubprocessError):
        return "Git revision or fixture missing"
    return None

def plan_replay(ledger_path,repo_root,fixture_manifest=None,limit=20,trials=2):
    if limit<20 or trials<2:
        return dict(status="HOLD",reason="minimum 20 episodes and two trials required",runs=[],skipped=[])
    repo=Path(repo_root).resolve()
    entries=fixture_manifest or {}
    try:
        path=Path(ledger_path).resolve()
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)) as conn:
            conn.row_factory=sqlite3.Row
            rows=[dict(r) for r in conn.execute("SELECT id,ticket_id,goal,steps_json FROM plan_episodes ORDER BY id")]
    except (sqlite3.Error,OSError) as exc:
        return dict(status="HOLD",reason=f"ledger unavailable: {type(exc).__name__}",runs=[],skipped=[])
    eligible=[]; skipped=[]
    seen=set()
    for row in rows:
        entry=entries.get(str(row["id"]))
        problem=_validate_episode(repo,row,entry)
        if problem:
            skipped.append(dict(episode_id=row["id"],ticket_id=row["ticket_id"],reason=problem))
        elif row["ticket_id"] in seen:
            skipped.append(dict(episode_id=row["id"],ticket_id=row["ticket_id"],reason="duplicate ticket fixture"))
        else:
            seen.add(row["ticket_id"])
            eligible.append(dict(episode_id=str(row["id"]),ticket_id=row["ticket_id"],goal=row["goal"],**{k:v for k,v in entry.items() if k not in ("episode_id","ticket_id","goal")}))
    selected=eligible[:limit]
    if len(selected)<20:
        return dict(status="HOLD",reason="fewer than 20 Git-pinned reproducible episodes",available_episodes=len(rows),
                    eligible_episodes=len(selected),expected_total_runs=0,runs=[],skipped=skipped)
    runs=[]
    for i,ep in enumerate(selected):
        for trial in range(1,trials+1):
            for pos,mode in enumerate(schedule_modes(i,trial)):
                runs.append(dict(episode_id=ep["episode_id"],trial_num=trial,mode=mode,execution_order_pos=pos))
    return dict(status="PLAN_ONLY",reason="eligible fixture grid; not a benchmark pass",available_episodes=len(rows),
                eligible_episodes=len(selected),trials_per_episode=trials,expected_total_runs=len(runs),
                episodes=selected,runs=runs,skipped=skipped)

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan-only",action="store_true",default=True)
    parser.add_argument("--source-db","--ledger",default=str(LEDGER_PATH))
    parser.add_argument("--repo-root",default=".")
    parser.add_argument("--fixture-manifest")
    parser.add_argument("--limit","--episodes",type=int,default=20)
    parser.add_argument("--trials",type=int,default=2)
    args=parser.parse_args(argv)
    try:
        entries=json.loads(Path(args.fixture_manifest).read_text(encoding="utf-8")) if args.fixture_manifest else {}
        if not isinstance(entries,dict):
            raise ValueError("fixture manifest must be an object")
        result=plan_replay(args.source_db,args.repo_root,entries,args.limit,args.trials)
    except (OSError,ValueError) as exc:
        result=dict(status="HOLD",reason=f"fixture manifest invalid: {type(exc).__name__}",runs=[])
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="PLAN_ONLY" else 2

if __name__=="__main__":
    raise SystemExit(main())

