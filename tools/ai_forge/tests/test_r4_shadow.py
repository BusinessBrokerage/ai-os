import copy
import hashlib
import json
import unittest
from tools.ai_forge.r4_shadow import shadow_metrics,shadow_route,shadow_effort_decision

def row(route="gpu_gateway",tier="tier2_builder",reward=1,**kw):
    d=dict(route=route,tier=tier,reward=reward,outcome="passed",first_pass=True,inference_executed=True,error_kind="")
    d.update(kw);return d

class ShadowTests(unittest.TestCase):
    def test_exclude(self):
        m=shadow_metrics([row(),row(inference_executed=False,reward=-1),row(error_kind="policy_blocked",reward=-1)])
        self.assertEqual((m["count"],m["excluded"],m["ema_reward"]),(1,2,1))
    def test_empty(self):
        self.assertIsNone(shadow_metrics([])["first_pass_rate"])
    def test_unknown(self):
        r=row();del r["inference_executed"]
        self.assertEqual(shadow_metrics([r])["count"],0)
    def test_route(self):
        self.assertEqual(shadow_route([row()],["gpu_gateway","cpu_router"],"tier2_builder"),"cpu_router")
        self.assertEqual(shadow_route([row()],["gpu_gateway"],"tier2_builder"),"gpu_gateway")
        self.assertIsNone(shadow_route([row()],["tier3_cloud"],"tier2_builder"))
    def test_other_tier(self):
        self.assertEqual(shadow_route([row(route="cpu_router",tier="tier1_scout"),row()],["gpu_gateway","cpu_router"],"tier2_builder"),"cpu_router")
    def test_recovery(self):
        m=shadow_metrics([row(first_pass=False,outcome="passed")])
        self.assertEqual((m["first_pass_rate"],m["pass_rate"]),(0,1))

class AdaptiveEffortTests(unittest.TestCase):
    def setUp(self):
        self.gates={key:True for key in ("policy_eligible","scope_pinned","verifier_pinned",
            "dependencies_ready","resource_admitted","context_fits","arms_qualified")}
        def arm(route,model,effort,digest):
            return dict(route=route,provider="synthetic_local",model=model,runtime_sha256=digest*64,
                        quantization="Q4",model_weight_sha256=("e" if route=="cpu_router" else "f")*64,
                        context_tokens=4096,requested_effort=effort,effective_effort=effort)
        self.cheap=arm("cpu_router","fixture-small","none","a")
        self.strong=arm("gpu_gateway","fixture-strong","low","b")
        self.direct=[]
        self.cascade=[]
        for i in range(20):
            for trial in (1,2):
                common=dict(ticket_id=f"ticket-{i}",fixture_id=f"fixture-{i}",trial=trial,revision="c"*40,
                            fixture_sha256=f"{i:064x}",verifier_sha256="d"*64,
                            trace_verified=True,cleanup_verified=True)
                self.direct.append(dict(common,elapsed_ms=120,attempts=[self.attempt(self.strong,True,100,100)]))
                first=self.attempt(self.cheap,i%5!=0,20,20)
                seq=[first] if first["verifier_passed"] else [first,self.attempt(self.strong,True,100,100)]
                self.cascade.append(dict(common,elapsed_ms=sum(a["duration_ms"] for a in seq)+10,attempts=seq))

    def attempt(self,arm,ok,ms,tokens):
        return dict(arm=dict(arm),inference_executed=True,outcome="passed" if ok else "failed",
                    error_kind="" if ok else "verify_failed",verifier_passed=ok,duration_ms=ms,tokens=tokens)

    def seal(self):
        # Independent canonical JSON encoding of fixture-bound receipt content.
        def digest(data):
            if type(data) is str:
                return hashlib.sha256(data.encode("ascii")).hexdigest()
            return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(",",":"),
                ensure_ascii=True,allow_nan=False).encode("ascii")).hexdigest()
        for mode,rows in (("direct",self.direct),("cascade",self.cascade)):
            for row in rows:
                row.setdefault("episode_receipt_id",digest(f"{mode}:{row['ticket_id']}:{row['trial']}"))
                binding={k:row[k] for k in ("ticket_id","fixture_id","trial","revision",
                    "fixture_sha256","verifier_sha256","episode_receipt_id")}
                for i,item in enumerate(row["attempts"]):
                    item.setdefault("attempt_receipt_id",digest(f"{row['episode_receipt_id']}:{i}"))
                    item["attempt_receipt_sha256"]=digest(dict(binding=binding,mode=mode,ordinal=i,
                        attempt={k:v for k,v in item.items() if k!="attempt_receipt_sha256"}))
                row["episode_receipt_sha256"]=digest(dict(mode=mode,episode={k:v for k,v in row.items()
                    if k!="episode_receipt_sha256"}))

    def decide(self,reseal=True):
        if reseal:
            self.seal()
        result=shadow_effort_decision(self.gates,self.cheap,self.strong,self.direct,self.cascade)
        self.assertEqual(result["decision"],"HOLD")
        self.assertIs(result["dispatch_allowed"],False)
        self.assertIs(result["release_evidence"],False)
        self.assertIs(result["qualified"],False)
        self.assertEqual(result["evidence_scope"],"CALLER_ASSERTED_CONTRACT_ONLY")
        return result

    def test_matched_gain_and_conditional_recovery(self):
        result=self.decide()
        self.assertEqual(result["recommendation"],"cascade")
        metrics=result["metrics"]
        self.assertEqual(metrics["paired_regressions"],0)
        self.assertEqual(metrics["direct"]["elapsed_ms_per_verified"],120)
        self.assertEqual(metrics["cascade"]["elapsed_ms_per_verified"],50)
        self.assertEqual(metrics["cascade"]["tokens_per_verified"],40)
        self.assertEqual(metrics["cascade"]["conditional_recovery_rate"],1)
        self.assertEqual(metrics["cascade"]["recovery_mean_ms"],100)
        self.assertEqual(metrics["cascade"]["failed_first_episode_mean_ms"],130)

    def test_direct_when_rework_overhead_or_tokens_erase_gain(self):
        for row in self.cascade:
            row["elapsed_ms"]+=100
        self.assertEqual(self.decide()["recommendation"],"direct")
        for row in self.cascade:
            row["elapsed_ms"]-=100
            row["attempts"][0]["tokens"]=120
        self.assertEqual(self.decide()["recommendation"],"direct")

    def test_failure_retained_and_no_paired_quality_regression(self):
        row=self.cascade[0]
        row["attempts"][1]=self.attempt(self.strong,False,100,100)
        result=self.decide()
        c=result["metrics"]["cascade"]
        self.assertEqual(result["recommendation"],"direct")
        self.assertEqual(result["metrics"]["paired_regressions"],1)
        self.assertEqual(c["verified"],39)
        self.assertAlmostEqual(c["elapsed_ms_per_verified"],2000/39)
        self.assertEqual(c["conditional_recovery_rate"],7/8)
        row["attempts"].pop()
        # A terminal cheap failure still counts; no imputed strong outcome.
        self.assertEqual(self.decide()["metrics"]["cascade"]["recovery_attempts"],7)
        self.assertEqual(self.decide()["metrics"]["cascade"]["conditional_recovery_rate"],7/8)

    def test_no_inferred_recovery_or_baseline(self):
        for row in self.cascade:
            row["attempts"]=[self.attempt(self.cheap,True,20,20)]
            row["elapsed_ms"]=30
        result=self.decide()
        self.assertIsNone(result["recommendation"])
        self.assertEqual(result["reason"],"no_observed_recovery")
        for row in self.direct:
            row["attempts"]=[self.attempt(self.strong,False,100,100)]
        self.assertEqual(self.decide()["reason"],"no_verified_baseline")

    def test_unknown_or_forged_gates_and_arms_veto(self):
        for key in self.gates.copy():
            self.gates[key]=1
            self.assertEqual(self.decide()["reason"],"admission_veto")
            self.gates[key]=True
        self.gates["unexpected"]=True
        self.assertEqual(self.decide()["reason"],"admission_veto")
        del self.gates["unexpected"]
        self.strong["effective_effort"]="none"
        self.assertEqual(self.decide()["reason"],"invalid_arm_identity")
        self.strong["effective_effort"]="low"
        self.strong["route"]="tier3_cloud"
        self.assertEqual(self.decide()["reason"],"invalid_arm_identity")

    def test_bad_trace_veto_not_silently_excluded(self):
        mutations=(
            lambda r:r.update(trace_verified=False),
            lambda r:r.update(cleanup_verified=False),
            lambda r:r.update(elapsed_ms=90001),
            lambda r:r.update(elapsed_ms=1),
            lambda r:r.update(trial=True),
            lambda r:r["attempts"][1].update(inference_executed=False),
            lambda r:r["attempts"][1].update(tokens=12001),
            lambda r:r["attempts"][1].update(tokens=4097),
            lambda r:r["attempts"][1].update(verifier_passed=False),
            lambda r:r["attempts"][1]["arm"].update(effective_effort="none"),
            lambda r:r["attempts"][1]["arm"].update(model_weight_sha256="0"*64),
            lambda r:r["attempts"][1]["arm"].update(route="cpu_router"),
            lambda r:r["attempts"][0].update(error_kind="policy_blocked"),
            lambda r:r["attempts"][0].update(error_kind="backend_offline"),
            lambda r:r["attempts"].append(dict(r["attempts"][1])),
            lambda r:r.update(verifier_sha256="0"*64))
        saved=copy.deepcopy(self.cascade[0])
        for mutation in mutations:
            self.cascade[0]=copy.deepcopy(saved)
            mutation(self.cascade[0])
            self.assertEqual(self.decide()["reason"],"invalid_or_insufficient_trace")
        self.cascade[0]=saved
        self.cascade.append(copy.deepcopy(saved))
        self.assertEqual(self.decide()["reason"],"invalid_or_insufficient_trace")
        self.cascade.pop()
        self.cascade.pop()
        self.assertEqual(self.decide()["reason"],"invalid_or_insufficient_trace")

    def test_duplicate_fixture_relabel_is_not_a_new_episode(self):
        for field in ("fixture_id","fixture_sha256"):
            saved=copy.deepcopy((self.direct,self.cascade))
            for rows in (self.direct,self.cascade):
                for row in rows[2:4]:
                    row[field]=rows[0][field]
                    row["revision"]="0"*40
                    row["verifier_sha256"]="1"*64
            self.assertEqual(self.decide()["reason"],"invalid_or_insufficient_trace")
            self.direct,self.cascade=saved

    def test_context_caps_weight_pins_and_role_parity(self):
        from tools.ai_forge.backends import _LOCAL_CONTEXT
        from tools.ai_forge.policy import CPU_MODEL_ID,GPU_MODEL_ID
        from tools.ai_forge.r4_shadow import _CONTEXT_LIMITS
        self.assertEqual(_CONTEXT_LIMITS,{"cpu_router":_LOCAL_CONTEXT[("cpu",CPU_MODEL_ID)],
                                        "gpu_gateway":_LOCAL_CONTEXT[("gpu",GPU_MODEL_ID)]})
        for arm,cap in ((self.cheap,4097),(self.strong,8193)):
            saved=arm["context_tokens"]
            arm["context_tokens"]=cap
            self.assertEqual(self.decide()["reason"],"invalid_arm_identity")
            arm["context_tokens"]=saved
        saved=self.strong.pop("model_weight_sha256")
        self.assertEqual(self.decide()["reason"],"invalid_arm_identity")
        self.strong["model_weight_sha256"]=saved

    def test_receipt_reuse_across_arms_even_when_resealed(self):
        self.seal()
        saved=copy.deepcopy(self.cascade[0])
        self.cascade[0]["episode_receipt_id"]=self.direct[0]["episode_receipt_id"]
        self.assertEqual(self.decide()["reason"],"invalid_or_insufficient_trace")
        self.cascade[0]=copy.deepcopy(saved)
        self.cascade[0]["attempts"][1]=copy.deepcopy(self.direct[0]["attempts"][0])
        self.assertEqual(self.decide()["reason"],"invalid_or_insufficient_trace")
        self.cascade[0]=copy.deepcopy(saved)
        self.cascade[1]["attempts"][0]["attempt_receipt_id"]=self.cascade[0]["attempts"][0]["attempt_receipt_id"]
        self.assertEqual(self.decide()["reason"],"invalid_or_insufficient_trace")

    def test_receipt_binding_rejects_timing_or_identity_drift(self):
        self.seal()
        original=copy.deepcopy(self.cascade[0])
        self.cascade[0]["elapsed_ms"]+=1
        self.assertEqual(self.decide(reseal=False)["reason"],"invalid_or_insufficient_trace")
        self.cascade[0]=copy.deepcopy(original)
        self.cascade[0]["attempts"][0]["duration_ms"]+=1
        self.assertEqual(self.decide(reseal=False)["reason"],"invalid_or_insufficient_trace")
        # Even if the outer digest is recomputed, an unchanged inner digest
        # can no longer bind the modified attempt.
        from tools.ai_forge.r4_shadow import _episode_receipt_hash
        self.cascade[0]["episode_receipt_sha256"]=_episode_receipt_hash(self.cascade[0],"cascade")
        self.assertEqual(self.decide(reseal=False)["reason"],"invalid_or_insufficient_trace")
