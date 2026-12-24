import unittest
from tools.ai_forge.r4_shadow import shadow_metrics,shadow_route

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
