import unittest
from dataclasses import replace

from tools.ai_forge.governor_windows_service_plan import (
    Exchange, Pins, Principal, Scenario, StoreObject, simulate,
)


def controller():
    return Pins("a" * 32, "b" * 32,
                Principal("S-1-5-80-11-22-33-44-55", 101, 10001),
                Principal("S-1-5-21-1-2-3-1001", 102, 10002),
                Principal("S-1-5-21-1-2-3-1002", 103, 10003))


def observations():
    # Construct independently; never derive expected controller values from peers.
    run = "a" * 32
    sid = "S-1-5-80-11-22-33-44-55"
    server = Principal(sid, 101, 10001)
    client = Principal("S-1-5-21-1-2-3-1001", 102, 10002)
    before = Exchange(run, "before", server, client, client.sid, "HOLD")
    return Scenario(
        run, server, "b" * 32, (
            StoreObject("directory", sid, f"D:P(A;OICI;FA;;;{sid})", True),
            StoreObject("sqlite", sid, f"D:(A;ID;FA;;;{sid})", True),
            StoreObject("journal", sid, f"D:(A;ID;FA;;;{sid})", True)),
        before, Principal("S-1-5-21-1-2-3-1002", 103, 10003), run,
        5, 5, 5, replace(before, phase="after"), run,
        ("client", "denied", "broker", "pipe", "service", "journal", "sqlite", "directory"))


class ServicePlanTests(unittest.TestCase):
    def setUp(self):
        self.p = controller()
        self.s = observations()

    def check(self, scenario, *failures, pins=None):
        result = simulate(self.p if pins is None else pins, scenario)
        self.assertEqual(result["failures"], list(failures))
        self.assertIs(result["simulation_passed"], not failures)
        self.assertEqual(result["decision"], "HOLD")
        for field in ("authorizes_dispatch", "dedicated_service_verified", "inventory_verified"):
            self.assertIs(result[field], False)

    def test_complete_plan_is_simulation_only(self):
        self.check(self.s)

    def test_shared_or_invalid_controller_pins(self):
        p = self.p
        for bad in (replace(p, broker=replace(p.broker, sid="S-1-5-19")),
                    replace(p, denied=replace(p.denied, sid=p.client.sid)),
                    replace(p, denied=replace(p.denied, pid=p.client.pid)),
                    replace(p, client=replace(p.client, birth=True)),
                    replace(p, run=p.store_id)):
            self.check(self.s, "controller_pins", pins=bad)

    def test_wrong_service_and_replayed_exchange(self):
        s = self.s
        self.check(replace(s, service_process=replace(s.service_process, birth=999)), "service_identity")
        self.check(replace(s, run="c" * 32), "scenario")
        self.check(replace(s, after=s.before), "positive_after")
        for phase in ("before", "after"):
            event = getattr(s, phase)
            for change in (dict(server_seen_by_client=self.p.client),
                           dict(client_seen_by_server=self.p.denied),
                           dict(client_seen_by_server=replace(self.p.client, birth=10002.0)),
                           dict(effective_client_sid=self.p.denied.sid),
                           dict(response="ALLOW"), dict(run="c" * 32)):
                self.check(replace(s, **{phase: replace(event, **change)}), "positive_" + phase)

    def test_wrong_store_or_acl_and_link_substitution(self):
        s = self.s
        self.check(replace(s, store_id="c" * 32), "protected_store")
        self.check(replace(s, objects=s.objects[:-1]), "protected_store")
        for i, obj in enumerate(s.objects):
            for change in (dict(owner=self.p.client.sid), dict(direct_object=False),
                           dict(direct_object=1), dict(dacl=obj.dacl + "(A;;FA;;;WD)")):
                objects = list(s.objects)
                objects[i] = replace(obj, **change)
                self.check(replace(s, objects=tuple(objects)), "protected_store")

    def test_denial_requires_exact_principal_and_access_denied(self):
        self.check(replace(self.s, denied_process=self.p.client), "denied_control")
        self.check(replace(self.s, denied_run="d" * 32), "denied_control")
        for field in ("pipe_open_error", "store_read_error", "store_write_error"):
            for code in (0, 2, 231, 5.0, None):
                self.check(replace(self.s, **{field: code}), "denied_control")

    def test_cleanup_required_even_on_failed_exchange(self):
        self.check(replace(self.s, cleanup_run="d" * 32), "cleanup")
        for item in self.s.absent:
            missing = tuple(x for x in self.s.absent if x != item)
            self.check(replace(self.s, absent=missing, after=None), "positive_after", "cleanup")
