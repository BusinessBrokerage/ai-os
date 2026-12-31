"""Pure regression vectors only; no native Windows parser or process actions."""
import copy
import hashlib
import json
import subprocess
import unittest
from scripts import eaa_parent_invocation as p


class ParentInvocationTests(unittest.TestCase):
    def setUp(self):
        self.argv = (r"C:\Program Files\Python\python.exe", "-I", "-B", "-S", r"C:\Repo\entry.py", "", 'a"b', "C:\\dir with space\\")
        self.env = {"SYSTEMROOT": r"C:\Windows", "WINDIR": r"C:\Windows", "SYSTEMDRIVE": "C:", "PATH": r"C:\Windows\System32", "AIOS_HOST_APPROVAL": "exact-run:exact-receipt"}
        self.cwd = r"C:\Repo"
        self.proposed = {"executable": self.argv[0], "argv": self.argv, "cwd": self.cwd, "shell": False, "environment": dict(self.env)}

    def parse_fixture(self, command):
        self.assertEqual(command, subprocess.list2cmdline(self.argv))
        return self.argv  # Pure parser injection, not CommandLineToArgvW proof.

    def check(self, proposed=None, parser=None):
        return p.exact_invocation(self.argv,self.env,self.cwd,self.proposed if proposed is None else proposed,parse_command_line=parser or self.parse_fixture)

    def test_exact_quoted_argv_and_environment_no_authority(self):
        out=self.check();self.assertEqual(out['arguments'],subprocess.list2cmdline(self.argv[1:]));self.assertFalse(out['authorizes_launch']);self.assertFalse(out['dispatch_allowed'])

    def test_swapped_flags_missing_marker_and_ambient_rejected(self):
        for changes in ({'argv': self.argv[:2]+('-S','-B')+self.argv[4:]},
                        {'environment': {k:v for k,v in self.env.items() if k!='AIOS_HOST_APPROVAL'}},
                        {'environment': dict(self.env, AIOS_HOST_APPROVAL='old-receipt')},
                        {'environment': dict(self.env, EXTRA='ambient')},
                        {'environment': dict(self.env, path='duplicate')},
                        {'shell':True},{'cwd':r'C:\Other'},{'executable':r'C:\Other\python.exe'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.check(dict(self.proposed,**changes))

    def test_exact_plan_dependency_rejects_stale_candidate_or_dependency(self):
        plan = b"current exact plan"
        current = hashlib.sha256(plan).hexdigest()
        stale = hashlib.sha256(b"older exact plan").hexdigest()
        out = p.exact_plan_dependency(plan, current, current)
        self.assertEqual(out["plan_sha256"], current)
        self.assertFalse(out["authorizes_launch"])
        self.assertFalse(out["dispatch_allowed"])
        for raw, candidate, dependency in ((plan,current,stale), (plan,stale,current),
                                            (plan,stale,stale), (plan+b" ",current,current),
                                            (None,current,current), (plan,None,current)):
            with self.subTest(candidate=candidate, dependency=dependency), self.assertRaises(ValueError):
                p.exact_plan_dependency(raw,candidate,dependency)

    def test_roundtrip_rejects_split_space_or_missing_empty(self):
        with self.assertRaises(ValueError):self.check(parser=lambda _:('C:\\Program','Files\\Python\\python.exe')+self.argv[1:])
        with self.assertRaises(ValueError):self.check(parser=lambda _:self.argv[:5]+self.argv[6:])


def pins(count=3):
    return [{'id':100+i,'epoch':p.EPOCH,'birth':str(134431000000000000+i),'path':r'C:\Fixture\worker.exe','role':'idle-filter'} for i in range(count)]


class PinInventoryTests(unittest.TestCase):
    def test_flat_43_and_single_row(self):
        for count in (1,43):
            rows=pins(count);raw=json.dumps(rows).encode();value=p.exact_pin_inventory(raw,hashlib.sha256(raw).hexdigest(),count,rows)
            self.assertEqual(len(value),count)
        self.assertRaises(ValueError,p.validate_pin_rows,[pins(43)],43)

    def test_bad_scalars_epochs_duplicates_and_shape_rejected(self):
        rows=pins(2)
        for bad in ([rows], rows[0], [], rows+[rows[0]], [dict(rows[0],id=True), rows[1]],
                    [dict(rows[0],id='100'),rows[1]], [dict(rows[0],id=100.0),rows[1]],
                    [dict(rows[0],birth=639339075417344233),rows[1]], [dict(rows[0],epoch='dotnet-ticks'),rows[1]], [rows[0],dict(rows[1],id=100)]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):p.validate_pin_rows(bad,2)

    def test_raw_hash_and_duplicate_fields_rejected(self):
        raw=json.dumps(pins()).encode()
        with self.assertRaises(ValueError):p.exact_pin_inventory(raw,'0'*64,3,pins())
        duplicate=b'[{"id":100,"id":101}]'
        with self.assertRaises(ValueError):p.exact_pin_inventory(duplicate,hashlib.sha256(duplicate).hexdigest(),1,[])

    def test_interpreter_output_changed_identity(self):
        raw=json.dumps(pins()).encode();observed=pins();observed[0]['birth']='1'
        with self.assertRaises(ValueError):p.exact_pin_inventory(raw,hashlib.sha256(raw).hexdigest(),3,observed)


class ShutdownPreflightTests(unittest.TestCase):
    def setUp(self):
        self.rows=pins(6)
        self.observed=[{'pin':dict(row),'original_handle_retained':True,'same_birth_image_role_verified':True,'idle_required':True,'idle_confirmed':True} for row in self.rows]
    def test_full_same_handle_census_shape_no_authority(self):
        out=p.validate_shutdown_preflight(self.rows,self.observed);self.assertTrue(out['complete']);self.assertFalse(out['authorizes_close']);self.assertFalse(out['dispatch_allowed'])
    def test_unknown_identity_or_idle_mismatch_blocks_before_effect(self):
        for field,value in (('original_handle_retained',False),('same_birth_image_role_verified',False),('idle_confirmed',False),('idle_required',False),('pin',dict(self.rows[-1],birth='1'))):
            observed=copy.deepcopy(self.observed);observed[-1][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):p.validate_shutdown_preflight(self.rows,observed)
        with self.assertRaises(ValueError):p.validate_shutdown_preflight(self.rows,self.observed[:-1])
    def test_five_confirmed_one_mismatch_is_partial_hold(self):
        events=[{'pin':r,'state':'closed_confirmed','original_handle_exit_verified':True} for r in self.rows[:5]]
        events.append({'pin':self.rows[5],'state':'identity_changed','original_handle_exit_verified':False})
        result=p.closure_receipt(self.rows,events)
        self.assertEqual(len(result['closed_pids']),5);self.assertEqual(result['blocked_pid'],105);self.assertFalse(result['complete']);self.assertFalse(result['authorizes_launch']);self.assertEqual(result['decision'],'HOLD')
    def test_natural_exit_requires_original_handle_not_pid_rebind(self):
        events=[{'pin':self.rows[0],'state':'natural_exit_confirmed','original_handle_exit_verified':True}]
        self.assertEqual(p.closure_receipt(self.rows,events)['closed_pids'],[100])
        events[0]['original_handle_exit_verified']=False
        with self.assertRaises(ValueError):p.closure_receipt(self.rows,events)
        events[0]['original_handle_exit_verified']=True;events[0]['pin']=dict(self.rows[0],birth='1')
        with self.assertRaises(ValueError):p.closure_receipt(self.rows,events)
    def test_no_later_close_after_block_or_out_of_order(self):
        first={'pin':self.rows[0],'state':'unknown','original_handle_exit_verified':False}
        second={'pin':self.rows[1],'state':'closed_confirmed','original_handle_exit_verified':True}
        with self.assertRaises(ValueError):p.closure_receipt(self.rows,[first,second])
        with self.assertRaises(ValueError):p.closure_receipt(self.rows,[second])




class QuietHostReadinessTests(unittest.TestCase):
    # Synthetic raw FILETIME, not reconstruction of the later owner screenshot.
    own = (100, "134431000000000000")
    extra = (21516, "134431000000000021")
    image = r"C:\Fixture\node.exe"
    good = {"used_mib": 11964, "available_mib": 1536, "commit_mib": 1536,
            "disk_free_bytes": 2*1024**3, "display": "external"}

    def report(self, rows=None, images=None, **changes):
        args = {"census_tick": 10.0, "now": 10.25, "resources": dict(self.good), "resource_tick": 10.0}
        args.update(changes)
        return p.quiet_host_readiness(self.own, {self.own: "python.exe"} if rows is None else rows,
                                      {} if images is None else images, **args)

    def no_authority(self, report):
        self.assertEqual(report["decision"], "HOLD")
        for key in ("native_authenticated", "jobs_complete", "inventory_verified", "resources_reserved",
                    "authorizes_approval", "authorizes_close", "authorizes_launch", "authorizes_dispatch", "dispatch_allowed"):
            self.assertIs(report[key], False)
        self.assertIs(report["controller_rechecks_required"], True)

    def test_strict_clear_observation_never_grants_approval_or_launch(self):
        out = self.report()
        self.assertEqual(out["preapproval_status"], "OBSERVED_CLEAR_NATIVE_RECHECK_REQUIRED")
        self.assertEqual(out["candidate_count"], 1)
        self.assertEqual(out["observer_identity"]["pid"],self.own[0])
        self.assertNotIn("controller_identity",out)
        self.assertEqual(out["blockers"], [])
        self.no_authority(out)

    def test_extra_candidate_exact_pid_birth_path_not_hidden_by_window_close(self):
        rows = {self.own: "python.exe", self.extra: "node.exe"}
        out = self.report(rows, {self.extra: self.image})
        self.assertEqual(out["preapproval_status"], "BLOCKED")
        self.assertEqual(out["blockers"], [{"pid": 21516, "birth_epoch": p.EPOCH,
            "birth_filetime": self.extra[1], "name": "node.exe", "image_path": self.image, "image_status": "OBSERVED"}])
        self.assertIn("strict_candidate_processes_present", out["reason_codes"])
        self.no_authority(out)
        # Query failure and mismatched path never reclassify this live candidate or leak input.
        for bad in (None, r"C:\secret-token\wrong.exe", self.image+"\nsecret"):
            out = self.report(rows, {self.extra: bad})
            self.assertEqual(out["process_status"], "BLOCKED")
            self.assertIsNone(out["blockers"][0]["image_path"])
            self.assertEqual(out["blockers"][0]["image_status"], "UNKNOWN")
            self.assertNotIn("secret", json.dumps(out))
            self.no_authority(out)

    def test_unknown_stale_missing_own_malformed_or_duplicate_never_clear(self):
        examples = [({}, {}, {}), ({self.extra: "node.exe"}, {self.extra: self.image}, {}),
                    ({self.own: "python.exe", (100, self.extra[1]): "node.exe"}, {}, {}),
                    ({self.own: "python.exe", (True, "1"): "node.exe"}, {}, {}),
                    ({self.own: "python.exe", self.extra: "node.exe"}, {}, {}),
                    ({self.own: "python.exe"}, {}, {"now": 11.0}),
                    ({self.own: "python.exe"}, {}, {"census_tick": 10.5})]
        for rows, images, changes in examples:
            with self.subTest(rows=rows, changes=changes):
                out = self.report(rows, images, **changes)
                self.assertEqual(out["process_status"], "UNKNOWN")
                self.assertIsNone(out["candidate_count"])
                self.assertIn("strict_candidate_census_unknown_or_stale", out["reason_codes"])
                self.no_authority(out)

    def test_measured_resource_block_distinct_from_unknown(self):
        for name,value in (("used_mib",11964.1),("available_mib",1535.9),("commit_mib",1535),("disk_free_bytes",2*1024**3-1)):
            out = self.report(resources=dict(self.good, **{name:value}))
            self.assertEqual(out["preapproval_status"], "BLOCKED")
            self.assertEqual(out["resources"][name]["status"], "BLOCKED")
            self.assertEqual(out["resources"][name]["value"], value)
            self.no_authority(out)
        for name,value in (("used_mib",None),("commit_mib",True),("disk_free_bytes",float("nan")),("display",None)):
            out = self.report(resources=dict(self.good, **{name:value}))
            self.assertEqual(out["preapproval_status"], "UNKNOWN")
            self.assertIsNone(out["resources"][name]["value"])
            self.no_authority(out)
        out = self.report(resource_tick=9.0)
        self.assertEqual(out["preapproval_status"], "UNKNOWN")
        self.assertEqual(out["process_status"], "CLEAR_AT_OBSERVATION")
        self.no_authority(out)

    def test_observer_rechecks_full_membership_and_never_acts(self):
        first={self.own: "python.exe", self.extra: "node.exe"}
        class Api:
            def __init__(self, second): self.rows=iter((first,second)); self.calls=0
            def census(self): self.calls+=1; return next(self.rows),10.0
        def fail(_): raise PermissionError("SECRET: query denied")
        api=Api(first)
        out=p.collect_quiet_observations(api,own=self.own,image_query=fail,resource_query=lambda:dict(self.good),clock=lambda:10.25)
        self.assertEqual(api.calls,2)
        self.assertEqual(out["blockers"][0]["image_status"],"UNKNOWN")
        self.assertNotIn("SECRET",json.dumps(out))
        self.no_authority(out)
        for second in ({self.own:"python.exe"},{self.own:"python.exe",(21516,"134431000000000022"):"node.exe"}):
            out=p.collect_quiet_observations(Api(second),own=self.own,image_query=lambda _:self.image,resource_query=lambda:dict(self.good),clock=lambda:10.25)
            self.assertEqual(out["process_status"],"UNKNOWN")
            self.assertEqual(out["blockers"],[])
            self.no_authority(out)

    def test_existing_cto_knowledge_rule_cites_l152_and_never_runs(self):
        from pathlib import Path
        from tools.ai_forge.cto.core import _prevention_checks, _tokenize_objective, CTO
        root=Path(__file__).resolve().parents[1]
        ledger=(root/"docs/ERROR_LEDGER.md").read_text(encoding="utf-8")
        lessons=(root/"knowledge/lessons.jsonl").read_text(encoding="utf-8")
        check,=_prevention_checks({"quiet-readiness"},ledger,lessons)
        self.assertEqual(check["check_id"],"quiet_host_readiness")
        self.assertEqual(check["lesson_id"],"L152")
        self.assertEqual(check["source_status"],"HISTORICAL_MATCH")
        self.assertEqual(check["status"],"NOT_RUN")
        self.assertFalse(check["dispatch_allowed"])
        self.assertIn("scripts.test_eaa_parent_invocation.QuietHostReadinessTests",check["suggested_argv"])
        self.assertEqual(_prevention_checks({"quiet-readiness"},ledger,lessons+lessons)[0]["source_status"],"UNKNOWN")
        selected = [row for row in _prevention_checks(_tokenize_objective("quiet R2 preflight"),ledger,lessons)
                    if row["check_id"] == "quiet_host_readiness"]
        self.assertEqual(len(selected), 1)
        exact=CTO(root).prevention_for_check_id("quiet_host_readiness")
        self.assertEqual(exact["test_source_status"],"PRESENT_UNVERIFIED")
        self.assertRegex(exact["check_identity_sha256"],r"^[0-9a-f]{64}$")
        self.assertEqual(CTO(root).prevention_for_check_id("quiet_host_readiness",expected_identity_sha256=exact["check_identity_sha256"]),exact)
        with self.assertRaises(ValueError):
            CTO(root).prevention_for_check_id("quiet_host_readiness",expected_identity_sha256="1"*64)

    def test_six_retained_workers_remain_strict_blockers(self):
        # Actual recorded PID+FILETIME identities; synthetic image names/paths
        # deliberately do not pretend to reproduce the protected observation.
        retained = [(8668,"134432038837761464"), (18244,"134431963687769634"),
                    (18344,"134431961909995707"), (21908,"134431964009362748"),
                    (23700,"134432000185055257"), (27532,"134431962633272218")]
        rows = {self.own:"python.exe", **dict.fromkeys(retained,"node.exe")}
        out = self.report(rows, dict.fromkeys(retained,self.image))
        self.assertEqual(out["candidate_count"],7)
        self.assertEqual(out["preapproval_status"],"BLOCKED")
        self.assertEqual([(r["pid"],r["birth_filetime"]) for r in out["blockers"]], retained)
        self.no_authority(out)

    def test_prompt_advisory_blocks_stale_unknown_or_pending(self):
        good = self.report()
        params = dict(observed_tick=10.25, now=10.5, closure_rehearsed=True,
                      owner_available=True, same_scope_pending=False)
        def check(report=good, **changes):
            out=p.preapproval_prompt_advisory(report, **dict(params,**changes))
            self.assertFalse(out["authorizes_approval"])
            self.assertFalse(out["authorizes_launch"])
            self.assertFalse(out["dispatch_allowed"])
            self.assertTrue(out["controller_rechecks_required"])
            return out["status"]
        self.assertEqual(check(), "READY_FOR_SEPARATE_PROMPT_REVIEW")
        self.assertEqual(check(same_scope_pending=True), "SUPPRESS_DUPLICATE")
        for changed in (dict(now=11.25),dict(closure_rehearsed=False),
                        dict(closure_rehearsed=None),dict(owner_available=False),
                        dict(owner_available=None),dict(same_scope_pending=None)):
            self.assertEqual(check(**changed),"DO_NOT_ASK")
        blocked=self.report({self.own:"python.exe",self.extra:"node.exe"},
                            {self.extra:self.image})
        unknown=self.report(now=11)
        for report in (blocked,unknown,{},dict(good,authorizes_approval=True)):
            self.assertEqual(check(report),"DO_NOT_ASK")

if __name__ == '__main__':unittest.main()
