import os
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
import uuid
from dataclasses import replace

from tools.ai_forge.governor_windows_service_plan import (
    Exchange, Pins, Principal, Scenario, StoreObject, simulate, verify_fixture_transcript,
    parse_fixture_store_references,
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

    def test_strict_fixed_transcript_is_content_only(self):
        p = self.p
        def line(value):
            return (json.dumps(value, separators=(",", ":")) + "\n").encode("ascii")
        base = {"run": p.run, "dispatch_allowed": False}
        raw = {"service-ready": line(dict(base, store_id=p.store_id, service_process=vars(p.broker),
                                         sqlite=True, rollback_journal=True)),
               "denied": line(dict(base, denied_process=vars(p.denied), pipe_open_error=5,
                                    store_read_error=5, store_write_error=5)),
               "service-cleanup": line(dict(base, completed=True, protected_absent=True,
                                             pipe_closed=True, decision="HOLD"))}
        for phase in ("before", "after"):
            shared = dict(base, phase=phase, response="HOLD")
            raw[f"client-{phase}"] = line(dict(shared, client=vars(p.client), server_seen_by_client=vars(p.broker)))
            raw[f"service-{phase}"] = line(dict(shared, client_seen_by_server=vars(p.client),
                                                effective_client_sid=p.client.sid))
        result = verify_fixture_transcript(p, raw)
        self.assertTrue(result["transcript_matches"])
        self.assertFalse(result["dedicated_service_verified"])
        self.assertFalse(result["authorizes_dispatch"])
        self.assertEqual(result["decision"], "HOLD")
        for key, changed in (
            ("denied", raw["denied"].replace(b'"pipe_open_error":5', b'"pipe_open_error":5.0')),
            ("service-ready", raw["service-ready"].replace(b'"sqlite":true', b'"sqlite":1')),
            ("service-before", raw["service-before"].replace(b'"phase":"before"', b'"phase":"before","phase":"before"')),
            ("client-after", raw["client-before"]),
            ("service-cleanup", raw["service-cleanup"][:-1]),
            ("service-cleanup", b" " * 4097 + b"\n"),
        ):
            with self.subTest(key=key, changed=changed[:100]):
                result = verify_fixture_transcript(p, dict(raw, **{key: changed}))
                self.assertEqual(result["failures"], [key])
                self.assertFalse(result["authorizes_dispatch"])
        self.assertEqual(verify_fixture_transcript(p, dict(raw, error=b"{}\n"))["failures"], ["receipt_set"])
        self.assertEqual(verify_fixture_transcript(p, {k:v for k,v in raw.items() if k != "denied"})["failures"], ["receipt_set"])

    def test_store_handles_are_bounded_distinct_untrusted_references(self):
        obj = {"run": self.p.run, "dispatch_allowed": False, "directory_handle": 16,
               "sqlite_handle": 20, "journal_handle": 24}
        def line(value):
            return (json.dumps(value) + "\n").encode("ascii")
        self.assertEqual(parse_fixture_store_references(self.p.run, line(obj)), (16, 20, 24))
        for change in ({"run": "f"*32}, {"dispatch_allowed": 0}, {"journal_handle": True},
                       {"directory_handle": 0}, {"directory_handle": 2**63},
                       {"sqlite_handle": 16}, {"journal_handle": 24.0}, {"extra": 1}):
            with self.assertRaises(ValueError):
                parse_fixture_store_references(self.p.run, line(dict(obj, **change)))


@unittest.skipUnless(os.name == "nt", "Windows Framework compiler required")
class ServiceFixtureCompileTests(unittest.TestCase):
    def test_controller_primitives_compile_together_without_execution(self):
        compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
        if not compiler.is_file():
            self.skipTest("Windows .NET Framework 64-bit C# compiler unavailable")
        folder = Path(__file__).resolve().parents[1] / "fixtures"
        sources = [folder / f"windows_service_{name}.cs" for name in
                   ("scm", "account", "control", "positive", "store_observer", "bridge", "receipts", "uac", "positive_observer", "exchange")]
        with tempfile.TemporaryDirectory(prefix="aios-controller-compile-") as temp:
            output = Path(temp) / "controller-primitives.dll"
            result = subprocess.run([str(compiler), "/nologo", "/target:library", "/platform:x64",
                                     "/warnaserror+", f"/out:{output}", *map(str, sources)],
                                    cwd=temp, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue(output.is_file())

    def test_stage_adapter_compiles_with_reviewed_literal(self):
        """Compile the complete controller library with the embedded stage; no runspace or UAC."""
        system = Path(os.environ["SystemRoot"])
        compiler = system / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
        gac = system / "Microsoft.NET" / "assembly" / "GAC_MSIL"
        names = ("System.Management.Automation", "Microsoft.PowerShell.Commands.Management",
                 "Microsoft.PowerShell.Security", "Microsoft.PowerShell.Commands.Utility")
        assemblies = [gac / name / "v4.0_3.0.0.0__31bf3856ad364e35" / (name + ".dll") for name in names]
        if not compiler.is_file() or not all(path.is_file() for path in assemblies):
            self.skipTest("Inbox Windows PowerShell Framework compiler/dependencies unavailable")
        folder = Path(__file__).resolve().parents[1] / "fixtures"
        stage = folder / "windows_service_staging.ps1"
        host = folder / "windows_service_stage_host.cs"
        self.assertIn(hashlib.sha256(stage.read_bytes()).hexdigest(), host.read_text(encoding="utf-8"))
        sources = [folder / f"windows_service_{name}.cs" for name in
                   ("scm", "account", "control", "positive", "store_observer", "bridge", "receipts", "uac", "positive_observer", "exchange", "stage_host")]
        with tempfile.TemporaryDirectory(prefix="aios-controller-stage-") as temp:
            output = Path(temp) / "controller.dll"
            result = subprocess.run([str(compiler), "/nologo", "/target:library", "/platform:x64", "/warnaserror+",
                                     f"/out:{output}", f"/resource:{stage},Aios.Governor.Stage.ps1",
                                     *[f"/reference:{path}" for path in assemblies], *map(str, sources)],
                                    cwd=temp, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue(output.is_file())

    def test_controller_exact_receipts_without_native_execution(self):
        """Exercise only pure C# format checks; never open a pipe or create a service."""
        compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
        if not compiler.is_file():
            self.skipTest("Windows .NET Framework 64-bit C# compiler unavailable")
        folder = Path(__file__).resolve().parents[1] / "fixtures"
        # Independent literal schema and boundary values, not generated by code under test.
        source = r'''using System;
class ExactChecks {
    static void Reject(Action f) { try { f(); } catch(InvalidOperationException) { return; } throw new Exception("accepted invalid receipt"); }
    static int Main() {
        string run=new string('a',32), store=new string('b',32), client="S-1-5-21-1-2-3-1001", broker="S-1-5-80-11-22-33-44-55";
        string prefix="{\"run\":\""+run+"\"", tail=",\"dispatch_allowed\":false}\n";
        string ready=prefix+",\"store_id\":\""+store+"\",\"service_process\":{\"sid\":\""+broker+"\",\"pid\":101,\"birth\":10001},\"sqlite\":true,\"rollback_journal\":true"+tail;
        FixtureNativeReceipts.Ready(ready,run,store,broker,101,10001);
        Reject(()=>FixtureNativeReceipts.Ready(ready,run,store,broker,101,10002));
        Reject(()=>FixtureNativeReceipts.Ready(ready.Replace("true","1"),run,store,broker,101,10001));
        string before=prefix+",\"phase\":\"before\",\"client_seen_by_server\":{\"sid\":\""+client+"\",\"pid\":102,\"birth\":10002},\"effective_client_sid\":\""+client+"\",\"response\":\"HOLD\""+tail;
        FixtureNativeReceipts.Exchange(before,run,"before",client,102,10002);
        Reject(()=>FixtureNativeReceipts.Exchange(before,run,"after",client,102,10002));
        Reject(()=>FixtureNativeReceipts.Exchange(before.Replace("HOLD","ALLOW"),run,"before",client,102,10002));
        string denied=prefix+",\"denied_process\":{\"sid\":\""+client+"\",\"pid\":103,\"birth\":10003},\"pipe_open_error\":5,\"store_read_error\":5,\"store_write_error\":5"+tail;
        FixtureNativeReceipts.Denied(denied.Replace("\n","\r\n"),run,client,103,10003);
        Reject(()=>FixtureNativeReceipts.Denied(denied.Replace(":5,",":5.0,"),run,client,103,10003));
        string refs=prefix+",\"directory_handle\":4,\"sqlite_handle\":8,\"journal_handle\":12"+tail;
        var handles=FixtureNativeReceipts.StoreReferences(refs,run);
        if(handles.Length!=3||handles[0].ToInt64()!=4||handles[2].ToInt64()!=12)return 2;
        Reject(()=>FixtureNativeReceipts.StoreReferences(refs.Replace(":12",":8"),run));
        Reject(()=>FixtureNativeReceipts.StoreReferences(refs.Replace(":12",":9223372036854775808"),run));
        Reject(()=>FixtureNativeReceipts.StoreReferences(refs.Replace(":12",":0"),run));
        Reject(()=>FixtureNativeReceipts.StoreReferences(refs.Replace(":12",":12,\"journal_handle\":13"),run));
        FixtureNativeReceipts.ExchangesComplete(prefix+",\"exchanges_disconnected\":true"+tail,run);
        Reject(()=>FixtureNativeReceipts.ExchangesComplete(prefix+",\"exchanges_disconnected\":false"+tail,run));
        FixtureNativeReceipts.Cleanup(prefix+",\"completed\":true,\"protected_absent\":true,\"pipe_closed\":true,\"decision\":\"HOLD\""+tail,run);
        Reject(()=>FixtureNativeReceipts.Cleanup(prefix+",\"completed\":false,\"protected_absent\":true,\"pipe_closed\":true,\"decision\":\"HOLD\""+tail,run));
        string b=FixtureElevationBridge.FormatPositiveReceipt(run,"before",client,102,10002,101,10001);
        string a=FixtureElevationBridge.FormatPositiveReceipt(run,"after",client,102,10002,101,10001);
        if(!FixtureElevationBridge.ValidateReceiptPair(run,client,102,10002,101,10001,b,a))return 3;
        if(FixtureElevationBridge.ValidateReceiptPair(run,client,102,10002,101,10001,b,b))return 4;
        if(FixtureElevationBridge.ValidateReceiptPair(run,client,102,10002,101,10001,a,b))return 5;
        if(FixtureElevationBridge.ValidateReceiptPair(run,client,102,10002,101,10001,b,a.Replace("false","true")))return 6;
        if(FixtureElevationBridge.ValidateReceiptPair(run,client,102,10002,101,10002,b,a))return 7;
        if(FixtureElevationBridge.ValidateReceiptPair(run,client,102,10002,101,10001,b,a+"\n"))return 8;
        if(!DisposableDeniedAccount.ValidReceiptTransition(null,null,0,0,"account-intent",null,0,0))return 9;
        if(DisposableDeniedAccount.ValidReceiptTransition("account-intent",null,0,0,"account-intent",null,0,0))return 10;
        if(DisposableDeniedAccount.ValidReceiptTransition("account-intent",null,0,0,"account-pinned",client,0,0))return 11;
        if(DisposableDeniedAccount.ValidReceiptTransition("account-added",null,0,0,"account-pinned",null,0,0))return 12;
        if(!DisposableDeniedAccount.ValidReceiptTransition("account-added",null,0,0,"account-pinned",client,0,0))return 13;
        if(DisposableDeniedAccount.ValidReceiptTransition("account-pinned",client,0,0,"account-remove-intent",client,0,0))return 14;
        if(DisposableDeniedAccount.ValidReceiptTransition("launch-pinned",client,103,10003,"process-cleaned",client,103,10004))return 15;
        if(DisposableDeniedAccount.ValidReceiptTransition("process-cleaned",client,103,10003,"account-remove-intent","S-1-5-21-1-2-3-1002",103,10003))return 16;
        if(!DisposableDeniedAccount.ValidReceiptTransition("process-cleaned",client,103,10003,"account-remove-intent",client,103,10003))return 17;
        if(!DisposableDeniedAccount.ValidReceiptTransition("account-remove-intent",client,103,10003,"account-removed",client,103,10003))return 18;
        return 0;
    }
}'''
        with tempfile.TemporaryDirectory(prefix="aios-controller-pure-") as temp:
            test = Path(temp) / "ExactChecks.cs"
            test.write_text(source, encoding="utf-8")
            output = Path(temp) / "ExactChecks.exe"
            compiled = subprocess.run([str(compiler), "/nologo", "/target:exe", "/platform:x64", "/warnaserror+",
                                       f"/out:{output}", str(test), str(folder / "windows_service_receipts.cs"),
                                       str(folder / "windows_service_bridge.cs"), str(folder / "windows_service_account.cs")], cwd=temp,
                                      capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            checked = subprocess.run([str(output)], cwd=temp, capture_output=True, text=True, timeout=5, check=False)
            self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)

    def test_fixed_service_source_compiles_without_provisioning(self):
        """Compile the candidate only; never start a service or create an account in CI."""
        framework = Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" / "v4.0.30319"
        compiler = framework / "csc.exe"
        if not compiler.is_file():
            self.skipTest("Windows .NET Framework 64-bit C# compiler unavailable")
        source = Path(__file__).resolve().parents[1] / "fixtures" / "windows_service_boundary.cs"
        self.assertTrue(source.is_file())
        with tempfile.TemporaryDirectory(prefix="aios-service-compile-") as temp:
            output = Path(temp) / "fixture.exe"
            result = subprocess.run([
                str(compiler), "/nologo", "/target:exe", "/platform:x64",
                "/warnaserror+", f"/out:{output}", "/reference:System.dll",
                "/reference:System.Core.dll", "/reference:System.ServiceProcess.dll", str(source),
            ], cwd=temp, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue(output.is_file())
            self.assertGreater(output.stat().st_size, 0)
            # Only the pure argument guard, never a service/client/denial mode.
            self_check = subprocess.run([str(output), "self-check"], cwd=temp,
                                        capture_output=True, timeout=5, check=False)
            self.assertEqual(self_check.returncode, 0)
            preflight = source.with_name("windows_service_preflight.ps1")
            ps = Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
            run, store = uuid.uuid4().hex, uuid.uuid4().hex
            source_hash = hashlib.sha256(source.read_bytes()).hexdigest()
            binary_hash = hashlib.sha256(output.read_bytes()).hexdigest()
            args = [str(ps), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(preflight),
                    "-Run", run, "-StoreID", store, "-SourcePath", str(source), "-SourceSHA256", source_hash,
                    "-BinaryPath", str(output), "-BinarySHA256", binary_hash]
            observed = subprocess.run(args, cwd=temp, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(observed.returncode, 0, observed.stdout + observed.stderr)
            result = json.loads(observed.stdout)
            self.assertEqual(result["decision"], "HOLD")
            self.assertEqual((result["run"], result["store_id"]), (run, store))
            self.assertEqual((result["source_sha256"], result["binary_sha256"]), (source_hash, binary_hash))
            for key in ("authorizes_dispatch", "model_invoked", "dedicated_service_verified", "inventory_verified", "bounded_cleanup_verified"):
                self.assertIs(result[key], False)
            for key in ("fixture_root_absent", "service_absent", "denied_account_absent"):
                self.assertIs(result[key], True)
            # Negative control: incorrect binary pin must reject before any provision.
            wrong = args[:-1] + ["0" * 64]
            rejected = subprocess.run(wrong, cwd=temp, capture_output=True, text=True, timeout=30, check=False)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("Artifact hash mismatch", rejected.stderr)
            same_pin = list(args)
            same_pin[same_pin.index("-StoreID") + 1] = run
            rejected = subprocess.run(same_pin, cwd=temp, capture_output=True, text=True, timeout=30, check=False)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("Distinct lowercase run/store pins required", rejected.stderr)

    def test_controller_preparation_sources_parse_and_native_declarations_compile(self):
        """Validate source-only helpers without loading or invoking provisioning functions."""
        system = Path(os.environ["SystemRoot"])
        ps = system / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        compiler = system / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
        if not compiler.is_file():
            self.skipTest("Windows .NET Framework 64-bit C# compiler unavailable")
        folder = Path(__file__).resolve().parents[1] / "fixtures"
        with tempfile.TemporaryDirectory(prefix="aios-service-source-") as temp:
            for name in ("windows_service_preflight.ps1", "windows_service_launcher.ps1", "windows_service_staging.ps1"):
                path = folder / name
                env = {**os.environ, "AIOS_FIXTURE_PARSE_PATH": str(path)}
                parse = subprocess.run([str(ps), "-NoProfile", "-NonInteractive", "-Command",
                    "$t=$null;$e=$null;$null=[System.Management.Automation.Language.Parser]::ParseFile($env:AIOS_FIXTURE_PARSE_PATH,[ref]$t,[ref]$e);if($e.Count){$e|Out-String|Write-Output;exit 1}"],
                    cwd=temp, env=env, capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(parse.returncode, 0, name + ": " + parse.stdout + parse.stderr)
                if name == "windows_service_preflight.ps1":
                    continue
                text = path.read_text(encoding="utf-8")
                match = re.search(r"Add-Type -TypeDefinition @(['\"])\n(.*?)\n\1@", text, re.S)
                self.assertIsNotNone(match, name)
                source = Path(temp) / (name + ".cs")
                source.write_text(match.group(2), encoding="utf-8")
                result = subprocess.run([str(compiler), "/nologo", "/target:library", "/warnaserror+",
                    f"/out:{source.with_suffix('.dll')}", str(source)], cwd=temp, capture_output=True,
                    text=True, timeout=30, check=False)
                self.assertEqual(result.returncode, 0, name + ": " + result.stdout + result.stderr)
