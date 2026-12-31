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
    def test_query_only_administrator_group_observation(self):
        """Real TOKEN_QUERY-only current token plus malformed native group buffers; no UAC."""
        compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
        if not compiler.is_file():
            self.skipTest("Windows .NET Framework 64-bit C# compiler unavailable")
        helper = Path(__file__).resolve().parents[1] / "fixtures" / "windows_service_token_groups.cs"
        source = r'''using System; using System.Runtime.InteropServices;
class TokenQueryProbe {
    static int First=IntPtr.Size==8?8:4, Stride=IntPtr.Size==8?16:8;
    static byte[] Admin={1,2,0,0,0,0,0,5,32,0,0,0,32,2,0,0};
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr h,uint access,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetTokenInformation(IntPtr token,uint kind,out uint value,uint length,out uint returned);
    static void Check(bool good){if(!good)throw new Exception("token query regression");}
    static void Reject(Action f){try{f();}catch(InvalidOperationException){return;}throw new Exception("malformed group accepted");}
    static bool Parse(IntPtr p,int length){return FixtureTokenGroups.ParseEnabledAdministrator(p,(uint)length);}
    static void Entry(IntPtr p,int count,int index,uint attrs,byte[] sid){
        int entry=First+index*Stride, offset=First+count*Stride+index*16;
        IntPtr target=IntPtr.Add(p,offset);Marshal.Copy(sid,0,target,sid.Length);
        Marshal.WriteIntPtr(p,entry,target);Marshal.WriteInt32(p,entry+IntPtr.Size,unchecked((int)attrs));
    }
    static void Synthetic(){
        int length=First+2*Stride+32;IntPtr p=Marshal.AllocHGlobal(length);
        try{
            Marshal.Copy(new byte[length],0,p,length);
            Marshal.WriteInt32(p,0);Check(!Parse(p,First));
            FixtureTokenGroups.RequireEmptyRestrictingSids(p,4);
            FixtureTokenGroups.RequireEmptyRestrictingSids(p,(uint)First);
            Reject(()=>FixtureTokenGroups.RequireEmptyRestrictingSids(p,3));
            Reject(()=>FixtureTokenGroups.RequireEmptyRestrictingSids(p,(uint)length));
            Reject(()=>FixtureTokenGroups.RequireEmptyRestrictingSids(IntPtr.Zero,4));
            Marshal.WriteInt32(p,1);Reject(()=>FixtureTokenGroups.RequireEmptyRestrictingSids(p,4));
            Marshal.WriteInt32(p,1);Entry(p,1,0,4,Admin);Check(Parse(p,length));
            Marshal.WriteInt32(p,First+IntPtr.Size,0);Check(!Parse(p,length));
            Marshal.WriteInt32(p,First+IntPtr.Size,0x10);Check(!Parse(p,length));
            Marshal.WriteInt32(p,First+IntPtr.Size,0x14);Reject(()=>Parse(p,length));
            byte[] other=(byte[])Admin.Clone();other[12]=33;Entry(p,1,0,4,other);Check(!Parse(p,length));
            Entry(p,1,0,4,Admin);
            Reject(()=>Parse(p,First+Stride+8)); // truncated SID
            Marshal.WriteIntPtr(p,First,IntPtr.Add(p,length));Reject(()=>Parse(p,length)); // pointer outside
            Marshal.WriteIntPtr(p,First,IntPtr.Add(p,First));Reject(()=>Parse(p,length)); // SID in group table
            Marshal.WriteIntPtr(p,First,IntPtr.Zero);Reject(()=>Parse(p,length));
            Entry(p,1,0,4,Admin);Marshal.WriteByte(p,First+Stride,2);Reject(()=>Parse(p,length)); // malformed SID revision
            Entry(p,1,0,4,Admin);Marshal.WriteByte(p,First+Stride+1,16);Reject(()=>Parse(p,length)); // malformed subauth count
            Marshal.WriteInt32(p,2);Entry(p,2,0,4,Admin);Entry(p,2,1,0x10,Admin);Reject(()=>Parse(p,length)); // duplicate admin
            Entry(p,2,1,4,other);Check(Parse(p,length));
            Marshal.WriteInt32(p,2049);Reject(()=>Parse(p,length)); // excessive count
            Marshal.WriteInt32(p,2);Reject(()=>Parse(p,First+Stride)); // truncated table
        }finally{Marshal.FreeHGlobal(p);}
    }
    static int Main(){
        Synthetic();
        IntPtr token;Check(OpenProcessToken(GetCurrentProcess(),8,out token)); // TOKEN_QUERY only
        try{
            uint elevation,type,size;
            Check(GetTokenInformation(token,20,out elevation,4,out size)&&size==4&&elevation<=1);
            Check(GetTokenInformation(token,18,out type,4,out size)&&size==4&&type>=1&&type<=3);
            bool enabled=FixtureTokenGroups.HasEnabledAdministrator(token);
            // Filtered split token must not grant enabled administrator;
            // full split token must. A default SYSTEM/service token is not
            // inferred to be an administrator from elevation alone.
            if(type==3||elevation==0)Check(!enabled);
            if(type==2)Check(elevation==1&&enabled);
            Console.WriteLine("token-query-only enabled-admin="+(enabled?"true":"false")+" elevation="+elevation+" type="+type);
        }finally{CloseHandle(token);}
        return 0;
    }
}'''
        with tempfile.TemporaryDirectory(prefix="aios-token-query-") as temp:
            test = Path(temp) / "TokenQueryProbe.cs"
            test.write_text(source, encoding="utf-8")
            for platform in ("x64", "x86"):
                output = Path(temp) / f"TokenQueryProbe-{platform}.exe"
                compiled = subprocess.run([str(compiler), "/nologo", "/target:exe", f"/platform:{platform}",
                                           "/warnaserror+", f"/out:{output}", str(test), str(helper)],
                                          cwd=temp, capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([str(output)], cwd=temp, capture_output=True, text=True, timeout=5, check=False)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertRegex(result.stdout, r"token-query-only enabled-admin=(true|false) elevation=[01] type=[123]")

    def test_managed_store_observer_pure_shape_and_compile_only_native_adapter(self):
        compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
        if not compiler.is_file():
            self.skipTest("Windows .NET Framework 64-bit C# compiler unavailable")
        helper = Path(__file__).resolve().parents[1] / "fixtures" / "windows_service_store_observer.cs"
        run = "a" * 32
        parts = [int.from_bytes(hashlib.sha1(("AIOSGovernorFixture-" + run).upper().encode("utf-16le")).digest()[n:n+4], "little") for n in range(0, 20, 4)]
        sid = "S-1-5-80-" + "-".join(map(str, parts))
        source = r"""using System;
using O = WindowsServiceStoreObserver;
class ManagedMetadataPure {
    const string Run="RUN_PIN", Sid="SID_PIN", Root=@"C:\ProgramData\AIOSGovernorFixture-RUN_PIN\protected", Device=@"\Device\HarddiskVolume9";
    static void Check(bool yes){if(!yes)throw new Exception("pure managed metadata contract mismatch");}
    static O.Observation Row(int i,ulong size,ulong index,uint attrs,uint links=1,uint volume=7,ulong birth=123,string sid=Sid,string suffix=null){
        string[] kinds={"directory","lock","database","journal"};string[] names={"",@"\broker.lock",@"\managed.sqlite",@"\managed.sqlite-journal"};
        string tail=suffix??names[i];return new O.Observation(kinds[i],sid,i==0?"D:P(A;OICI;FA;;;"+sid+")":"D:(A;ID;FA;;;"+sid+")",
            @"\\?\"+Root+tail,Device+Root.Substring(2)+tail,volume,links,attrs,index,size,birth);
    }
    static bool Fits(O.ManagedPhase phase,O.Observation[] rows){return O.MatchesManagedPhase(phase,Run,Sid,Root,Device,rows);}
    static int Main(){
        var empty=new[]{Row(0,0,1,16),Row(1,0,2,0),Row(2,0,3,0)};
        var dirty=new[]{empty[0],empty[1],Row(2,4096,3,0),Row(3,512,4,0)};
        var clean=new[]{empty[0],empty[1],Row(2,4096,3,0)};
        Check(Fits(O.ManagedPhase.Empty,empty)&&Fits(O.ManagedPhase.Dirty,dirty)&&Fits(O.ManagedPhase.Clean,clean));
        Check(O.SameManagedPins(empty,dirty)&&O.SameManagedPins(dirty,clean));
        Check(!Fits(O.ManagedPhase.Clean,empty)&&!Fits(O.ManagedPhase.Empty,clean)&&!Fits(O.ManagedPhase.Dirty,clean)&&!Fits(O.ManagedPhase.Clean,dirty));
        Check(!Fits((O.ManagedPhase)0,empty)&&!O.MatchesManagedPhase(O.ManagedPhase.Empty,Run,"S-1-5-18",Root,Device,empty));
        Check(!O.MatchesManagedPhase(O.ManagedPhase.Empty,Run,Sid,@"D:\ProgramData\Other",Device,empty));
        foreach(var bad in new[]{Row(2,4096,2,0),Row(2,4096,3,0x400),Row(2,4096,3,0,2),Row(2,4096,3,0,1,8),
            Row(2,4096,3,0,1,7,0),Row(2,4096,3,0,1,7,123,"S-1-5-18"),Row(2,4096,3,0,1,7,123,Sid,@"\fixture.sqlite")}){
            var rows=(O.Observation[])clean.Clone();rows[2]=bad;Check(!Fits(O.ManagedPhase.Clean,rows));
        }
        var wrongLock=(O.Observation[])clean.Clone();wrongLock[1]=Row(1,1,2,0);Check(!Fits(O.ManagedPhase.Clean,wrongLock));
        var wrongJournal=(O.Observation[])dirty.Clone();wrongJournal[3]=Row(3,0,4,0);Check(!Fits(O.ManagedPhase.Dirty,wrongJournal));
        var newBirth=(O.Observation[])clean.Clone();newBirth[2]=Row(2,4096,3,0,1,7,124);Check(Fits(O.ManagedPhase.Clean,newBirth)&&!O.SameManagedPins(empty,newBirth));
        var missing=(O.Observation[])clean.Clone();missing[2]=null;Check(!Fits(O.ManagedPhase.Clean,missing));
        return 0;
    }
}""".replace("RUN_PIN", run).replace("SID_PIN", sid)
        with tempfile.TemporaryDirectory(prefix="aios-w4-metadata-pure-") as temp:
            test = Path(temp) / "ManagedMetadataPure.cs"
            test.write_text(source, encoding="utf-8")
            output = Path(temp) / "managed-metadata-pure.exe"
            compiled = subprocess.run([str(compiler), "/nologo", "/target:exe", "/platform:x64", "/warnaserror+",
                                       "/main:ManagedMetadataPure", f"/out:{output}", str(test), str(helper)],
                                      cwd=temp, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            # This explicit Main calls only pure predicates; no native process,
            # SCM, filesystem mutation or managed observer P/Invoke.
            result = subprocess.run([str(output)], cwd=temp, capture_output=True, text=True, timeout=5, check=False)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_controller_primitives_compile_together_without_execution(self):
        compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
        if not compiler.is_file():
            self.skipTest("Windows .NET Framework 64-bit C# compiler unavailable")
        folder = Path(__file__).resolve().parents[1] / "fixtures"
        sources = [folder / f"windows_service_{name}.cs" for name in
                   ("scm", "account", "control", "positive", "store_observer", "bridge", "receipts", "uac", "token_groups", "positive_observer", "exchange")]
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
                   ("scm", "account", "control", "positive", "store_observer", "bridge", "receipts", "uac", "token_groups", "positive_observer", "exchange", "stage_host", "host_guard", "host_watchdog", "recovery_root", "evidence_archive")]
        with tempfile.TemporaryDirectory(prefix="aios-controller-stage-") as temp:
            output = Path(temp) / "controller.dll"
            result = subprocess.run([str(compiler), "/nologo", "/target:library", "/platform:x64", "/warnaserror+",
                                     f"/out:{output}", f"/resource:{stage},Aios.Governor.Stage.ps1",
                                     *[f"/reference:{path}" for path in assemblies], *map(str, sources)],
                                    cwd=temp, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue(output.is_file())

    def test_dual_role_controller_builds_with_fixed_fixture_pin(self):
        """Compile both executables and exercise pure manifest/argument guards only."""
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
        sources = [folder / f"windows_service_{name}.cs" for name in
                   ("scm", "account", "control", "positive", "store_observer", "bridge", "receipts", "uac", "token_groups",
                    "positive_observer", "exchange", "stage_host", "host_guard", "host_watchdog",
                    "recovery_root", "evidence_archive", "outer", "main")]
        with tempfile.TemporaryDirectory(prefix="aios-controller-pins-") as temp:
            tmp = Path(temp).resolve()
            fixture = tmp / "fixture.exe"
            args = [str(compiler), "/nologo", "/target:exe", "/platform:x64", "/warnaserror+"]
            built = subprocess.run([*args, f"/out:{fixture}", "/reference:System.ServiceProcess.dll",
                                    str(folder / "windows_service_boundary.cs"), str(folder / "windows_service_token_groups.cs")], cwd=temp,
                                   capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            digest = hashlib.sha256(fixture.read_bytes()).hexdigest()
            pin = tmp / "FixtureBuildPin.cs"
            pin.write_text('internal static class FixtureBuildPin { internal const string ExpectedFixtureSha256="' + digest + '"; }', encoding="utf-8")
            output = tmp / "controller.exe"
            common = [*args, f"/resource:{stage},Aios.Governor.Stage.ps1", *[f"/reference:{path}" for path in assemblies], *map(str, sources), str(pin)]
            built = subprocess.run([common[0], f"/out:{output}", "/main:FixtureMain", *common[1:]], cwd=temp,
                                   capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            # Wrong arity/name returns before manifest lookup, UAC, or mutation.
            for invalid in ([], ["parent"], ["controller"], ["unknown", "0" * 64]):
                rejected = subprocess.run([str(output), *invalid], cwd=temp,
                                          capture_output=True, text=True, timeout=5, check=False)
                self.assertEqual(rejected.returncode, 2, rejected.stdout + rejected.stderr)
            # Invalid manifest pin must fail before any UAC or provisioning.
            rejected = subprocess.run([str(output), "parent", "invalid-private-message"], cwd=temp,
                                      capture_output=True, text=True, timeout=5, check=False)
            self.assertEqual(rejected.returncode, 1, rejected.stdout + rejected.stderr)
            self.assertIn("phase=manifest", rejected.stderr)
            self.assertNotIn("invalid-private-message", rejected.stderr)
            self.assertNotIn(temp, rejected.stderr)
            self.assertNotIn(str(tmp), rejected.stderr)
            pure = tmp / "ManifestCheck.cs"
            pure.write_text(r'''using System; using System.Text;
class ManifestCheck {
    static bool Reject(string text,string pin){try{FixtureApprovedManifest.ParsePins(Encoding.ASCII.GetBytes(text),pin);return false;}catch(InvalidOperationException){return true;}}
    public static int Main(){
      string r=new string('a',32),s=new string('b',32),c=new string('c',64),h=FixtureBuildPin.ExpectedFixtureSha256;
      string text="AIOS_GOVERNOR_DISPOSABLE_SERVICE_V1\nrun "+r+"\nstore "+s+"\ncontroller_sha256 "+c+"\nfixture_sha256 "+h+"\n";
      var parsed=FixtureApprovedManifest.ParsePins(Encoding.ASCII.GetBytes(text),h);
      if(parsed.Length!=4||parsed[0]!=r||parsed[1]!=s||parsed[2]!=c||parsed[3]!=h)return 1;
      if(!Reject(text.Replace(s,r),h)||!Reject(text,new string('d',64))||!Reject(text.Replace("\n","\r\n"),h)||!Reject(text+"extra\n",h)||!Reject(text.Replace(c,h),h))return 2;
      var good=new ServiceFixtureWatchdog.Report(true,true,null,4,12500,4000,800,1024,1200,100);
      string final=ServiceEvidenceArchiveDraft.FinalRecord(r,h,c,good);
      if(!final.Contains("\"samples\":4")||!final.Contains("\"sampled_peak_ram_mib\":12500")||!final.Contains("\"authorizes_dispatch\":false"))return 3;
      var stale=new ServiceFixtureWatchdog.Report(true,true,null,4,12500,4000,800,1024,1200,5000);
      try{ServiceEvidenceArchiveDraft.FinalRecord(r,h,c,stale);return 4;}catch(InvalidOperationException){}
      try{ServiceEvidenceArchiveDraft.StoreRecord(r,null);return 5;}catch(InvalidOperationException){}
      if(!final.Contains("\"account_manifest_sha256\":\""+c+"\""))return 6;
      try{ServiceEvidenceArchiveDraft.FinalRecord(r,h,null,good);return 7;}catch(InvalidOperationException){}
      string root=@"C:\ProgramData\AIOSGovernorFixture-"+r;
      if(ServiceEvidenceArchiveDraft.AbsenceTarget(@"C:\ProgramData",r,false)!=root+@"\protected"||ServiceEvidenceArchiveDraft.AbsenceTarget(@"C:\ProgramData",r,true)!=root)return 8;
      if(!ServiceEvidenceArchiveDraft.IsExactAbsence(UInt32.MaxValue,2)||ServiceEvidenceArchiveDraft.IsExactAbsence(UInt32.MaxValue,3)||ServiceEvidenceArchiveDraft.IsExactAbsence(0,2))return 9;
      string sid="S-1-5-21-1-2-3-1001",image=System.Reflection.Assembly.GetExecutingAssembly().Location;
      var parent=new FixtureElevationBridge.Pin(123,456,sid,image,c,false);
      var controller=new FixtureElevationBridge.Pin(124,457,sid,image,c,true);
      string mh;using(var sha=System.Security.Cryptography.SHA256.Create())mh=BitConverter.ToString(sha.ComputeHash(Encoding.ASCII.GetBytes(text))).Replace("-","").ToLowerInvariant();
      string provenance=ServiceEvidenceArchiveDraft.LaunchRecord(r,s,mh,h,parent,controller);
      if(!provenance.Contains("\"approved_manifest_sha256\":\""+mh+"\"")||!provenance.Contains("\"controller_pid\":124"))return 10;
      try{ServiceEvidenceArchiveDraft.LaunchRecord(r,s,c,h,parent,controller);return 11;}catch(InvalidOperationException){}
      if(!FixtureApprovedManifest.IsProtectedLaunchAcl("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)"))return 12;
      if(!FixtureApprovedManifest.IsProtectedLaunchAcl("O:SYD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FRFX;;;AU)"))return 13;
      if(FixtureApprovedManifest.IsProtectedLaunchAcl("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)")||FixtureApprovedManifest.IsProtectedLaunchAcl("O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)")||FixtureApprovedManifest.IsProtectedLaunchAcl("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)(A;;FR;;;WD)"))return 14;
      if(!RecoveryRootDraft.VerifiedAccountArchive.MatchesPins(r,sid,124,457,125,458,r,sid,124,457,125,458))return 15;
      if(RecoveryRootDraft.VerifiedAccountArchive.MatchesPins(r,sid,124,457,125,458,s,sid,124,457,125,458)||RecoveryRootDraft.VerifiedAccountArchive.MatchesPins(r,sid,124,457,125,458,r,sid,124,457,125,459))return 16;
      FixtureNativeTrace.Mark(FixtureNativePhase.identity_token_open);
      FixtureNativeTrace.MarkIdentity(true);
      FixtureNativeTrace.ObserveExit((uint)FixtureNativePhase.bridge_open);
      string diagnostic=FixtureNativeTrace.Hold(new System.ComponentModel.Win32Exception(5,"PRIVATE-RAW-MESSAGE"));
      if(!diagnostic.Contains("phase=identity_token_open kind=win32 win32=5 identity_level=high controller_exit=bridge_open")||diagnostic.Contains("PRIVATE-RAW-MESSAGE"))return 17;
      FixtureNativeTrace.ObserveExit(UInt32.MaxValue);
      diagnostic=FixtureNativeTrace.Hold(new InvalidOperationException("PRIVATE-RAW-MESSAGE"));
      if(!diagnostic.Contains("kind=validation win32=none")||!diagnostic.Contains("controller_exit=other_nonzero")||diagnostic.Contains("PRIVATE-RAW-MESSAGE"))return 18;
      string[] stageNames={"bridge-authentication","watchdog-start","recovery-root","account-create","stage-create","control-create","service-create","fixed-exchange","service-stop-delete","service-cleanup-receipt","account-remove","service-archive","account-journal-archive","stage-remove","bridge-close","positive-abort-exit","positive-handle-close","positive-launch-unresolved","denied-process-cleanup","owned-service-reconcile","service-handle-close","service-absence-unresolved","owned-account-remove","account-handle-close","account-absence-unresolved","control-handle-close","stage-handle-close","recovery-handle-close","watchdog-stop","watchdog-close","opt-in-restore","final-evidence-seal"};
      for(int i=0;i<stageNames.Length;i++){
        var failed=FixtureControllerOuter.FirstFailurePhase(new[]{stageNames[i]+":PRIVATE-RAW-MESSAGE","watchdog-close:Exception"});
        if((int)failed!=40+i)return 19;
        FixtureNativeTrace.ObserveExit((uint)failed);
        diagnostic=FixtureNativeTrace.Hold(new InvalidOperationException("PRIVATE-RAW-MESSAGE"));
        if(!diagnostic.Contains("controller_exit=outer_"+stageNames[i].Replace('-','_')+" ")||diagnostic.Contains("PRIVATE-RAW-MESSAGE"))return 20;
      }
      if(FixtureControllerOuter.FirstFailurePhase(null)!=FixtureNativePhase.outer_incomplete||
         FixtureControllerOuter.FirstFailurePhase(new[]{"private-unrecognized:SECRET"})!=FixtureNativePhase.outer_incomplete||
         FixtureControllerOuter.FirstFailurePhase(new[]{"watchdog-start-unknown:Exception"})!=FixtureNativePhase.outer_incomplete)return 21;
      FixtureNativeTrace.ObserveExit(73);
      if(!FixtureNativeTrace.Hold(new InvalidOperationException()).Contains("controller_exit=other_nonzero "))return 22;
      return 0;
    }
}''', encoding="utf-8")
            check = tmp / "manifest-check.exe"
            built = subprocess.run([common[0], f"/out:{check}", "/main:ManifestCheck", *common[1:], str(pure)], cwd=temp,
                                   capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            result = subprocess.run([str(check)], cwd=temp, capture_output=True, text=True, timeout=5, check=False)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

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
        if(!ServiceHostGuard.FitsSetupCeilings(12732,768,768,4800))return 19;
        if(ServiceHostGuard.FitsSetupCeilings(12733,768,768,4800))return 20;
        if(ServiceHostGuard.FitsSetupCeilings(12732,767,768,4800))return 21;
        if(ServiceHostGuard.FitsSetupCeilings(12732,768,767,4800))return 22;
        if(ServiceHostGuard.FitsSetupCeilings(12732,768,768,4801))return 23;
        if(ServiceHostGuard.FitsSetupCeilings(ulong.MaxValue,768,768,4800))return 24;
        // Pure RAM projection; never use the native query or create a GPU
        // process. A valid arithmetic result is still only synthetic HOLD.
        const ulong MiB=1048576, total=13500*MiB, margin=768*MiB;
        ServiceHostGuard.RamOnlyProjection ram;
        if(!ServiceHostGuard.TryProjectRamOnly(true,total,margin,total,margin,94,out ram)||
           ram==null||ram.UsedMiB!=12732||ram.AvailableMiB!=768||ram.CommitMiB!=768||
           ram.AuthorizesDispatch||ram.InventoryVerified||ram.NativeEvidence||ram.Decision!="HOLD")return 26;
        if(!ServiceHostGuard.TryProjectRamOnly(true,total,margin+1,total,margin+MiB-1,94,out ram)||
           ram.UsedMiB!=12732||ram.AvailableMiB!=768||ram.CommitMiB!=768)return 27;
        if(!ServiceHostGuard.TryProjectRamOnly(true,8192*MiB,8192*MiB,total,margin,0,out ram)||ram.UsedMiB!=0)return 28;
        // Single-byte over-cap RAM even though independent headroom still fits.
        if(ServiceHostGuard.TryProjectRamOnly(true,total+1,margin,total,margin,94,out ram)||ram!=null)return 29;
        if(ServiceHostGuard.TryProjectRamOnly(true,8192*MiB,margin-1,total,margin,94,out ram)||ram!=null)return 30;
        if(ServiceHostGuard.TryProjectRamOnly(true,total,margin,total,margin-1,94,out ram)||ram!=null)return 31;
        if(ServiceHostGuard.TryProjectRamOnly(false,total,margin,total,margin,94,out ram)||ram!=null)return 32;
        if(ServiceHostGuard.TryProjectRamOnly(true,8192*MiB-1,margin,total,margin,94,out ram)||ram!=null)return 33;
        if(ServiceHostGuard.TryProjectRamOnly(true,0,0,total,margin,0,out ram)||ram!=null)return 34;
        if(ServiceHostGuard.TryProjectRamOnly(true,total,total+1,total,margin,0,out ram)||ram!=null)return 35;
        if(ServiceHostGuard.TryProjectRamOnly(true,total,margin,0,0,94,out ram)||ram!=null)return 36;
        if(ServiceHostGuard.TryProjectRamOnly(true,total,margin,total,total+1,94,out ram)||ram!=null)return 37;
        if(ServiceHostGuard.TryProjectRamOnly(true,total,margin,total,margin,101,out ram)||ram!=null)return 38;
        if(ServiceHostGuard.TryProjectRamOnly(true,total,margin,total,margin,uint.MaxValue,out ram)||ram!=null)return 39;
        if(ServiceHostGuard.TryProjectRamOnly(true,8192*MiB,0,total,margin,100,out ram)||ram!=null)return 40;
        if(ServiceHostGuard.TryProjectRamOnly(true,total,margin,total,0,94,out ram)||ram!=null)return 41;
        if(ServiceHostGuard.TryProjectRamOnly(true,ulong.MaxValue,margin,total,margin,94,out ram)||ram!=null)return 42;
        if(ServiceHostGuard.TryProjectRamOnly(true,total,ulong.MaxValue,total,margin,94,out ram)||ram!=null)return 43;
        if(ServiceHostGuard.TryProjectRamOnly(true,total,margin,total,ulong.MaxValue,94,out ram)||ram!=null)return 44;
        // Pure receiver-clock completion only. RamOnlyReceiverClock.Capture
        // compiles with this source but is not called by this harness.
        ServiceHostGuard.TimedRamOnly timed;
        if(!ServiceHostGuard.TryCompleteRamOnlySample(123,123,true,total,margin,total,margin,94,out timed)||
           timed==null||timed.ObservedAtMs!=123||timed.Projection.UsedMiB!=12732||
           timed.Projection.AvailableMiB!=768||timed.Projection.CommitMiB!=768||timed.NativeEvidence||
           timed.AuthorizesDispatch||timed.InventoryVerified||timed.Decision!="HOLD")return 45;
        if(ServiceHostGuard.TryCompleteRamOnlySample(123,124,true,total,margin,total,margin,94,out timed)||timed!=null)return 46;
        if(ServiceHostGuard.TryCompleteRamOnlySample(123,122,true,total,margin,total,margin,94,out timed)||timed!=null)return 47;
        if(ServiceHostGuard.TryCompleteRamOnlySample(-1,-1,true,total,margin,total,margin,94,out timed)||timed!=null)return 48;
        if(ServiceHostGuard.TryCompleteRamOnlySample(long.MaxValue,0,true,total,margin,total,margin,94,out timed)||timed!=null)return 49;
        if(!ServiceHostGuard.TryCompleteRamOnlySample(0,0,true,total,margin,total,margin,94,out timed)||timed.ObservedAtMs!=0)return 50;
        if(ServiceHostGuard.TryCompleteRamOnlySample(123,123,false,total,margin,total,margin,94,out timed)||timed!=null)return 51;
        if(ServiceHostGuard.TryCompleteRamOnlySample(123,123,true,total+1,margin,total,margin,94,out timed)||timed!=null)return 52;
        if(ServiceHostGuard.TryCompleteRamOnlySample(123,123,true,total,total+1,total,margin,94,out timed)||timed!=null)return 53;
        var probeInfo=new System.Diagnostics.ProcessStartInfo();
        probeInfo.UseShellExecute=false;
        probeInfo.EnvironmentVariables["PRIVATE_TEST_SENTINEL"]="not-in-child";
        probeInfo.EnvironmentVariables["ProgramFiles"]=@"C:\untrusted";
        ServiceHostGuard.ConfigureGpuEnvironment(probeInfo);
        var env=probeInfo.EnvironmentVariables;
        if(env.Count!=4||env.ContainsKey("PRIVATE_TEST_SENTINEL")||
           env["ProgramFiles"]!=Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)||
           env["PATH"]!=Environment.SystemDirectory||env["SystemRoot"]!=Environment.GetFolderPath(Environment.SpecialFolder.Windows)||
           env["WINDIR"]!=env["SystemRoot"])return 25;
        return 0;
    }
}'''
        with tempfile.TemporaryDirectory(prefix="aios-controller-pure-") as temp:
            test = Path(temp) / "ExactChecks.cs"
            test.write_text(source, encoding="utf-8")
            output = Path(temp) / "ExactChecks.exe"
            compiled = subprocess.run([str(compiler), "/nologo", "/target:exe", "/platform:x64", "/warnaserror+",
                                       f"/out:{output}", str(test), str(folder / "windows_service_receipts.cs"),
                                       str(folder / "windows_service_bridge.cs"), str(folder / "windows_service_account.cs"),
                                       str(folder / "windows_service_host_guard.cs"), str(folder / "windows_service_token_groups.cs")], cwd=temp,
                                      capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            checked = subprocess.run([str(output)], cwd=temp, capture_output=True, text=True, timeout=5, check=False)
            self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)

    def test_readonly_watchdog_probe_compiles_and_requires_explicit_opt_in(self):
        compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
        if not compiler.is_file():
            self.skipTest("Windows .NET Framework 64-bit C# compiler unavailable")
        folder = Path(__file__).resolve().parents[1] / "fixtures"
        with tempfile.TemporaryDirectory(prefix="aios-readonly-guard-") as temp:
            output = Path(temp) / "probe.exe"
            built = subprocess.run([str(compiler), "/nologo", "/target:exe", "/platform:x64",
                                    "/warnaserror+", f"/out:{output}",
                                    *[str(folder / f"windows_service_{name}.cs")
                                      for name in ("host_guard", "host_watchdog", "readonly_probe")]],
                                   cwd=temp, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            # Do not invoke telemetry on CI hosts: invalid opt-in must exit before
            # any native query. Real samples are a separate normal-host preflight.
            for args in ([], ["--invalid"], ["--readonly", "--invalid"]):
                result = subprocess.run([str(output), *args], cwd=temp,
                                        capture_output=True, text=True, timeout=5, check=False)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout + result.stderr, "")

    def test_elevated_telemetry_contract_rejects_bad_identity_and_evidence(self):
        # Synthetic facts only: no elevation, native telemetry, service or account.
        compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
        if not compiler.is_file():
            self.skipTest("Windows .NET Framework 64-bit C# compiler unavailable")
        folder = Path(__file__).resolve().parents[1] / "fixtures"
        source = r'''using System;
using System.Runtime.InteropServices;
class W2Checks {
    const string SID="S-1-5-21-1-2-3-1001";
    static void Reject(Action a){try{a();}catch(InvalidOperationException){return;}throw new Exception("accepted invalid W2");}
    static void Identity(int ptr=8,int session=1,bool thread=true,uint elev=1,uint type=2,
        uint il=12288,bool admin=true,string sid=SID,string expected=SID){
        FixtureElevatedTelemetry.RequireHighFacts(ptr,session,thread,elev,type,il,admin,sid,expected);
    }
    static void Report(bool ok=true,bool exited=true,string failure=null,int count=3,
        ulong ram=12732,ulong vram=4800,ulong available=768,ulong commit=768,long elapsed=4000,long age=4999){
        FixtureElevatedTelemetry.RequireReport(new ServiceFixtureWatchdog.Report(ok,exited,failure,count,
            ram,vram,available,commit,elapsed,age));
    }
    static int Main(){
        Identity();
        Reject(()=>Identity(ptr:4));Reject(()=>Identity(session:0));Reject(()=>Identity(thread:false));
        Reject(()=>Identity(elev:0));Reject(()=>Identity(type:1));Reject(()=>Identity(type:3));
        Reject(()=>Identity(il:8192));Reject(()=>Identity(il:16384));Reject(()=>Identity(admin:false));
        Reject(()=>Identity(sid:"S-1-5-18"));Reject(()=>Identity(expected:"S-1-5-21-1-2-3-1002"));
        Reject(()=>Identity(sid:null));Reject(()=>Identity(expected:null));
        Reject(()=>Identity(sid:"S-1-5-21-99999999999999-2-3-1001"));
        Report(age:3999);Report(count:4,elapsed:4083,age:800);
        Reject(()=>Report()); // age cannot exceed elapsed
        Reject(()=>Report(ok:false,age:1));Reject(()=>Report(exited:false,age:1));Reject(()=>Report(failure:"sample_stale",age:1));
        Reject(()=>Report(count:2,age:1));Reject(()=>Report(count:242,age:1));
        Reject(()=>Report(ram:12733,age:1));Reject(()=>Report(vram:4801,age:1));
        Reject(()=>Report(available:767,age:1));Reject(()=>Report(commit:767,age:1));
        Reject(()=>Report(elapsed:3999,age:1));Reject(()=>Report(elapsed:240000,age:1));
        Reject(()=>Report(elapsed:5001,age:5000));Reject(()=>Report(age:-1));
        Reject(()=>FixtureElevatedTelemetry.RequireReport(null));
        IntPtr data=Marshal.AllocHGlobal(64);
        try{
            for(int i=0;i<64;i++)Marshal.WriteByte(data,i,0);
            IntPtr sid=IntPtr.Add(data,16);Marshal.WriteIntPtr(data,sid);
            Marshal.WriteByte(sid,0,1);Marshal.WriteByte(sid,1,1);Marshal.WriteByte(sid,7,16);
            Marshal.WriteInt32(sid,8,12288);
            if(FixtureElevatedTelemetry.ParseIntegrity(data,28)!=12288)return 2;
            Reject(()=>FixtureElevatedTelemetry.ParseIntegrity(data,27));
            Marshal.WriteByte(sid,7,15);Reject(()=>FixtureElevatedTelemetry.ParseIntegrity(data,28));
            Marshal.WriteByte(sid,7,16);Marshal.WriteByte(sid,1,2);
            Reject(()=>FixtureElevatedTelemetry.ParseIntegrity(data,28));
            Marshal.WriteIntPtr(data,IntPtr.Add(data,4));Reject(()=>FixtureElevatedTelemetry.ParseIntegrity(data,28));
            Marshal.WriteIntPtr(data,IntPtr.Add(data,64));Reject(()=>FixtureElevatedTelemetry.ParseIntegrity(data,28));
        }finally{Marshal.FreeHGlobal(data);}
        return 0;
    }
}'''
        with tempfile.TemporaryDirectory(prefix="aios-w2-contract-") as temp:
            test = Path(temp) / "W2Checks.cs"
            test.write_text(source, encoding="utf-8")
            output = Path(temp) / "W2Checks.exe"
            built = subprocess.run([str(compiler), "/nologo", "/target:exe", "/platform:x64",
                                    "/warnaserror+", f"/out:{output}", str(test),
                                    *[str(folder / f"windows_service_{name}.cs")
                                      for name in ("host_guard", "host_watchdog", "token_groups", "elevated_telemetry")]],
                                   cwd=temp, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            # Only the synthetic test Main is invoked; the W2 source has no Main.
            result = subprocess.run([str(output)], cwd=temp, capture_output=True, text=True, timeout=5, check=False)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_fixed_service_source_compiles_without_provisioning(self):
        """Compile the candidate only; never start a service or create an account in CI."""
        framework = Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" / "v4.0.30319"
        compiler = framework / "csc.exe"
        if not compiler.is_file():
            self.skipTest("Windows .NET Framework 64-bit C# compiler unavailable")
        source = Path(__file__).resolve().parents[1] / "fixtures" / "windows_service_boundary.cs"
        self.assertTrue(source.is_file())
        with tempfile.TemporaryDirectory(prefix="aios-service-compile-") as temp:
            output = Path(temp).resolve() / "fixture.exe"
            result = subprocess.run([
                str(compiler), "/nologo", "/target:exe", "/platform:x64",
                "/warnaserror+", f"/out:{output}", "/reference:System.dll",
                "/reference:System.Core.dll", "/reference:System.ServiceProcess.dll", str(source),
                str(source.with_name("windows_service_token_groups.cs")),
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
