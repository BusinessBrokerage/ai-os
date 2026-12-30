"""Pure W3-A launch contract checks; no valid protected run, UAC, or account creation."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name == "nt", "Windows Framework compiler required")
class W3ALauncherTests(unittest.TestCase):
    def test_pure_account_only_launcher_contract_and_refused_entrypoint(self):
        compiler = (Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" /
                    "v4.0.30319" / "csc.exe")
        if not compiler.is_file():
            self.skipTest("Windows Framework x64 compiler unavailable")
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        sources = [str(fixtures / ("windows_service_" + name + ".cs")) for name in (
            "host_guard", "host_watchdog", "token_groups", "elevated_telemetry", "account", "recovery_root",
            "w3_contract", "w3_adapter", "w3a_manifest", "w3a_launcher",
        )]
        harness = r'''using System;
using System.Text;
class W3APure {
    static void Check(bool yes){if(!yes)throw new Exception("W3-A pure check");}
    static void Reject(Action a){try{a();}catch(InvalidOperationException){return;}throw new Exception("accepted invalid");}
    static byte[] Bytes(string s){return Encoding.ASCII.GetBytes(s);}
    static int Main(){
        string run=new string('a',32), hash=new string('b',64), sid="S-1-5-21-1-2-3-1001";
        string text="AIOS_GOVERNOR_W3A_ACCOUNT_ONLY_V1\nrun "+run+"\naccount_control_sha256 "+hash+"\n";
        string[] pins=FixtureW3AManifest.ParsePins(Bytes(text));
        Check(pins.Length==2&&pins[0]==run&&pins[1]==hash);
        Reject(()=>FixtureW3AManifest.ParsePins(null));
        Reject(()=>FixtureW3AManifest.ParsePins(new byte[0]));
        Reject(()=>FixtureW3AManifest.ParsePins(new byte[513]));
        Reject(()=>FixtureW3AManifest.ParsePins(Bytes(text+"extra\n")));
        Reject(()=>FixtureW3AManifest.ParsePins(Bytes(text.Replace("\n","\r\n"))));
        Reject(()=>FixtureW3AManifest.ParsePins(Bytes(text.Substring(0,text.Length-1))));
        Reject(()=>FixtureW3AManifest.ParsePins(Bytes(text.Replace(run,new string('0',32)))));
        Reject(()=>FixtureW3AManifest.ParsePins(Bytes(text.Replace(run,new string('A',32)))));
        Reject(()=>FixtureW3AManifest.ParsePins(Bytes(text.Replace(hash,new string('B',64)))));
        Reject(()=>FixtureW3AManifest.ParsePins(Bytes(text.Replace("W3A_ACCOUNT_ONLY","W2_TELEMETRY"))));
        Reject(()=>FixtureW3AManifest.ParsePins(Bytes(text.Replace("account_control_sha256","telemetry_sha256"))));
        byte[] nonAscii=Bytes(text);nonAscii[0]=255;Reject(()=>FixtureW3AManifest.ParsePins(nonAscii));
        byte[] nul=Bytes(text);nul[0]=0;Reject(()=>FixtureW3AManifest.ParsePins(nul));
        Check(FixtureW3AManifest.IsProtectedLaunchAcl("O:BAD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;;0x1200a9;;;BU)"));
        Check(!FixtureW3AManifest.IsProtectedLaunchAcl("O:BAD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;;0x1f01ff;;;BU)"));
        Check(!FixtureW3AManifest.IsProtectedLaunchAcl("O:BAD:(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;;0x1200a9;;;BU)"));
        Check(!FixtureW3AManifest.IsProtectedLaunchAcl("O:SYD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;;0x1200a9;;;BU)"));
        Check(!FixtureW3AManifest.IsProtectedLaunchAcl("O:BAD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;;0x1200a9;;;AU)"));
        Check(!FixtureW3AManifest.IsProtectedLaunchAcl("O:BAD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(D;;0x1200a9;;;BU)"));
        Check(!FixtureW3AManifest.IsProtectedLaunchAcl("O:BAD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;ID;0x1200a9;;;BU)"));
        Check(!FixtureW3AManifest.IsProtectedLaunchAcl("O:BAD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;;0x1200a9;;;BU)(A;;1;;;AU)"));
        Check(FixtureW3ALauncher.ValidArgs(new[]{"w3a-parent",hash}));
        Check(FixtureW3ALauncher.ValidArgs(new[]{"w3a-child",run,hash,"1","2",sid}));
        Check(!FixtureW3ALauncher.ValidArgs(null));
        Check(!FixtureW3ALauncher.ValidArgs(new string[0]));
        Check(!FixtureW3ALauncher.ValidArgs(new[]{"w2-parent",hash}));
        Check(!FixtureW3ALauncher.ValidArgs(new[]{"w2-child",run,hash,"1","2",sid}));
        Check(!FixtureW3ALauncher.ValidArgs(new[]{"w3a-child",new string('0',32),hash,"1","2",sid}));
        Check(!FixtureW3ALauncher.ValidArgs(new[]{"w3a-child",run,hash,"01","2",sid}));
        Check(!FixtureW3ALauncher.ValidArgs(new[]{"w3a-child",run,hash,"4294967296","2",sid}));
        Check(!FixtureW3ALauncher.ValidArgs(new[]{"w3a-child",run,hash,"1","0",sid}));
        Check(!FixtureW3ALauncher.ValidArgs(new[]{"w3a-child",run,hash,"1","18446744073709551616",sid}));
        Check(!FixtureW3ALauncher.ValidArgs(new[]{"w3a-child",run,hash,"1","2","S-1-5-18"}));
        Check(!FixtureW3ALauncher.ValidArgs(new[]{"w3a-child",run,hash,"1","2","S-1-5-21-1-2-3-4294967296"}));
        Check(!FixtureW3ALauncher.ValidArgs(new[]{"w3a-parent",hash,"extra"}));
        var parent=new FixtureW3ALauncher.Pin(1,2,1,sid,"C:\\Program Files\\account-control.exe",false);
        var child=new FixtureW3ALauncher.Pin(3,4,1,sid,"C:\\Program Files\\account-control.exe",true);
        Check(FixtureW3ALauncher.Pair(parent,child)&&FixtureW3ALauncher.Same(parent,parent));
        Check(!FixtureW3ALauncher.Pair(child,parent));
        Check(!FixtureW3ALauncher.Pair(parent,parent));
        Check(!FixtureW3ALauncher.Same(parent,new FixtureW3ALauncher.Pin(1,3,1,sid,parent.Image,false)));
        Check(!FixtureW3ALauncher.Pair(parent,new FixtureW3ALauncher.Pin(3,4,2,sid,child.Image,true)));
        Check(!FixtureW3ALauncher.Pair(parent,new FixtureW3ALauncher.Pin(3,4,1,sid+"1",child.Image,true)));
        Check(!FixtureW3ALauncher.Pair(parent,new FixtureW3ALauncher.Pin(3,4,1,sid,"C:\\other.exe",true)));
        Check(!FixtureW3ALauncher.Pair(parent,new FixtureW3ALauncher.Pin(1,4,1,sid,child.Image,true)));
        Check(!FixtureW3ALauncher.Pair(null,child));
        Check(FixtureW3ALauncher.ExitDiagnostic(false,true,0)=="unconfirmed");
        Check(FixtureW3ALauncher.ExitDiagnostic(true,false,0)=="exited_identity_unverified");
        Check(FixtureW3ALauncher.ExitDiagnostic(true,true,0)=="zero");
        Check(FixtureW3ALauncher.ExitDiagnostic(true,true,10)=="manifest");
        Check(FixtureW3ALauncher.ExitDiagnostic(true,true,15)=="watchdog");
        Check(FixtureW3ALauncher.ExitDiagnostic(true,true,16)=="account_control");
        Check(FixtureW3ALauncher.ExitDiagnostic(true,true,17)=="cleanup");
        Check(FixtureW3ALauncher.ExitDiagnostic(true,true,18)=="exit");
        Check(FixtureW3ALauncher.ExitDiagnostic(true,true,31)=="account_Preflight");
        Check(FixtureW3ALauncher.ExitDiagnostic(true,true,39)=="account_FinalVerify");
        Check(FixtureW3ALauncher.ExitDiagnostic(true,true,999)=="other_nonzero");
        Check(FixtureW3ALauncher.AccountFailureCode(null)==16);
        Check(FixtureW3ALauncher.AccountFailureCode(new FixtureW3AccountAdapter.Result(null,true))==16);
        var none=FixtureW3AccountControl.Stage.None;
        var ok=new FixtureW3AccountControl.Result(none,none,true,true);
        Check(FixtureW3ALauncher.AccountFailureCode(new FixtureW3AccountAdapter.Result(ok,true))==0);
        Check(FixtureW3ALauncher.AccountFailureCode(new FixtureW3AccountAdapter.Result(ok,false))==17);
        Check(FixtureW3ALauncher.AccountFailureCode(new FixtureW3AccountAdapter.Result(new FixtureW3AccountControl.Result(none,none,false,true),true))==16);
        Check(FixtureW3ALauncher.AccountFailureCode(new FixtureW3AccountAdapter.Result(new FixtureW3AccountControl.Result(none,none,true,false),true))==16);
        for(int i=1;i<=9;i++){
            var stage=(FixtureW3AccountControl.Stage)i;
            Check(FixtureW3ALauncher.AccountFailureCode(new FixtureW3AccountAdapter.Result(new FixtureW3AccountControl.Result(stage,none,false,false),true))==30+i);
            Check(FixtureW3ALauncher.AccountFailureCode(new FixtureW3AccountAdapter.Result(new FixtureW3AccountControl.Result(none,stage,false,false),true))==30+i);
        }
        Check(FixtureW3ALauncher.AccountFailureCode(new FixtureW3AccountAdapter.Result(new FixtureW3AccountControl.Result(FixtureW3AccountControl.Stage.AccountVerify,FixtureW3AccountControl.Stage.AccountRemove,false,false),false))==34);
        Check(FixtureW3ALauncher.AccountFailureCode(new FixtureW3AccountAdapter.Result(new FixtureW3AccountControl.Result((FixtureW3AccountControl.Stage)99,none,false,false),true))==16);
        var p=new FixtureW3ALauncher.Handshake(run,hash,false);
        var c=new FixtureW3ALauncher.Handshake(run,hash,true);
        Reject(()=>p.Accept(true,p.Frame(1)));
        Reject(()=>p.Accept(false,p.Frame(2)));
        Reject(()=>p.Accept(false,Bytes("W3A-READY "+new string('c',32)+" "+hash+"\n")));
        Reject(()=>p.Accept(false,Bytes("W3A-READY "+run+" "+new string('c',64)+"\n")));
        Reject(()=>p.Accept(false,Bytes("W3A-READY "+run+" "+hash+"\nextra")));
        Reject(()=>p.Accept(false,Bytes("READY "+run+" "+hash+"\n")));
        Check(Encoding.ASCII.GetString(p.Frame(0))=="W3A-READY "+run+" "+hash+"\n");
        Check(Encoding.ASCII.GetString(p.Frame(1))=="W3A-GO "+run+" "+hash+"\n");
        Check(Encoding.ASCII.GetString(p.Frame(2))=="W3A-ACK "+run+" "+hash+"\n");
        Reject(()=>p.Accept(false,null));
        c.Accept(true,c.Frame(0));p.Accept(false,p.Frame(0));
        Reject(()=>p.Accept(false,p.Frame(0)));
        p.Accept(true,p.Frame(1));c.Accept(false,c.Frame(1));
        Check(!p.Complete&&!c.Complete);
        Reject(()=>c.Accept(false,c.Frame(1)));
        c.Accept(true,c.Frame(2));p.Accept(false,p.Frame(2));
        Check(p.Complete&&c.Complete);
        Reject(()=>p.Accept(false,p.Frame(2)));Reject(()=>c.Accept(true,c.Frame(2)));
        return 0;
    }
}'''
        with tempfile.TemporaryDirectory(prefix="aios-w3a-pure-") as temp:
            test = Path(temp) / "W3APure.cs"
            test.write_text(harness, encoding="utf-8")
            pure = Path(temp) / "pure.exe"
            common = [str(compiler), "/nologo", "/target:exe", "/platform:x64", "/warnaserror+"]
            built = subprocess.run([*common, "/main:W3APure", f"/out:{pure}", str(test), *sources],
                                   cwd=temp, capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            check = subprocess.run([str(pure)], cwd=temp, capture_output=True, text=True, timeout=5)
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
            launcher = Path(temp) / "account-control.exe"
            built = subprocess.run([*common, f"/out:{launcher}", *sources],
                                   cwd=temp, capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            # Never execute a valid protected launch. Every child/parent
            # entrypoint below is syntactically invalid and exits before manifest,
            # host telemetry, UAC, account/journal, or service operations.
            for args in ([], ["w3a-parent", "invalid"], ["w3a-child", "bad"],
                         ["w2-parent", "b" * 64], ["w3a-parent", "b" * 64, "extra"]):
                result = subprocess.run([str(launcher), *args], cwd=temp,
                                        capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout + result.stderr, "")
            # A syntactically valid parent command from this mutable temp path
            # must fail the fixed Program Files bundle check before token/UAC.
            self.assertFalse((Path(temp) / "approved-run.txt").exists())
            result = subprocess.run([str(launcher), "w3a-parent", "b" * 64],
                                    cwd=temp, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr.strip(), "W3A HOLD phase=manifest")
