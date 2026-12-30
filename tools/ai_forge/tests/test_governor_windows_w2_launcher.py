"""Source-only W2 launcher checks. Never elevate, stage, or sample host in CI."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name == "nt", "Windows Framework compiler required")
class W2LauncherTests(unittest.TestCase):
    def test_pure_handshake_manifest_and_unprotected_launch_refusal(self):
        compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
        if not compiler.is_file():
            self.skipTest("Windows Framework x64 compiler unavailable")
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        sources = [str(fixtures / ("windows_service_" + n + ".cs")) for n in
                   ("host_guard", "host_watchdog", "token_groups", "elevated_telemetry", "w2_manifest", "w2_launcher")]
        harness = r'''using System;
using System.Text;
class W2Pure {
    static void Check(bool yes){if(!yes)throw new Exception("W2 pure check");}
    static void Reject(Action a){try{a();}catch(InvalidOperationException){return;}throw new Exception("accepted invalid");}
    static byte[] Bytes(string s){return Encoding.ASCII.GetBytes(s);}
    static int Main(){
        string run=new string('a',32), hash=new string('b',64), sid="S-1-5-21-1-2-3-1001";
        string text="AIOS_GOVERNOR_W2_TELEMETRY_V1\nrun "+run+"\ntelemetry_sha256 "+hash+"\n";
        string[] pins=FixtureW2Manifest.ParsePins(Bytes(text));Check(pins.Length==2&&pins[0]==run&&pins[1]==hash);
        Reject(()=>FixtureW2Manifest.ParsePins(Bytes(text+"extra\n")));
        Reject(()=>FixtureW2Manifest.ParsePins(Bytes(text.Replace("\n","\r\n"))));
        Reject(()=>FixtureW2Manifest.ParsePins(Bytes(text.Replace(run,new string('0',32)))));
        Reject(()=>FixtureW2Manifest.ParsePins(Bytes(text.Replace(hash,new string('B',64)))));
        Reject(()=>FixtureW2Manifest.ParsePins(Bytes(text.Replace("W2_TELEMETRY","DISPOSABLE_SERVICE"))));
        Check(FixtureW2Manifest.IsProtectedLaunchAcl("O:BAD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;;0x1200a9;;;BU)"));
        Check(!FixtureW2Manifest.IsProtectedLaunchAcl("O:BAD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;;0x1f01ff;;;BU)"));
        Check(!FixtureW2Manifest.IsProtectedLaunchAcl("O:BAD:(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;;0x1200a9;;;BU)"));
        Check(!FixtureW2Manifest.IsProtectedLaunchAcl("O:SYD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;;0x1200a9;;;BU)"));
        Check(!FixtureW2Manifest.IsProtectedLaunchAcl("O:BAD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;;0x1200a9;;;AU)"));
        Check(FixtureW2Launcher.ValidArgs(new[]{"w2-parent",hash}));
        Check(FixtureW2Launcher.ValidArgs(new[]{"w2-child",run,hash,"1","2",sid}));
        Check(!FixtureW2Launcher.ValidArgs(new[]{"w2-child",run,hash,"01","2",sid}));
        Check(!FixtureW2Launcher.ValidArgs(new[]{"w2-child",run,hash,"4294967296","2",sid}));
        Check(!FixtureW2Launcher.ValidArgs(new[]{"w2-child",run,hash,"1","0",sid}));
        Check(!FixtureW2Launcher.ValidArgs(new[]{"w2-child",run,hash,"1","2","S-1-5-18"}));
        Check(!FixtureW2Launcher.ValidArgs(new[]{"w2-parent",hash,"extra"}));
        var parent=new FixtureW2Launcher.Pin(1,2,1,sid,"C:\\Program Files\\telemetry.exe",false);
        var child=new FixtureW2Launcher.Pin(3,4,1,sid,"C:\\Program Files\\telemetry.exe",true);
        Check(FixtureW2Launcher.Pair(parent,child)&&FixtureW2Launcher.Same(parent,parent));
        Check(!FixtureW2Launcher.Pair(child,parent));
        Check(!FixtureW2Launcher.Same(parent,new FixtureW2Launcher.Pin(1,3,1,sid,parent.Image,false)));
        Check(!FixtureW2Launcher.Pair(parent,new FixtureW2Launcher.Pin(3,4,2,sid,child.Image,true)));
        Check(!FixtureW2Launcher.Pair(parent,new FixtureW2Launcher.Pin(3,4,1,sid+"1",child.Image,true)));
        Check(!FixtureW2Launcher.Pair(parent,new FixtureW2Launcher.Pin(3,4,1,sid,"C:\\other.exe",true)));
        Check(FixtureW2Launcher.ExitDiagnostic(false,true,0)=="unconfirmed");
        Check(FixtureW2Launcher.ExitDiagnostic(true,false,0)=="exited_identity_unverified");
        Check(FixtureW2Launcher.ExitDiagnostic(true,true,0)=="zero");
        Check(FixtureW2Launcher.ExitDiagnostic(true,true,15)=="observation");
        Check(FixtureW2Launcher.ExitDiagnostic(true,true,17)=="other_nonzero");
        var p=new FixtureW2Launcher.Handshake(run,hash,false);
        var c=new FixtureW2Launcher.Handshake(run,hash,true);
        Reject(()=>p.Accept(true,p.Frame(1)));
        Reject(()=>p.Accept(false,p.Frame(2)));
        Reject(()=>p.Accept(false,Bytes("READY "+new string('c',32)+" "+hash+"\n")));
        Reject(()=>p.Accept(false,Bytes("READY "+run+" "+new string('c',64)+"\n")));
        Reject(()=>p.Accept(false,Bytes("READY "+run+" "+hash+"\nextra")));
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
        with tempfile.TemporaryDirectory(prefix="aios-w2-pure-") as temp:
            test = Path(temp) / "W2Pure.cs"
            test.write_text(harness, encoding="utf-8")
            exe = Path(temp) / "pure.exe"
            built = subprocess.run([str(compiler), "/nologo", "/target:exe", "/platform:x64",
                                    "/warnaserror+", "/main:W2Pure", f"/out:{exe}", str(test), *sources],
                                   cwd=temp, capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            check = subprocess.run([str(exe)], cwd=temp, capture_output=True, text=True, timeout=5)
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
            launcher = Path(temp) / "telemetry.exe"
            built = subprocess.run([str(compiler), "/nologo", "/target:exe", "/platform:x64",
                                    "/warnaserror+", f"/out:{launcher}", *sources],
                                   cwd=temp, capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            for args in ([], ["w2-parent", "invalid"], ["w2-child", "bad"]):
                result = subprocess.run([str(launcher), *args], cwd=temp, capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout + result.stderr, "")
            # Even valid arguments cannot reach a token query or UAC from a mutable directory.
            result = subprocess.run([str(launcher), "w2-parent", "b" * 64],
                                    cwd=temp, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr.strip(), "W2 HOLD phase=manifest")
