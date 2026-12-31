"""Pure W3-B V2 manifest/ACL parser checks; never opens protected launch."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name == "nt", "Windows Framework x64 compiler required")
class W3BManifestV2Tests(unittest.TestCase):
    def test_lifecycle_child_entry_pure_and_compile_only(self):
        compiler = (Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" /
                    "v4.0.30319" / "csc.exe")
        if not compiler.is_file():
            self.skipTest("Windows Framework x64 compiler unavailable")
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        sources = [str(fixtures / name) for name in (
            "windows_service_w3b_manifest_v2.cs",
            "windows_service_w3b_lifecycle_child_entry_draft.cs")]
        common = [str(compiler), "/nologo", "/target:exe", "/platform:x64", "/warnaserror+"]
        with tempfile.TemporaryDirectory(prefix="aios-w3b-child-entry-") as temp:
            candidate = Path(temp) / "child.compile.exe"
            built = subprocess.run(
                [*common, "/main:FixtureW3BLifecycleChildEntryDraft", f"/out:{candidate}", *sources],
                cwd=temp, capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            self.assertTrue(candidate.is_file())
            # Never load or execute candidate Main. Only pure argument parsing runs.
            pure = Path(temp) / "pure.exe"
            built = subprocess.run(
                [*common, "/main:W3BLifecycleChildEntryPure", f"/out:{pure}", *sources,
                 str(fixtures / "test_w3b_lifecycle_child_entry_pure.cs")],
                cwd=temp, capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            checked = subprocess.run([str(pure)], cwd=temp, capture_output=True, text=True, timeout=5)
            self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)

    def test_exact_v2_manifest_and_protected_acl(self):
        compiler = (Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" /
                    "v4.0.30319" / "csc.exe")
        if not compiler.is_file():
            self.skipTest("Windows Framework x64 compiler unavailable")
        source = Path(__file__).resolve().parents[1] / "fixtures" / "windows_service_w3b_manifest_v2.cs"
        harness = r'''using System;
using System.Text;
using M=FixtureW3BManifestV2;
class W3BV2Pure {
    static void Check(bool yes){if(!yes)throw new Exception("pure V2 manifest check failed");}
    static void Reject(Action a){try{a();}catch(InvalidOperationException){return;}throw new Exception("accepted invalid manifest");}
    static byte[] Bytes(string s){return Encoding.ASCII.GetBytes(s);}
    static int Main(){
        string run=new string('a',32),controller=new string('b',64),fixture=new string('c',64),bootstrap=new string('d',64);
        string text="AIOS_GOVERNOR_W3B_STAGE_ONLY_V2\nrun "+run+"\nstage_control_sha256 "+controller+"\nfixture_sha256 "+fixture+"\nbootstrap_sha256 "+bootstrap+"\n";
        string[] pins=M.ParsePins(Bytes(text));Check(pins.Length==4&&pins[0]==run&&pins[1]==controller&&pins[2]==fixture&&pins[3]==bootstrap);
        string obs8=text.Replace("AIOS_GOVERNOR_W3B_STAGE_ONLY_V2","AIOS_GOVERNOR_W3B_OBS8_V1");
        string[] obs=M.ParseObs8Pins(Bytes(obs8));Check(obs.Length==4&&obs[0]==run&&obs[1]==controller&&obs[2]==fixture&&obs[3]==bootstrap);
        Reject(()=>M.ParsePins(Bytes(obs8)));Reject(()=>M.ParseObs8Pins(Bytes(text)));
        Reject(()=>M.ParseObs8Pins(Bytes(obs8.Replace("OBS8_V1","OBS8_V2"))));Reject(()=>M.ParseObs8Pins(Bytes(obs8+"extra\n")));
        Reject(()=>M.ParseObs8Pins(Bytes(obs8.Replace(run,new string('0',32)))));
        Reject(()=>M.ParsePins(null));Reject(()=>M.ParsePins(new byte[0]));Reject(()=>M.ParsePins(new byte[513]));
        foreach(string bad in new[]{text.Replace("V2","V1"),text+"extra\n",text.Replace("\n","\r\n"),text.Substring(0,text.Length-1),text.Replace(run,new string('0',32)),text.Replace(run,new string('A',32)),text.Replace(controller,new string('0',64)),text.Replace(fixture,new string('0',64)),text.Replace(bootstrap,new string('0',64)),text.Replace(bootstrap,new string('D',64)),text.Replace("bootstrap_sha256 "+bootstrap+"\n",""),text.Replace("bootstrap_sha256","fixture_sha256"),text.Replace("fixture_sha256","unknown_sha256"),text.Replace("fixture_sha256 "+fixture,"bootstrap_sha256 "+bootstrap).Replace("bootstrap_sha256 "+bootstrap+"\nbootstrap_sha256 "+bootstrap,"bootstrap_sha256 "+bootstrap+"\nfixture_sha256 "+fixture),text+"bootstrap_sha256 "+bootstrap+"\n"})Reject(()=>M.ParsePins(Bytes(bad)));
        byte[] nonAscii=Bytes(text);nonAscii[0]=255;Reject(()=>M.ParsePins(nonAscii));byte[] nul=Bytes(text);nul[0]=0;Reject(()=>M.ParsePins(nul));
        Check(M.IsProtectedLaunchAcl("O:BAD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;;0x1200a9;;;BU)"));
        foreach(string bad in new[]{null,"O:BAD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;;0x1f01ff;;;BU)","O:BAD:(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;;0x1200a9;;;BU)","O:SYD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;;0x1200a9;;;BU)","O:BAD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;;0x1200a9;;;AU)","O:BAD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(D;;0x1200a9;;;BU)","O:BAD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;ID;0x1200a9;;;BU)","O:BAD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;;0x1200a9;;;BU)(A;;1;;;AU)"})Check(!M.IsProtectedLaunchAcl(bad));
        return 0;
    }
}'''
        with tempfile.TemporaryDirectory(prefix="aios-w3b-manifest-v2-pure-") as temp:
            test = Path(temp) / "W3BV2Pure.cs"
            test.write_text(harness, encoding="utf-8")
            pure = Path(temp) / "pure.exe"
            built = subprocess.run([str(compiler), "/nologo", "/target:exe", "/platform:x64",
                                    "/warnaserror+", "/main:W3BV2Pure", f"/out:{pure}", str(test), str(source)],
                                   cwd=temp, capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            check = subprocess.run([str(pure)], cwd=temp, capture_output=True, text=True, timeout=5)
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)


if __name__ == "__main__":
    unittest.main()
