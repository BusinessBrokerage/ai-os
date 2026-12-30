"""Pure W3-B native-parent protocol parser checks (no pipe/native invocation)."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name == "nt", "Windows Framework x64 compiler required")
class W3BParentConsentTests(unittest.TestCase):
    def test_pure_exact_parent_consent_and_child_offer(self):
        compiler = (Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" /
                    "v4.0.30319" / "csc.exe")
        if not compiler.is_file():
            self.skipTest("Windows Framework x64 compiler unavailable")
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        source = [str(fixtures / ("windows_service_" + name + ".cs")) for name in (
            "w3b_native_parent_consent", "elevated_telemetry", "token_groups", "host_guard", "host_watchdog",
        )]
        harness = r'''using System;
using P=FixtureW3BParentConsent;
using C=FixtureW3BParentConsent.NativeStartupParentConsent;
class W3BParentPure {
    static void Check(bool yes){if(!yes)throw new Exception("pure protocol check failed");}
    static void Reject(Action a){try{a();}catch(InvalidOperationException){return;}throw new Exception("accepted invalid protocol");}
    static void BadOffer(string text,string suffix){Reject(()=>{ulong p,b;C.ParseChildOffer(text,suffix,out p,out b);});}
    static int Main(){
        string run=new string('a',32),manifest=new string('b',64),nonce=new string('c',64),hash=new string('d',64),sid="S-1-5-21-1-2-3-1001";
        var parent=new P.Pin(11,101,2,sid,"C:\\Program Files\\stage-control.exe",false);
        var shim=new P.Pin(12,102,2,sid,"C:\\Program Files\\startup-bootstrap.exe",true);
        string suffix=" "+run+" "+manifest+" 12 102 11 101 "+nonce;
        string challenge="W3B-STARTUP-CHALLENGE"+suffix+"\n";
        Check(C.ParseChallenge(challenge,run,manifest,shim,parent)==suffix);
        foreach(string bad in new[]{null,"",challenge+"extra",challenge.Replace("\n","\r\n"),challenge.Replace(run,new string('e',32)),challenge.Replace(manifest,new string('e',64)),challenge.Replace(" 12 102 "," 12 103 "),challenge.Replace(" 11 101 "," 10 101 "),challenge.Replace(nonce,new string('0',64)),challenge.Replace(nonce,new string('C',64)),challenge.Replace(nonce,"short"),challenge.Replace("CHALLENGE","CONSENT")})
            Reject(()=>C.ParseChallenge(bad,run,manifest,shim,parent));
        Reject(()=>C.ParseChallenge(challenge,run,manifest,parent,shim));
        Reject(()=>C.ParseChallenge(challenge,run,manifest,shim,new P.Pin(11,101,3,sid,parent.Image,false)));
        Reject(()=>C.ParseChallenge(challenge,run,manifest,shim,new P.Pin(11,101,2,sid+"2",parent.Image,false)));
        string offer="W3B-STARTUP-CHILD"+suffix+" 13 103 "+hash+"\n";ulong pid,birth;
        Check(C.ParseChildOffer(offer,suffix,out pid,out birth)==hash&&pid==13&&birth==103);
        foreach(string bad in new[]{null,"",offer+"extra",offer.Replace("\n","\r\n"),offer.Replace(" 13 103 "," 013 103 "),offer.Replace(" 13 103 "," 4294967296 103 "),offer.Replace(" 13 103 "," 13 0 "),offer.Replace(" 13 103 "," 13 18446744073709551616 "),offer.Replace(hash,new string('0',64)),offer.Replace(hash,new string('D',64)),offer.Replace(" 13 103 "," 13  103 "),offer.Replace("CHILD","CHILD-ACK")})BadOffer(bad,suffix);
        BadOffer(offer,suffix.Replace(nonce,new string('e',64)));BadOffer(offer,null);
        return 0;
    }
}'''
        with tempfile.TemporaryDirectory(prefix="aios-w3b-parent-consent-pure-") as temp:
            test = Path(temp) / "W3BParentPure.cs"
            test.write_text(harness, encoding="utf-8")
            pure = Path(temp) / "pure.exe"
            built = subprocess.run([str(compiler), "/nologo", "/target:exe", "/platform:x64",
                                    "/warnaserror+", "/main:W3BParentPure", f"/out:{pure}", str(test), *source],
                                   cwd=temp, capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            check = subprocess.run([str(pure)], cwd=temp, capture_output=True, text=True, timeout=5)
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)


if __name__ == "__main__":
    unittest.main()
