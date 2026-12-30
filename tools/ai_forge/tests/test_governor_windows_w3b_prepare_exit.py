"""Pure W3-B prepare-only retained exit observation, never a native fixture."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name == "nt", "Windows Framework compiler required")
class W3BPrepareOnlyExitTests(unittest.TestCase):
    def test_exact_pinned_hold_exit_and_single_attempt(self):
        compiler = (Path(os.environ["SystemRoot"]) / "Microsoft.NET" /
                    "Framework64" / "v4.0.30319" / "csc.exe")
        if not compiler.is_file():
            self.skipTest("Windows Framework x64 compiler unavailable")
        source = (Path(__file__).resolve().parents[1] / "fixtures" /
                  "windows_service_w3b_prepare_exit.cs")
        harness = r'''
using System;
using E=FixtureW3BPrepareOnlyExit;
internal static class PureExit {
    sealed class Fake:E.Observation{
        internal E.ProcessFacts[] Facts={new E.ProcessFacts(123,456,0),new E.ProcessFacts(123,456,789),new E.ProcessFacts(123,456,789)};
        internal uint FirstWait=0,FinalWait=0,Code=46;
        internal int Reads,Waits,Codes;
        internal bool ThrowRead,ThrowWait,ThrowCode;
        public E.ProcessFacts ReadFacts(){if(ThrowRead)throw new InvalidOperationException("query failed");return Facts[Reads++];}
        public uint Wait(uint ms){
            if(ThrowWait)throw new InvalidOperationException("wait failed");
            Check(ms==(Waits==0?30000u:0u));return Waits++==0?FirstWait:FinalWait;
        }
        public uint ReadExitCode(){if(ThrowCode)throw new InvalidOperationException("exit query failed");Codes++;return Code;}
    }
    static void Check(bool x){if(!x)throw new Exception("W3B exit regression");}
    static void Reject(Action f){try{f();}catch(InvalidOperationException){return;}throw new Exception("unexpected native exit accepted");}
    static void Bad(Action<Fake> mutate){
        var f=new Fake();mutate(f);var r=new E(123,456);Reject(()=>r.ObserveOnce(f));
        // Failed attempt consumes the observer, with no second query/wait.
        int reads=f.Reads,waits=f.Waits,codes=f.Codes;Reject(()=>r.ObserveOnce(f));
        Check(reads==f.Reads&&waits==f.Waits&&codes==f.Codes);
    }
    static int Main(){
        var f=new Fake();var obs=new E(123,456);var r=obs.ObserveOnce(f);
        Check(r.Pid==123&&r.Birth==456&&r.Exit==789&&r.ExitCode==46&&
            r.Decision=="HOLD"&&!r.AuthorizesDispatch&&!r.ConsentVerified&&!r.CleanupVerified&&!r.ChildVerified&&!r.NativeEvidence);
        Check(f.Reads==3&&f.Waits==2&&f.Codes==1);Reject(()=>obs.ObserveOnce(f));
        // Shim may already have exited after consent but before the wait.
        f=new Fake();f.Facts[0]=new E.ProcessFacts(123,456,789);Check(new E(123,456).ObserveOnce(f).Exit==789);
        Reject(()=>new E(0,456));Reject(()=>new E(123,0));
        Bad(x=>x.Facts[0]=null);Bad(x=>x.Facts[0]=new E.ProcessFacts(124,456,0));
        Bad(x=>x.Facts[0]=new E.ProcessFacts(123,455,0));Bad(x=>x.Facts[0]=new E.ProcessFacts(123,456,455));
        foreach(uint status in new uint[]{258,128,UInt32.MaxValue}){uint q=status;Bad(x=>x.FirstWait=q);Bad(x=>x.FinalWait=q);}
        Bad(x=>x.Facts[1]=null);Bad(x=>x.Facts[1]=new E.ProcessFacts(124,456,789));
        Bad(x=>x.Facts[1]=new E.ProcessFacts(123,457,789));Bad(x=>x.Facts[1]=new E.ProcessFacts(123,456,0));
        Bad(x=>x.Facts[0]=new E.ProcessFacts(123,456,788));Bad(x=>x.Facts[2]=new E.ProcessFacts(123,456,788));
        Bad(x=>x.Facts[2]=new E.ProcessFacts(124,456,789));Bad(x=>x.Facts[2]=new E.ProcessFacts(123,455,789));
        foreach(uint code in new uint[]{0,2,47,259,UInt32.MaxValue}){uint q=code;Bad(x=>x.Code=q);}
        Bad(x=>x.ThrowRead=true);Bad(x=>x.ThrowWait=true);Bad(x=>x.ThrowCode=true);
        // Actual wrapper rejects null before any P/Invoke and latches.
        obs=new E(123,456);Reject(()=>obs.ObserveRetainedOnce(null));Reject(()=>obs.ObserveOnce(new Fake()));
        obs=new E(123,456);Reject(()=>obs.ObserveOnce(null));Reject(()=>obs.ObserveOnce(new Fake()));
        return 0;
    }
}'''
        with tempfile.TemporaryDirectory(prefix="aios-w3b-exit-pure-") as directory:
            test = Path(directory) / "PureExit.cs"
            test.write_text(harness, encoding="utf-8")
            exe = Path(directory) / "pure.exe"
            built = subprocess.run(
                [str(compiler), "/nologo", "/target:exe", "/platform:x64",
                 "/warnaserror+", "/main:PureExit", f"/out:{exe}", str(test), str(source)],
                cwd=directory, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            # Fake observation or null wrapper only, no valid native handle.
            checked = subprocess.run([str(exe)], cwd=directory, capture_output=True,
                                     text=True, timeout=5)
            self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)


if __name__ == "__main__":
    unittest.main()
