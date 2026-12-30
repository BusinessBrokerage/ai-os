"""Synthetic W3-B stage observation gate; no native/transport/dispatch evidence."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name == "nt", "Windows Framework x64 compiler required")
class W3BStageObservationGateTests(unittest.TestCase):
    def test_pure_fixed_phase_freshness_and_failure_latch(self):
        compiler = (Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" /
                    "v4.0.30319" / "csc.exe")
        if not compiler.is_file():
            self.skipTest("Windows Framework x64 compiler unavailable")
        source = (Path(__file__).resolve().parents[1] / "fixtures" /
                  "windows_service_w3b_stage_observation_gate.cs")
        harness = r'''using System;
using G=FixtureW3BStageObservationGate;
class W3BStageObservationPure {
    static readonly string run=new string('a',32),manifest=new string('b',64),sid="S-1-5-21-1-2-3-1001";
    static readonly G.Pin parent=new G.Pin(10,100,2,sid,new string('c',64),false),actor=new G.Pin(11,101,2,sid,new string('d',64),false),controller=new G.Pin(12,102,2,sid,new string('e',64),true);
    static readonly G.Binding binding=new G.Binding(run,manifest,parent,actor,controller);
    static string Nonce(int n){return n.ToString("x64");}
    static void Check(bool yes){if(!yes)throw new Exception("synthetic stage gate check failed");}
    static void Reject(Action a){try{a();}catch(InvalidOperationException){return;}throw new Exception("accepted invalid synthetic observation");}
    static G.Receipt Sample(G.Phase phase=G.Phase.RecoveryRoot,string nonce=null,G.Binding bound=null,int sequence=1,long cutoff=100,long started=100,long elapsed=200,long age=100,ulong ram=12000,ulong vram=1000,ulong available=1000,ulong commit=1000,bool fail=false,bool dispatch=false,bool inventory=false){
        return new G.Receipt(bound??binding,phase,nonce??Nonce(1),sequence,cutoff,started,elapsed,age,ram,vram,available,commit,fail,dispatch,inventory);
    }
    static G.DirectRam Ram(long now,ulong used=12000,ulong available=1000,ulong commit=1000){return new G.DirectRam(now,used,available,commit);}
    static G Start(){var g=new G(binding);g.BeginPhase(G.Phase.RecoveryRoot,Nonce(1),1000);return g;}
    static G Accepted(){var g=Start();g.AcceptPhase(Sample(),1100);return g;}
    static G Checked(){var g=Accepted();g.RequireCurrent(G.Phase.RecoveryRoot,1100,Ram(1100));return g;}
    static void Poison(G g,Action call){Reject(call);Check(g.Failed&&!g.ShapeComplete&&!g.AuthorizesDispatch&&!g.InventoryVerified&&!g.NativeEvidence&&!g.AuthenticatedTransport&&g.Decision=="HOLD");Reject(()=>g.BeginPhase(G.Phase.RecoveryRoot,Nonce(1),1000));}
    static void Main(){
        Reject(()=>new G(null));Reject(()=>new G(new G.Binding(run,manifest,parent,parent,controller)));Reject(()=>new G(new G.Binding(run,manifest,parent,actor,new G.Pin(12,102,2,sid,controller.ImageSha256,false))));
        Reject(()=>new G(new G.Binding(run,manifest,parent,new G.Pin(11,101,3,sid,actor.ImageSha256,false),controller)));Reject(()=>new G(new G.Binding(run,manifest,parent,new G.Pin(11,101,2,"S-1-5-21-01-2-3-1001",actor.ImageSha256,false),controller)));
        var all=new G(binding);Check(!all.ShapeComplete&&!all.AuthenticatedTransport&&!all.NativeEvidence);
        for(int i=1;i<=8;i++){var phase=(G.Phase)i;long now=i*1000;all.BeginPhase(phase,Nonce(i),now);all.AcceptPhase(Sample(phase,Nonce(i),sequence:i,cutoff:i*100,started:i*100,elapsed:i*100+100),now+100);all.RequireCurrent(phase,now+101,Ram(now+101));Check(all.ShapeComplete==(i==8));}
        Check(!all.AuthorizesDispatch&&!all.InventoryVerified&&!all.NativeEvidence&&!all.AuthenticatedTransport&&all.Decision=="HOLD");
        var wrong=new G(binding);Poison(wrong,()=>wrong.BeginPhase(G.Phase.AccountCreate,Nonce(2),1000));
        wrong=Start();Poison(wrong,()=>wrong.BeginPhase(G.Phase.AccountCreate,Nonce(2),1100));
        wrong=Accepted();Poison(wrong,()=>wrong.BeginPhase(G.Phase.AccountCreate,Nonce(2),1100));
        foreach(var bad in new[]{null,Sample(nonce:Nonce(2)),Sample(phase:G.Phase.AccountCreate),Sample(bound:new G.Binding(run,new string('f',64),parent,actor,controller)),Sample(bound:new G.Binding(run,manifest,parent,new G.Pin(13,101,2,sid,actor.ImageSha256,false),controller)),Sample(sequence:0),Sample(sequence:242),Sample(cutoff:-1),Sample(cutoff:101),Sample(elapsed:99),Sample(elapsed:240000),Sample(age:101),Sample(elapsed:5100,age:5000),Sample(ram:12733),Sample(vram:4801),Sample(available:767),Sample(commit:767),Sample(fail:true),Sample(dispatch:true),Sample(inventory:true)}){var g=Start();Poison(g,()=>g.AcceptPhase(bad,1100));}
        wrong=Start();Poison(wrong,()=>wrong.AcceptPhase(Sample(),999));wrong=Start();Poison(wrong,()=>wrong.AcceptPhase(Sample(),5900)); // age100 + transfer4900 ==5000
        wrong=Accepted();Poison(wrong,()=>wrong.AcceptPhase(Sample(),1101));
        var cached=Checked();cached.RequireCurrent(G.Phase.RecoveryRoot,5899,Ram(5899));Poison(cached,()=>cached.RequireCurrent(G.Phase.RecoveryRoot,5900,Ram(5900))); // expiry is not renewed
        wrong=Accepted();Poison(wrong,()=>wrong.RequireCurrent(G.Phase.AccountCreate,1100,Ram(1100)));
        wrong=Accepted();Poison(wrong,()=>wrong.RequireCurrent(G.Phase.RecoveryRoot,1099,Ram(1099)));
        foreach(var bad in new[]{null,Ram(1099),Ram(1100,used:12733),Ram(1100,available:767),Ram(1100,commit:767)}){var g=Accepted();Poison(g,()=>g.RequireCurrent(G.Phase.RecoveryRoot,1100,bad));}
        wrong=Checked();Poison(wrong,()=>wrong.BeginPhase(G.Phase.AccountCreate,Nonce(1),1200));
        foreach(var bad in new[]{Sample(G.Phase.AccountCreate,Nonce(2),sequence:1,cutoff:200,started:200,elapsed:300),Sample(G.Phase.AccountCreate,Nonce(2),sequence:2,cutoff:99,started:200,elapsed:300),Sample(G.Phase.AccountCreate,Nonce(2),sequence:2,cutoff:150,started:175,elapsed:275),Sample(G.Phase.AccountCreate,Nonce(2),sequence:2,cutoff:100,started:100,elapsed:200),Sample(G.Phase.AccountCreate,Nonce(2),sequence:2,cutoff:200,started:200,elapsed:300,ram:11999),Sample(G.Phase.AccountCreate,Nonce(2),sequence:2,cutoff:200,started:200,elapsed:300,vram:999),Sample(G.Phase.AccountCreate,Nonce(2),sequence:2,cutoff:200,started:200,elapsed:300,available:1001),Sample(G.Phase.AccountCreate,Nonce(2),sequence:2,cutoff:200,started:200,elapsed:300,commit:1001)}){var g=Checked();g.BeginPhase(G.Phase.AccountCreate,Nonce(2),1200);Poison(g,()=>g.AcceptPhase(bad,1300));}
        wrong=Checked();wrong.RejectTransport();Poison(wrong,()=>wrong.RequireCurrent(G.Phase.RecoveryRoot,1101,Ram(1101)));
        wrong=Accepted();wrong.RejectTransport();Poison(wrong,()=>wrong.RequireCurrent(G.Phase.RecoveryRoot,1100,Ram(1100)));
    }
}'''
        with tempfile.TemporaryDirectory(prefix="aios-w3b-stage-observation-pure-") as temp:
            test = Path(temp) / "W3BStageObservationPure.cs"
            test.write_text(harness, encoding="utf-8")
            pure = Path(temp) / "pure.exe"
            built = subprocess.run([str(compiler), "/nologo", "/target:exe", "/platform:x64",
                                    "/warnaserror+", f"/out:{pure}", str(test), str(source)],
                                   cwd=temp, capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            check = subprocess.run([str(pure)], cwd=temp, capture_output=True, text=True, timeout=5)
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)


if __name__ == "__main__":
    unittest.main()
