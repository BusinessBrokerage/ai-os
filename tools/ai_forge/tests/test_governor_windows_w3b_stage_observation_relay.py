"""Pure synthetic codec/gate composition; never native admission evidence."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name == "nt", "Windows Framework x64 compiler required")
class W3BStageObservationRelayTests(unittest.TestCase):
    def test_shared_vectors_full_pins_and_joint_freshness(self):
        compiler = (Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" /
                    "v4.0.30319" / "csc.exe")
        if not compiler.is_file():
            self.skipTest("Windows Framework x64 compiler unavailable")
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        sources = [str(fixtures / ("windows_service_" + name + ".cs")) for name in (
            "w3b_stage_observation_relay", "w3b_stage_observation_gate", "w3b_stage_frame_codec",
        )]
        vectors = json.loads((fixtures / "windows_service_w3b_stage_frame_vectors.json").read_text(encoding="utf-8"))
        frames = vectors["valid_ordered_frames"]
        contexts = {"after READY": 2, "after phase1 GET": 3, "after phase2 GET": 5,
                    "after phase2 GET and phase1 elapsed1200": 5, "after STOP": 19, "any state": 0}

        def tick(i):
            row = frames[i]
            if row["kind"] == "CHALLENGE":
                return 0
            if row["kind"] == "READY":
                return 1
            if row["kind"] in ("GET", "STOP"):
                return frames[i + 1]["receiver_request_ms"]
            return row["receiver_verified_ms"]

        def literal(value):
            return json.dumps(value, ensure_ascii=True)

        declarations = (
            'static string[] Frames=new[]{'+','.join(literal(row["frame"]) for row in frames)+'};\n'+
            'static long[] Ticks=new long[]{'+','.join(str(tick(i)) for i in range(len(frames)))+'};\n'+
            'static string[] Kinds=new[]{'+','.join(literal(row["kind"]) for row in frames)+'};\n'+
            'static string[] Bad=new[]{'+','.join(literal(row["frame"]) for row in vectors["reject_frames"])+'};\n'+
            'static int[] Prefixes=new[]{'+','.join(str(contexts[row["context"]]) for row in vectors["reject_frames"])+'};\n')
        harness = r'''using System;
using System.Text;
using G=FixtureW3BStageObservationGate;
using R=FixtureW3BStageObservationRelay;
class StageObservationRelayPure {
''' + declarations + r'''
    static readonly string run=new string('a',32),manifest=new string('b',64),sid="S-1-5-21-1-2-3-1001";
    static readonly G.Pin parent=new G.Pin(10,100,2,sid,new string('c',64),false),actor=new G.Pin(11,101,2,sid,new string('d',64),false),controller=new G.Pin(12,102,2,sid,new string('e',64),true);
    static readonly G.Binding binding=new G.Binding(run,manifest,parent,actor,controller);
    static void Check(bool yes){if(!yes)throw new Exception("synthetic stage relay assertion failed");}
    static void Reject(Action a){try{a();}catch(InvalidOperationException){return;}throw new Exception("accepted invalid synthetic observation relay");}
    static byte[] Raw(string s){return Encoding.UTF8.GetBytes(s);}
    static G.DirectRam Ram(long now){return new G.DirectRam(now,12000,1000,1000);}
    static void Current(R r,int phase,long tick){r.RequireCurrent((G.Phase)phase,tick,binding,Ram(tick));}
    static R Prefix(int count,bool verifyHigh=true,bool checkLive=true){
        var r=new R(binding);int phase=0;
        for(int i=0;i<count;i++){
            Check(Encoding.UTF8.GetString(r.Accept(Raw(Frames[i]),Ticks[i],binding))==Frames[i]);
            if(Kinds[i]=="GET")phase++;
            if(checkLive&&(Kinds[i]=="LIVE"||Kinds[i]=="FINAL"))Current(r,phase,Ticks[i]);
            if(i==17&&verifyHigh)r.AssertSyntheticHighFinalVerified(Ticks[i],binding,true);
            Check(r.ShapeComplete==(i==19&&checkLive));
        }return r;
    }
    static void Poison(R r,Action a){Reject(a);Check(r.Failed&&!r.ShapeComplete&&!r.AuthenticatedTransport&&!r.NativeEvidence&&!r.AuthorizesDispatch&&!r.InventoryVerified&&r.Decision=="HOLD");Reject(()=>r.Accept(Raw(Frames[0]),0,binding));}
    static void Main(){
        Reject(()=>new R(null));
        var r=Prefix(Frames.Length);Check(r.ShapeComplete&&!r.AuthorizesDispatch&&!r.NativeEvidence);
        // FINAL does not renew the earlier phase gate's accepted window.
        Current(r,8,12899);Poison(r,()=>Current(r,8,12900));
        r=Prefix(19);Poison(r,()=>r.Accept(Raw(Frames[19]),12900,binding));
        r=Prefix(19);r.Accept(Raw(Frames[19]),Ticks[19],binding);Check(!r.ShapeComplete);Current(r,8,Ticks[19]);Check(r.ShapeComplete);
        r=Prefix(19);r.Accept(Raw(Frames[19]),Ticks[19],binding);Check(!r.ShapeComplete);Poison(r,()=>Current(r,8,12900));
        for(int i=0;i<Bad.Length;i++){int n=Prefixes[i];r=Prefix(n);Poison(r,()=>r.Accept(Raw(Bad[i]),Ticks[n],binding));}
        r=Prefix(3);Poison(r,()=>r.Accept(Raw(Frames[3]),5900,binding));
        r=Prefix(4);Current(r,1,5899);Poison(r,()=>Current(r,1,5900));
        r=Prefix(4);Poison(r,()=>r.Accept(Raw(Frames[4]),5900,binding));
        r=Prefix(4,false,false);Poison(r,()=>r.Accept(Raw(Frames[4]),Ticks[4],binding));
        r=Prefix(18,false);Poison(r,()=>r.Accept(Raw(Frames[18]),Ticks[18],binding));
        r=Prefix(18,false);Poison(r,()=>r.AssertSyntheticHighFinalVerified(Ticks[17],binding,false));
        r=Prefix(18);Poison(r,()=>r.Accept(Raw(Frames[18]),12900,binding));
        r=Prefix(3);Poison(r,()=>Current(r,1,1000));
        r=Prefix(4);Poison(r,()=>Current(r,2,1100));
        r=Prefix(4);Poison(r,()=>r.RequireCurrent(G.Phase.RecoveryRoot,1100,binding,new G.DirectRam(1099,12000,1000,1000)));
        r=Prefix(4);Poison(r,()=>r.RequireCurrent(G.Phase.RecoveryRoot,1100,binding,new G.DirectRam(1100,12733,1000,1000)));
        // Same wire PID/birth is insufficient: use independent full pins.
        foreach(var changed in new[]{null,new G.Binding(run,manifest,parent,new G.Pin(11,101,2,sid,new string('f',64),false),controller),new G.Binding(run,manifest,parent,new G.Pin(11,101,3,sid,actor.ImageSha256,false),controller),new G.Binding(run,manifest,parent,new G.Pin(11,101,2,"S-1-5-21-1-2-3-1002",actor.ImageSha256,false),controller),new G.Binding(run,manifest,parent,actor,new G.Pin(12,102,2,sid,controller.ImageSha256,false))}){
            r=Prefix(3);Poison(r,()=>r.Accept(Raw(Frames[3]),1100,changed));
            r=Prefix(4);Poison(r,()=>r.RequireCurrent(G.Phase.RecoveryRoot,1100,changed,Ram(1100)));
        }
        r=new R(binding);Poison(r,()=>r.Accept(Raw(Frames[0]),-1,binding));
        r=new R(binding);Poison(r,()=>r.RejectNativeActivation());
        r=Prefix(4);r.RejectTransport();Poison(r,()=>Current(r,1,1100));
        r=Prefix(4);Poison(r,()=>r.Accept(Raw(Frames[3]),1200,binding));
    }
}'''
        with tempfile.TemporaryDirectory(prefix="aios-w3b-stage-relay-pure-") as temp:
            source = Path(temp) / "StageObservationRelayPure.cs"
            source.write_text(harness, encoding="utf-8")
            pure = Path(temp) / "pure.exe"
            built = subprocess.run([str(compiler), "/nologo", "/target:exe", "/platform:x64",
                                    "/warnaserror+", f"/out:{pure}", str(source), *sources], cwd=temp,
                                   capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            check = subprocess.run([str(pure)], cwd=temp, capture_output=True, text=True, timeout=5)
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)


if __name__ == "__main__":
    unittest.main()
