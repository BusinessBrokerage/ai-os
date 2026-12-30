"""Pure C# stage-frame conformance; source-only draft, never native IPC."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1] / "fixtures"


def literal(value):
    # JSON string quoting is valid for these bounded ASCII/Unicode C# literals.
    return json.dumps(value, ensure_ascii=True)


@unittest.skipUnless(os.name == "nt", "Windows Framework x64 compiler required")
class StageFrameCSharpConformance(unittest.TestCase):
    def test_shared_vectors_and_timing(self):
        compiler = (Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" /
                    "v4.0.30319" / "csc.exe")
        if not compiler.is_file():
            self.skipTest("Windows Framework x64 compiler unavailable")
        vectors = json.loads((ROOT / "windows_service_w3b_stage_frame_vectors.json").read_text(encoding="utf-8"))
        frames = vectors["valid_ordered_frames"]
        binding = frames[0]["frame"].split()[1:9]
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
        declarations = (
            'static string[] Binding=new[]{'+','.join(map(literal,binding))+'};\n'+
            'static string[] Frames=new[]{'+','.join(literal(row["frame"]) for row in frames)+'};\n'+
            'static ulong[] Ticks=new ulong[]{'+','.join(str(tick(i)) for i in range(len(frames)))+'};\n'+
            'static string[] Kinds=new[]{'+','.join(literal(row["kind"]) for row in frames)+'};\n'+
            'static string[] Bad=new[]{'+','.join(literal(row["frame"]) for row in vectors["reject_frames"])+'};\n'+
            'static int[] Prefixes=new[]{'+','.join(str(contexts[row["context"]]) for row in vectors["reject_frames"])+'};\n')
        harness = r'''using System;
using System.Text;
class StageFrameConformancePure {
''' + declarations + r'''
    static void Check(bool yes){if(!yes)throw new Exception("pure C# stage conformance failure");}
    static void Reject(Action a){try{a();}catch(InvalidOperationException){return;}throw new Exception("accepted invalid stage frame");}
    static byte[] Raw(string s){return Encoding.UTF8.GetBytes(s);}
    static bool Eq(byte[] a,byte[] b){if(a.Length!=b.Length)return false;for(int i=0;i<a.Length;i++)if(a[i]!=b[i])return false;return true;}
    static void Current(StageFrameCodecV2 s,ulong tick){s.RequireCurrent(tick,tick,12000,1000,1000);}
    static StageFrameCodecV2 Prefix(int count,bool verifyHigh=true,bool checkLive=true){
        var s=new StageFrameCodecV2(Binding);
        for(int i=0;i<count;i++){
            byte[] raw=Raw(Frames[i]);Check(Eq(s.Accept(raw,Ticks[i]),raw));
            if(checkLive&&(Kinds[i]=="LIVE"||Kinds[i]=="FINAL"))Current(s,Ticks[i]);
            if(i==17&&verifyHigh)s.AssertSyntheticHighFinalVerified(Ticks[i],true);
        }return s;
    }
    static void Poison(StageFrameCodecV2 s,Action a){Reject(a);Check(s.Failed&&!s.ShapeComplete&&!s.AuthenticatedTransport&&!s.NativeEvidence&&!s.AuthorizesDispatch&&!s.CompleteInventory&&s.Decision=="HOLD");Reject(()=>s.Accept(Raw(Frames[0]),0));}
    static int Main(){
        var s=Prefix(Frames.Length);Check(s.ShapeComplete&&!s.AuthenticatedTransport&&!s.NativeEvidence&&!s.AuthorizesDispatch&&!s.CompleteInventory);Poison(s,()=>s.Accept(Raw(Frames[19]),9200));
        for(int i=0;i<Bad.Length;i++){int n=Prefixes[i];s=Prefix(n);Poison(s,()=>s.Accept(Raw(Bad[i]),Ticks[n]));}
        s=Prefix(3);Poison(s,()=>s.Accept(Raw(Frames[3]),5900));
        s=Prefix(4);Current(s,5899);Poison(s,()=>Current(s,5900));
        s=Prefix(4);Poison(s,()=>s.Accept(Raw(Frames[4]),5900));
        s=Prefix(4,false,false);Poison(s,()=>s.Accept(Raw(Frames[4]),Ticks[4]));
        s=Prefix(18,false);Poison(s,()=>s.Accept(Raw(Frames[18]),Ticks[18]));
        s=Prefix(18,false);Poison(s,()=>s.AssertSyntheticHighFinalVerified(Ticks[17],false));
        s=Prefix(4);Poison(s,()=>s.RequireCurrent(1100,1099,12000,1000,1000));
        s=Prefix(4);Poison(s,()=>s.RequireCurrent(1100,1100,12733,1000,1000));
        s=Prefix(4);Poison(s,()=>Current(s,1099));
        s=Prefix(4);string[] fields=Frames[4].TrimEnd('\n').Split(' ');fields[11]=Frames[2].TrimEnd('\n').Split(' ')[11];Poison(s,()=>s.Accept(Raw(String.Join(" ",fields)+"\n"),Ticks[4]));
        // Defensive clone: caller mutation cannot change independently pinned binding.
        string[] changed=(string[])Binding.Clone();s=new StageFrameCodecV2(changed);changed[0]=new string('f',32);Check(Eq(s.Accept(Raw(Frames[0]),0),Raw(Frames[0])));
        foreach(string bad in new[]{"4294967296","0","01","+1"}){changed=(string[])Binding.Clone();changed[2]=bad;Reject(()=>new StageFrameCodecV2(changed));}
        changed=(string[])Binding.Clone();changed[3]="18446744073709551616";Reject(()=>new StageFrameCodecV2(changed));
        return 0;
    }
}'''
        with tempfile.TemporaryDirectory(prefix="aios-w3b-stage-frame-csharp-pure-") as temp:
            source = Path(temp) / "StageFrameCodecV2.cs"
            source.write_bytes((ROOT / "windows_service_w3b_stage_frame_codec.cs").read_bytes())
            test = Path(temp) / "StageFrameConformancePure.cs"
            test.write_text(harness, encoding="utf-8")
            exe = Path(temp) / "pure.exe"
            built = subprocess.run([str(compiler), "/nologo", "/target:exe", "/platform:x64",
                                    "/warnaserror+", "/main:StageFrameConformancePure", f"/out:{exe}",
                                    str(source), str(test)], cwd=temp, capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            result = subprocess.run([str(exe)], cwd=temp, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
