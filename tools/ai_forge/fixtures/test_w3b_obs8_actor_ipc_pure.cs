// Pure helpers only. Never invoke Exchange, native APIs or actual actor/watchdog.
using System;
using System.Text;
using I=FixtureW3BObs8ActorIpcDraft;
using G=FixtureW3BStageObservationGate;

internal static class W3BObs8ActorIpcPure {
    static void Check(bool yes){if(!yes)throw new Exception("OBS8 IPC pure assertion failed");}
    static void Reject(Action a){try{a();}catch(InvalidOperationException){return;}throw new Exception("invalid OBS8 shape accepted");}
    static byte[] Raw(string s){return Encoding.UTF8.GetBytes(s);}
    static int Main(){
        string run=new string('a',32),manifest=new string('b',64),sid="S-1-5-21-1-2-3-1001",nonce=(100).ToString("x64");
        var binding=new G.Binding(run,manifest,new G.Pin(10,100,2,sid,new string('c',64),false),new G.Pin(11,101,2,sid,new string('d',64),false),new G.Pin(12,102,2,sid,new string('e',64),true));
        string suffix=" "+run+" "+manifest+" 10 100 11 101 12 102 "+nonce+"\n",challenge="STAGE-SAMPLE-CHALLENGE"+suffix;
        Check(I.ParseChallenge(Raw(challenge),binding)==nonce&&Encoding.ASCII.GetString(I.Ready(binding,nonce))=="STAGE-SAMPLE-READY"+suffix);
        foreach(string bad in new[]{challenge.Replace("STAGE-SAMPLE-CHALLENGE","SAMPLE-CHALLENGE"), challenge.Replace(" 10 "," 010 "),challenge.Replace(" 102 "," 103 "),challenge.Replace(nonce,new string('0',64)),challenge.Replace(" 10 ","  10 "),challenge.Replace("\n","\r\n"),challenge.Replace("\n"," extra\n"),challenge.Replace("\n",new string('x',512)+"\n"),challenge+challenge,challenge.TrimEnd('\n'),challenge.Replace("STAGE","STAG\u00c9")})Reject(()=>I.ParseChallenge(Raw(bad),binding));
        Reject(()=>I.ParseChallenge(null,binding));Reject(()=>I.ParseChallenge(Raw(challenge),null));Reject(()=>I.Ready(binding,new string('0',64)));
        Reject(()=>I.ParseChallenge(Raw(challenge),new G.Binding(new string('f',32),manifest,binding.Parent,binding.Actor,binding.Controller)));
        Reject(()=>I.ParseChallenge(Raw(challenge),new G.Binding(run,manifest,binding.Parent,binding.Actor,new G.Pin(12,102,2,sid,new string('e',64),false))));
        Check(I.ProjectElapsed(1,3,false)==333&&I.ProjectElapsed(1,3,true)==334&&I.ProjectElapsed(3,3,true)==1000&&I.ProjectElapsed(0,3,true)==0);
        Reject(()=>I.ProjectElapsed(-1,3,false));Reject(()=>I.ProjectElapsed(1,0,false));Reject(()=>I.ProjectElapsed(1,Int64.MaxValue,true));Reject(()=>I.ProjectElapsed(Int64.MaxValue,1,true));
        var window=new I.Window(1000,100);Check(window.Remaining(1000)==4900&&window.Remaining(5899)==1);Reject(()=>window.Remaining(5900));Reject(()=>window.Remaining(999));
        Reject(()=>new I.Window(0,5000));Reject(()=>new I.Window(-1,0));Reject(()=>new I.Window(0,-1));
        Check(I.ClassifyFinalClose(false,0,109)==1&&I.ClassifyFinalClose(false,0,232)==0);
        Reject(()=>I.ClassifyFinalClose(true,0,0));Reject(()=>I.ClassifyFinalClose(true,1,0));Reject(()=>I.ClassifyFinalClose(false,1,109));Reject(()=>I.ClassifyFinalClose(false,0,234));Reject(()=>I.ClassifyFinalClose(false,0,233));
        Check(I.ClassifyRead(true,512,0)==1&&I.ClassifyRead(true,2,0)==1&&I.ClassifyRead(false,0,232)==0);
        Reject(()=>I.ClassifyRead(false,512,234));Reject(()=>I.ClassifyRead(false,0,234));Reject(()=>I.ClassifyRead(false,1,232));Reject(()=>I.ClassifyRead(true,513,0));Reject(()=>I.ClassifyRead(true,1,0));Reject(()=>I.ClassifyRead(false,0,109));
        return 0;
    }
}
