using System;
using P=FixtureW3BParentConsent;
using I=NormalSamplingActorIpcDraft;
class NormalSamplingActorIpcPure {
    static void Check(bool yes){if(!yes)throw new Exception("pure IPC frame failure");}
    static void Reject(Action a){try{a();}catch(InvalidOperationException){return;}throw new Exception("accepted invalid IPC frame");}
    static int Main(){
        string run=new string('a',32),manifest=new string('b',64),nonce=new string('c',64),sid="S-1-5-21-1-2-3-1001";
        var parent=new P.Pin(11,101,2,sid,"C:\\Program Files\\startup-bootstrap.exe",false);
        var actor=new P.Pin(12,102,2,sid,"C:\\Program Files\\stage-control.exe",false);
        string suffix=" "+run+" "+manifest+" 11 101 12 102 "+nonce;
        string challenge="SAMPLE-CHALLENGE"+suffix+"\n";Check(I.ParseChallenge(challenge,run,manifest,parent,actor)==suffix);
        foreach(string bad in new[]{null,"",challenge+"extra",challenge.Replace("\n","\r\n"),challenge.Replace(run,new string('d',32)),challenge.Replace(manifest,new string('d',64)),challenge.Replace(" 11 101 "," 11 102 "),challenge.Replace(" 12 102 "," 12 103 "),challenge.Replace(nonce,new string('0',64)),challenge.Replace(nonce,new string('C',64)),challenge.Replace("CHALLENGE","READY")})Reject(()=>I.ParseChallenge(bad,run,manifest,parent,actor));
        Reject(()=>I.ParseChallenge(challenge,run,manifest,parent,new P.Pin(12,102,3,sid,actor.Image,false)));Reject(()=>I.ParseChallenge(challenge,run,manifest,parent,new P.Pin(12,102,2,sid,actor.Image,true)));
        string pre="SAMPLE-GET"+suffix+" PRE 1 0\n",post="SAMPLE-GET"+suffix+" POST-UAC 2 2\n",shim="SAMPLE-GET"+suffix+" POST-SHIM 3 3\n";
        I.RequireGet(pre,suffix,1,0);I.RequireGet(post,suffix,2,2);I.RequireGet(shim,suffix,3,3);I.RequireStop("SAMPLE-STOP"+suffix+" 4\n",suffix);
        Reject(()=>I.RequireGet(pre,suffix,2,2));Reject(()=>I.RequireGet(post,suffix,2,3));Reject(()=>I.RequireGet(pre,suffix.Replace(nonce,new string('d',64)),1,0));Reject(()=>I.RequireGet(post.Replace("POST-UAC","PRE"),suffix,2,2));Reject(()=>I.RequireGet(shim+"x",suffix,3,3));Reject(()=>I.RequireStop("SAMPLE-STOP"+suffix+" 3\n",suffix));
        var live=new NormalSamplingLiveSnapshot(4,4000,4100,100,12000,1000,1000,1000,false);
        Check(I.Live(suffix,3,live,3,3000,20)=="SAMPLE-LIVE"+suffix+" POST-SHIM 3 4 4000 4100 100 12000 1000 1000 1000 HOLD 0 0\n");
        Reject(()=>I.Live(suffix,3,live,4,4000,0));Reject(()=>I.Live(suffix,3,live,3,3000,4900));
        var final=new NormalSamplingWatchdog.Report(true,true,null,5,12100,1100,900,900,5000,100);
        Check(I.Final(suffix,final,live,20)=="SAMPLE-FINAL"+suffix+" 4 5 5 5000 100 12100 1100 900 900 1 1 0 HOLD 0 0\n");
        Reject(()=>I.Final(suffix,final,live,4900));Reject(()=>I.Final(suffix,new NormalSamplingWatchdog.Report(true,true,null,3,12100,1100,900,900,5000,100),live,20));
        Reject(()=>I.Final(suffix,new NormalSamplingWatchdog.Report(true,true,null,5,11900,1100,900,900,5000,100),live,20));Reject(()=>I.Final(suffix,new NormalSamplingWatchdog.Report(true,false,null,5,12100,1100,900,900,5000,100),live,20));Reject(()=>I.Final(suffix,new NormalSamplingWatchdog.Report(false,true,"failed",5,12100,1100,900,900,5000,100),live,20));
        Check(I.FinalCloseRead(false,0,109)==1&&I.FinalCloseRead(false,0,232)==0);
        Reject(()=>I.FinalCloseRead(true,1,0));Reject(()=>I.FinalCloseRead(true,0,0));Reject(()=>I.FinalCloseRead(false,1,109));Reject(()=>I.FinalCloseRead(false,0,233));Reject(()=>I.FinalCloseRead(false,0,234));
        return 0;
    }
}
