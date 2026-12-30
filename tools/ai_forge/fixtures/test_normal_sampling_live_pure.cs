using System;
using System.Text;
using A=FixtureW3BStageActorReceiptDraft;
using G=FixtureW3BStageObservationGate;
using R=NormalSamplingActorDraft.RequestSnapshot;
class NormalSamplingLivePure {
    static void Check(bool yes){if(!yes)throw new Exception("pure live gate failure");}
    static void Reject(Action a){try{a();}catch(InvalidOperationException){return;}throw new Exception("accepted invalid live evidence");}
    static NormalSamplingLiveSnapshot S(int seq=2,long start=2000,long elapsed=2100,long age=100,ulong ram=12000,ulong vram=1000,ulong avail=1000,ulong commit=1000,bool fail=false){return new NormalSamplingLiveSnapshot(seq,start,elapsed,age,ram,vram,avail,commit,fail);}
    static readonly string run=new string('a',32),manifest=new string('b',64),sid="S-1-5-21-1-2-3-1001";
    static readonly G.Pin parent=new G.Pin(10,100,2,sid,new string('c',64),false),actor=new G.Pin(11,101,2,sid,new string('d',64),false),controller=new G.Pin(12,102,2,sid,new string('e',64),true);
    static readonly G.Binding binding=new G.Binding(run,manifest,parent,actor,controller);
    static readonly string challenge=StageActorVectors.Frames[0].TrimEnd('\n').Split(' ')[9];
    static byte[] Raw(string s){return Encoding.UTF8.GetBytes(s);}
    static string Get(int phase){return StageActorVectors.Frames[2*phase];}
    static R Pair(int phase,long cutoff=-1,ulong ram=12000,ulong vram=500,ulong available=1000,ulong commit=1000){
        long start=phase*1000L+100;return new R(S(phase,start,start+100,100,ram,vram,available,commit),phase-1,phase==1?-1:start-1000,0,cutoff<0?phase*1000L:cutoff);
    }
    static A New(){return new A(binding,challenge,1);}
    static A FirstGet(){var a=New();a.AcceptGet(Raw(Get(1)),1000,1000,binding);return a;}
    static A FirstLive(){var a=FirstGet();a.EncodeLive(Pair(1),1100,binding);return a;}
    static A CompletedLive(){var a=New();for(int i=1;i<=8;i++){long n=i*1000L;a.AcceptGet(Raw(Get(i)),n,n,binding);a.EncodeLive(Pair(i),n+100,binding);}return a;}
    static string Stop(){return StageActorVectors.Frames[18];}
    static A StopAccepted(){var a=CompletedLive();a.AcceptStop(Raw(Stop()),9000,binding);return a;}
    static NormalSamplingWatchdog.Report Report(int samples=9,long elapsed=9200,long age=100,ulong ram=12000,ulong vram=500,ulong available=1000,ulong commit=1000,bool ok=true,bool exited=true,string failure=null){
        return new NormalSamplingWatchdog.Report(ok,exited,failure,samples,ram,vram,available,commit,elapsed,age);
    }
    static void Poison(A a,Action operation){Reject(operation);Check(a.Failed&&!a.TerminalFrameEncoded&&!a.AuthenticatedTransport&&!a.AuthorizesDispatch&&!a.InventoryVerified&&!a.NativeEvidence&&a.Decision=="HOLD");Reject(()=>a.AcceptGet(Raw(Get(1)),1000,1000,binding));}
    static void StageActorShape(){
        var a=New();var receiver=new StageFrameCodecV2(new[]{run,manifest,"10","100","11","101","12","102"});
        receiver.Accept(Raw(StageActorVectors.Frames[0]),0);receiver.Accept(Raw(StageActorVectors.Frames[1]),1);
        for(int i=1;i<=8;i++){
            long now=i*1000L;byte[] get=Raw(Get(i));a.AcceptGet(get,now,now,binding);receiver.Accept(get,(ulong)now);
            byte[] live=a.EncodeLive(Pair(i),now+100,binding);Check(Encoding.UTF8.GetString(live)==StageActorVectors.Frames[2*i+1]&&a.PreviousSequence==i);
            receiver.Accept(live,(ulong)(now+100));receiver.RequireCurrent((ulong)(now+100),(ulong)(now+100),12000,1000,1000);
        }
        // Eight observations are not STOP, FINAL or controller completion.
        Check(!a.Failed&&!a.TerminalFrameEncoded&&!a.NativeEvidence&&!a.AuthorizesDispatch&&!receiver.ShapeComplete);
        receiver.AssertSyntheticHighFinalVerified(8100,true); // test only, never actor assertion
        a.AcceptStop(Raw(Stop()),9000,binding);receiver.Accept(Raw(Stop()),9000);Check(!a.TerminalFrameEncoded&&!receiver.ShapeComplete);
        byte[] final=a.EncodeFinal(Report(),9100,binding);Check(Encoding.UTF8.GetString(final)==StageActorVectors.Frames[19]&&a.TerminalFrameEncoded&&!a.NativeEvidence&&!a.AuthorizesDispatch);
        receiver.Accept(final,9100);Check(!receiver.ShapeComplete);receiver.RequireCurrent(9100,9100,12000,1000,1000);Check(receiver.ShapeComplete&&!receiver.AuthorizesDispatch&&!receiver.NativeEvidence);
        Poison(a,()=>a.EncodeFinal(Report(),9101,binding));
        a=CompletedLive();Poison(a,()=>a.AcceptGet(Raw(Stop()),9000,9000,binding));
        Reject(()=>new A(binding,new string('0',64),0));Reject(()=>new A(null,challenge,0));Reject(()=>new A(binding,challenge,-1));
        string first=Get(1),firstNonce=first.TrimEnd('\n').Split(' ')[11];
        foreach(string bad in new[]{Get(2),first.Replace(" RECOVERY-ROOT "," STAGE-CREATE "),first.Replace(firstNonce,challenge),first.Replace(firstNonce,new string('0',64)),first.Replace(" 1 "," 01 "),first.Replace(" 0\n"," 1\n"),first.Replace(" 10 "," 13 "),first.Replace(" 102 "," 103 "),first.Replace(" 10 ","  10 "),first.Replace("\n","\r\n"),first.Replace("\n"," extra\n"),first.Replace("RECOVERY-ROOT","R\u00c9COVERY-ROOT")}){
            a=New();Poison(a,()=>a.AcceptGet(Raw(bad),1000,1000,binding));
        }
        a=New();Poison(a,()=>a.AcceptGet(null,1000,1000,binding));
        a=New();Poison(a,()=>a.AcceptGet(Raw(first),0,1000,binding));
        a=New();Poison(a,()=>a.AcceptGet(Raw(first),1000,240000,binding));
        a=New();Poison(a,()=>a.EncodeLive(Pair(1),1100,binding));
        a=FirstGet();Poison(a,()=>a.AcceptGet(Raw(first),1001,1001,binding));
        a=FirstGet();Poison(a,()=>a.EncodeLive(Pair(1,999),1100,binding));
        a=FirstGet();Poison(a,()=>a.EncodeLive(Pair(1),5900,binding));
        a=FirstGet();Poison(a,()=>a.EncodeLive(Pair(1),999,binding));
        a=FirstGet();Poison(a,()=>a.EncodeLive(null,1100,binding));
        a=FirstLive();Poison(a,()=>a.EncodeLive(Pair(1),1101,binding));
        a=FirstLive();Poison(a,()=>a.AcceptGet(Raw(Get(2)),5900,2000,binding));
        a=FirstLive();Poison(a,()=>a.AcceptGet(Raw(Get(2)),2000,1199,binding));
        a=FirstLive();Poison(a,()=>a.AcceptGet(Raw(Get(2).Replace(Get(2).TrimEnd('\n').Split(' ')[11],firstNonce)),2000,2000,binding));
        foreach(var changed in new[]{null,new G.Binding(run,manifest,parent,new G.Pin(11,101,2,sid,new string('f',64),false),controller),new G.Binding(run,manifest,parent,new G.Pin(11,101,3,sid,actor.ImageSha256,false),controller),new G.Binding(run,manifest,parent,actor,new G.Pin(12,102,2,sid,controller.ImageSha256,false))}){
            a=New();Poison(a,()=>a.AcceptGet(Raw(first),1000,1000,changed));a=FirstGet();Poison(a,()=>a.EncodeLive(Pair(1),1100,changed));
        }
        foreach(var lower in new[]{Pair(2,ram:11999),Pair(2,vram:499),Pair(2,available:1001),Pair(2,commit:1001),Pair(1)}){
            a=FirstLive();a.AcceptGet(Raw(Get(2)),2000,2000,binding);Poison(a,()=>a.EncodeLive(lower,2100,binding));
        }
        a=FirstGet();a.RejectTransport();Poison(a,()=>a.EncodeLive(Pair(1),1100,binding));
    }
    static void StageActorTerminalShape(){
        var a=FirstLive();Poison(a,()=>a.AcceptStop(Raw(Stop()),1200,binding));
        a=FirstGet();Poison(a,()=>a.AcceptStop(Raw(Stop()),1001,binding));
        a=CompletedLive();Poison(a,()=>a.EncodeFinal(Report(),9000,binding));
        a=CompletedLive();Poison(a,()=>a.AcceptStop(Raw(Stop()),12900,binding));
        a=StopAccepted();Poison(a,()=>a.EncodeFinal(Report(),12900,binding));
        a=StopAccepted();Poison(a,()=>a.AcceptStop(Raw(Stop()),9001,binding));
        a=StopAccepted();Poison(a,()=>a.EncodeFinal(Report(),8999,binding));
        a=StopAccepted();Poison(a,()=>a.AcceptGet(Raw(Get(8)),9100,9000,binding));
        a=StopAccepted();Poison(a,()=>a.EncodeLive(Pair(8),9100,binding));
        string stop=Stop(),nonce=stop.TrimEnd('\n').Split(' ')[10],old=Get(8).TrimEnd('\n').Split(' ')[11];
        foreach(string bad in new[]{Get(8),stop.Replace(nonce,challenge),stop.Replace(nonce,old),stop.Replace(nonce,new string('0',64)),stop.Replace(" 9 "," 09 "),stop.Replace(" 8\n"," 7\n"),stop.Replace(" 102 "," 103 "),stop.Replace(" 10 ","  10 "),stop.Replace("\n","\r\n"),stop.Replace("\n"," extra\n")}){
            a=CompletedLive();Poison(a,()=>a.AcceptStop(Raw(bad),9000,binding));
        }
        foreach(var changed in new[]{null,new G.Binding(run,manifest,parent,new G.Pin(11,101,2,sid,new string('f',64),false),controller),new G.Binding(run,manifest,parent,actor,new G.Pin(12,102,2,sid,controller.ImageSha256,false))}){
            a=CompletedLive();Poison(a,()=>a.AcceptStop(Raw(stop),9000,changed));a=StopAccepted();Poison(a,()=>a.EncodeFinal(Report(),9100,changed));
        }
        foreach(var invalid in new[]{null,Report(ok:false),Report(exited:false),Report(failure:"failed"),Report(samples:7),Report(samples:242),Report(elapsed:8199),Report(elapsed:240000),Report(age:-1),Report(age:5000),Report(age:long.MaxValue),Report(samples:8,age:1099),Report(samples:9,age:1100),Report(ram:11999),Report(ram:12733),Report(vram:499),Report(vram:4801),Report(available:1001),Report(available:767),Report(commit:1001),Report(commit:767)}){
            a=StopAccepted();Poison(a,()=>a.EncodeFinal(invalid,9100,binding));
        }
        a=StopAccepted();Poison(a,()=>a.EncodeFinal(Report(elapsed:13000,age:4700),9300,binding)); // STOP transfer + age == 5000
        a=StopAccepted();a.EncodeFinal(Report(samples:8,age:1100),9100,binding);Check(a.TerminalFrameEncoded&&!a.NativeEvidence&&!a.AuthorizesDispatch); // same sequence, same genuine start
        Poison(a,()=>a.AcceptStop(Raw(stop),9101,binding));
        a=StopAccepted();a.RejectTransport();Poison(a,()=>a.EncodeFinal(Report(),9100,binding));
    }
    static int Main(){
        var good=S();NormalSamplingLiveSnapshot.RequireFresh(good,1,1000,100);Check(good.Decision=="HOLD"&&!good.AuthorizesDispatch&&!good.InventoryVerified);
        NormalSamplingLiveSnapshot.RequireFresh(good,0,-1,0);
        foreach(var bad in new[]{null,S(fail:true),S(seq:1),S(seq:242),S(start:1000,elapsed:1100),S(start:-1),S(elapsed:240000),S(elapsed:1999),S(age:-1),S(age:101),S(elapsed:7000,age:5000),S(ram:12733),S(vram:4801),S(avail:767),S(commit:767)})Reject(()=>NormalSamplingLiveSnapshot.RequireFresh(bad,1,1000,0));
        Reject(()=>NormalSamplingLiveSnapshot.RequireFresh(good,-1,-1,0));Reject(()=>NormalSamplingLiveSnapshot.RequireFresh(good,0,0,0));Reject(()=>NormalSamplingLiveSnapshot.RequireFresh(good,1,-1,0));Reject(()=>NormalSamplingLiveSnapshot.RequireFresh(good,1,1000,-1));Reject(()=>NormalSamplingLiveSnapshot.RequireFresh(good,1,1000,4900));Reject(()=>NormalSamplingLiveSnapshot.RequireFresh(good,1,1000,5000));
        NormalSamplingLiveSnapshot.RequireRequestFresh(good,1,1000,100,2000);
        Reject(()=>NormalSamplingLiveSnapshot.RequireRequestFresh(good,1,1000,100,2001));
        Reject(()=>NormalSamplingLiveSnapshot.RequireRequestFresh(good,1,1000,100,-1));
        Reject(()=>NormalSamplingLiveSnapshot.RequireRequestFresh(good,1,1000,100,2101));
        Reject(()=>NormalSamplingLiveSnapshot.RequireRequestFresh(good,2,2000,0,2000));
        // Keep the genuine captured cutoff separate from sample start/age.
        // This pure constructor proves shape only, never actor provenance.
        var bound=new NormalSamplingActorDraft.RequestSnapshot(good,1,1000,100,1900);
        Check(Object.ReferenceEquals(bound.Snapshot,good)&&bound.RequestCutoffMs==1900&&bound.Snapshot.StartedMs==2000&&bound.Snapshot.AgeMs==100&&bound.Decision=="HOLD"&&!bound.AuthorizesDispatch&&!bound.InventoryVerified&&!bound.NativeEvidence);
        Check(new NormalSamplingActorDraft.RequestSnapshot(good,1,1000,4899,2000).RequestCutoffMs==2000);
        foreach(var bad in new[]{null,S(fail:true),S(seq:1),S(age:101),S(vram:4801)})Reject(()=>new NormalSamplingActorDraft.RequestSnapshot(bad,1,1000,100,1900));
        foreach(long badCutoff in new[]{-1L,2001L,2101L,Int64.MaxValue})Reject(()=>new NormalSamplingActorDraft.RequestSnapshot(good,1,1000,100,badCutoff));
        Reject(()=>new NormalSamplingActorDraft.RequestSnapshot(good,1,1000,4900,2000));
        Reject(()=>new NormalSamplingActorDraft.RequestSnapshot(good,2,2000,0,2000));
        // Setup samples have already advanced the watchdog to sequence 2.
        // First stage GET is still sequence 0, but its bound pair must use a
        // genuinely newer sample (3) and never relabel the setup sample (2).
        var afterSetup=new R(S(3,3000,3100,100),2,2000,0,2900);
        var firstStage=FirstGet();firstStage.EncodeLive(afterSetup,1100,binding);Check(firstStage.PreviousSequence==3);
        Reject(()=>new R(good,2,2000,0,2000));
        string[] setup={new string('b',64),new string('c',64),new string('d',64),new string('e',64)};
        var seeded=new A(binding,challenge,1,setup);string replay=Get(1).Replace(Get(1).TrimEnd('\n').Split(' ')[11],setup[0]);
        Poison(seeded,()=>seeded.AcceptGet(Raw(replay),1000,1000,binding));
        Reject(()=>new A(binding,setup[0],1,setup));Reject(()=>new A(binding,challenge,1,new[]{setup[0]}));
        Reject(()=>new A(binding,challenge,1,new[]{setup[0],setup[0],setup[2],setup[3]}));
        StageActorShape();
        StageActorTerminalShape();
        return 0;
    }
}
