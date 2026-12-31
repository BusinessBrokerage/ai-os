// Pure helpers only. Never invoke Exchange, native APIs or actual actor/watchdog.
using System;
using System.Text;
using System.Runtime.InteropServices;
using I=FixtureW3BObs8ActorIpcDraft;
using G=FixtureW3BStageObservationGate;
using R=NormalSamplingActorDraft.RequestSnapshot;
using E=FixtureW3BObs8ActorEntryDraft;

internal static class W3BObs8ActorIpcPure {
    static void Check(bool yes){if(!yes)throw new Exception("OBS8 IPC pure assertion failed");}
    static void Reject(Action a){try{a();}catch(InvalidOperationException){return;}throw new Exception("invalid OBS8 shape accepted");}
    static byte[] Raw(string s){return Encoding.UTF8.GetBytes(s);}
    static string SetupFrame(string verb,string suffix,string fields){return "OBS8-SETUP-"+verb+suffix+" "+fields+"\n";}
    static R SetupPair(int seq,long cutoff,long started,int previous,long previousStart,ulong ram=12000){return new R(new NormalSamplingLiveSnapshot(seq,started,started+100,100,ram,500,1000,1000,false),previous,previousStart,0,cutoff);}
    static void Poison(I.SetupTranscript t,Action a){Reject(a);Check(t.Failed&&!t.Complete&&!t.AuthorizesDispatch&&!t.NativeEvidence&&!t.AuthenticatedTransport&&t.Decision=="HOLD");Reject(()=>{var n=t.Nonces;Check(n.Length==4);});}
    static void SetupShape(G.Binding b){
        string prefix=" "+b.Run+" "+b.ManifestSha256+" 10 100 11 101",challenge=(100).ToString("x64"),pre=(101).ToString("x64"),high=(102).ToString("x64"),post=(103).ToString("x64");
        string challengeFrame=SetupFrame("CHALLENGE",prefix,challenge),preGet=SetupFrame("GET",prefix,"PRE "+pre+" 0"),offer=SetupFrame("HIGH",prefix,"12 102 "+high),postGet=SetupFrame("GET",prefix,"POST "+post+" 2");
        Func<I.SetupTranscript> begin=delegate{return new I.SetupTranscript(b.Run,b.ManifestSha256,b.Parent,b.Actor);};
        Func<I.SetupTranscript> ready=delegate{var t=begin();Check(Encoding.ASCII.GetString(t.AcceptChallenge(Raw(challengeFrame)))==SetupFrame("READY",prefix,challenge));return t;};
        Func<I.SetupTranscript> prePending=delegate{var t=ready();t.AcceptGet(Raw(preGet),false);return t;};
        Func<I.SetupTranscript> preDone=delegate{var t=prePending();Check(Encoding.ASCII.GetString(t.EncodeLive(SetupPair(2,1000,1100,0,-1),100))==SetupFrame("LIVE",prefix,"PRE "+pre+" 2 1000 1100 1200 100 12000 500 1000 1000 HOLD 0 0"));return t;};
        Func<I.SetupTranscript> offered=delegate{var t=preDone();var actual=t.AcceptHigh(Raw(offer));Check(actual.Pid==12&&actual.Birth==102&&actual.Nonce==high);return t;};
        Func<I.SetupTranscript> highReady=delegate{var t=offered();Check(Encoding.ASCII.GetString(t.ConfirmHigh(b.Controller))==SetupFrame("HIGH-READY",prefix,"12 102 "+high));return t;};
        var good=highReady();Check(!good.Complete&&good.PreviousSequence==2);good.AcceptGet(Raw(postGet),true);
        Check(Encoding.ASCII.GetString(good.EncodeLive(SetupPair(5,2000,2100,2,1100),100))==SetupFrame("LIVE",prefix,"POST "+post+" 5 2000 2100 2200 100 12000 500 1000 1000 HOLD 0 0")&&good.Complete&&good.PreviousSequence==5&&!good.AuthorizesDispatch);
        string[] retained=good.Nonces;Check(retained.Length==4&&Array.IndexOf(retained,challenge)>=0&&Array.IndexOf(retained,pre)>=0&&Array.IndexOf(retained,high)>=0&&Array.IndexOf(retained,post)>=0);retained[0]="wrong";Check(Array.IndexOf(good.Nonces,"wrong")==-1);
        Poison(good,()=>good.AcceptGet(Raw(postGet),true));
        var bad=begin();Poison(bad,()=>bad.AcceptGet(Raw(preGet),false));bad=ready();Poison(bad,()=>bad.AcceptChallenge(Raw(challengeFrame)));
        bad=ready();Poison(bad,()=>bad.AcceptGet(Raw(preGet.Replace(pre,challenge)),false));bad=ready();Poison(bad,()=>bad.AcceptGet(Raw(preGet.Replace("PRE","POST")),false));
        bad=ready();Poison(bad,()=>bad.AcceptGet(Raw(preGet.Replace(" 0\n"," 00\n")),false));bad=prePending();Poison(bad,()=>bad.EncodeLive(SetupPair(2,1000,1100,0,-1),4900));
        bad=prePending();Poison(bad,()=>bad.AcceptHigh(Raw(offer)));bad=preDone();Poison(bad,()=>bad.AcceptHigh(Raw(offer.Replace(high,pre))));
        bad=preDone();Poison(bad,()=>bad.AcceptHigh(Raw(offer.Replace(" 12 102 "," 10 102 "))));bad=preDone();Poison(bad,()=>bad.AcceptHigh(Raw(offer.Replace(" 12 102 "," 12 99 "))));
        bad=offered();Poison(bad,()=>bad.AcceptGet(Raw(postGet),true));
        foreach(var changed in new[]{null,new G.Pin(13,102,2,b.Parent.Sid,b.Parent.ImageSha256,true),new G.Pin(12,103,2,b.Parent.Sid,b.Parent.ImageSha256,true),new G.Pin(12,102,2,b.Parent.Sid,b.Parent.ImageSha256,false),new G.Pin(12,102,3,b.Parent.Sid,b.Parent.ImageSha256,true),new G.Pin(12,102,2,b.Parent.Sid,new string('f',64),true)}){bad=offered();Poison(bad,()=>bad.ConfirmHigh(changed));}
        bad=highReady();Poison(bad,()=>bad.AcceptGet(Raw(postGet.Replace(post,high)),true));bad=highReady();Poison(bad,()=>bad.AcceptGet(Raw(postGet.Replace(" 2\n"," 1\n")),true));
        foreach(var wrong in new[]{SetupPair(3,1199,2000,2,1100),SetupPair(3,2000,2100,2,1100,11999),null}){bad=highReady();bad.AcceptGet(Raw(postGet),true);Poison(bad,()=>bad.EncodeLive(wrong,100));}
        bad=highReady();bad.AcceptGet(Raw(postGet),true);Poison(bad,()=>bad.EncodeLive(SetupPair(5,2000,2100,2,1100),4900));
        bad=begin();Poison(bad,()=>bad.AcceptChallenge(Raw(challengeFrame.Replace("\n","\r\n"))));bad=begin();Poison(bad,()=>bad.AcceptChallenge(Raw(challengeFrame.Replace(" 10 "," 13 "))));
    }
    static string[] Changed(string[] input,int index,string value){string[] other=(string[])input.Clone();other[index]=value;return other;}
    static void IntegrityShape(){
        // Synthetic returned TOKEN_MANDATORY_LABEL buffer only. No token API.
        IntPtr data=Marshal.AllocHGlobal(64);
        try{
            for(int i=0;i<64;i++)Marshal.WriteByte(data,i,0);int offset=IntPtr.Size==8?16:8;uint used=(uint)(offset+12);IntPtr sid=IntPtr.Add(data,offset);
            Marshal.WriteIntPtr(data,sid);Marshal.WriteByte(sid,0,1);Marshal.WriteByte(sid,1,1);Marshal.WriteByte(sid,7,16);Marshal.WriteInt32(sid,8,8192);
            Check(FixtureTokenGroups.ParseIntegrity(data,used)==8192);Marshal.WriteInt32(sid,8,12288);Check(FixtureTokenGroups.ParseIntegrity(data,used)==12288);
            Reject(()=>FixtureTokenGroups.ParseIntegrity(data,used-1));Reject(()=>FixtureTokenGroups.ParseIntegrity(data,4097));Reject(()=>FixtureTokenGroups.ParseIntegrity(IntPtr.Zero,used));
            Marshal.WriteByte(sid,7,15);Reject(()=>FixtureTokenGroups.ParseIntegrity(data,used));Marshal.WriteByte(sid,7,16);
            Marshal.WriteByte(sid,1,2);Reject(()=>FixtureTokenGroups.ParseIntegrity(data,used));Marshal.WriteByte(sid,1,1);
            Marshal.WriteIntPtr(data,IntPtr.Add(data,4));Reject(()=>FixtureTokenGroups.ParseIntegrity(data,used));Marshal.WriteIntPtr(data,IntPtr.Add(data,63));Reject(()=>FixtureTokenGroups.ParseIntegrity(data,used));Marshal.WriteIntPtr(data,IntPtr.Zero);Reject(()=>FixtureTokenGroups.ParseIntegrity(data,used));
        }finally{Marshal.FreeHGlobal(data);}
    }
    static void LifecycleMirrorShape(G.Binding pins){
        var child=new G.Pin(13,103,pins.Controller.Session,pins.Controller.Sid,new string('f',64),true);
        string nonce=new string('a',64),beginNonce=new string('b',64),currentNonce=new string('c',64),verifyNonce=new string('d',64);
        string prefix=" "+pins.Run+" "+pins.ManifestSha256+" 10 100 11 101 12 102 13 103";
        Func<FixtureW3BLifecycleMirror> ready=delegate{
            var m=new FixtureW3BLifecycleMirror(pins,child,10,12,0,0);
            Check(Encoding.ASCII.GetString(m.Ready(nonce,1,pins,child))=="W3B-LIFECYCLE-READY"+prefix+" 0 "+nonce+"\n");
            Check(Encoding.ASCII.GetString(m.AcceptGo(Raw("W3B-LIFECYCLE-GO"+prefix+" 0 "+nonce+"\n"),2,pins,child))=="W3B-LIFECYCLE-ACK"+prefix+" 0 "+nonce+"\n");m.AckSent(3,pins,child);return m;};
        Func<FixtureW3BLifecycleMirror> begun=delegate{var m=ready();m.Request("BEGIN",1,beginNonce,10,pins,child);m.Accept(Raw("W3B-LIFECYCLE-RESULT-BEGIN"+prefix+" 1 "+beginNonce+" 100 HOLD 0 0\n"),20,pins,child);return m;};
        var good=begun();Check(good.Remaining(20)==90&&!good.AuthorizesDispatch&&!good.AuthenticatedTransport);
        good.Request("CURRENT",1,currentNonce,21,pins,child);good.Accept(Raw("W3B-LIFECYCLE-RESULT-CURRENT"+prefix+" 1 "+currentNonce+" 5000 HOLD 0 0\n"),22,pins,child);Check(good.Remaining(22)==88);
        good.Request("VERIFY",1,verifyNonce,23,pins,child);good.Accept(Raw("W3B-LIFECYCLE-RESULT-VERIFY"+prefix+" 1 "+verifyNonce+" 20 HOLD 0 0\n"),24,pins,child);Check(good.Remaining(24)==19);
        var bad=begun();Reject(()=>bad.Request("VERIFY",1,verifyNonce,21,pins,child));Check(bad.Failed);
        bad=begun();Reject(()=>bad.Request("BEGIN",2,verifyNonce,21,pins,child));Check(bad.Failed);
        bad=begun();bad.Request("CURRENT",1,currentNonce,21,pins,child);Reject(()=>bad.Accept(Raw("W3B-LIFECYCLE-RESULT-CURRENT"+prefix+" 1 "+currentNonce+" 1 HOLD 0 0\n"),22,pins,child));Check(bad.Failed);
        bad=begun();bad.Request("CURRENT",1,currentNonce,21,pins,child);Reject(()=>bad.Accept(Raw("W3B-LIFECYCLE-RESULT-CURRENT"+prefix+" 1 "+verifyNonce+" 100 HOLD 0 0\n"),22,pins,child));Check(bad.Failed);
        bad=begun();bad.Request("CURRENT",1,currentNonce,21,pins,child);Reject(()=>bad.Accept(Raw("W3B-LIFECYCLE-RESULT-CURRENT"+prefix+" 1 "+currentNonce+" 100 ALLOW 1 1\n"),22,pins,child));Check(bad.Failed);
    }
    static int Main(){
        string run=new string('a',32),manifest=new string('b',64),sid="S-1-5-21-1-2-3-1001",nonce=(100).ToString("x64");
        var binding=new G.Binding(run,manifest,new G.Pin(10,100,2,sid,new string('c',64),false),new G.Pin(11,101,2,sid,new string('d',64),false),new G.Pin(12,102,2,sid,new string('c',64),true));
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
        LifecycleMirrorShape(binding);
        SetupShape(binding);
        string[] args={"--obs8-actor",run,manifest,new string('d',64),new string('c',64),"10","100","2",sid};
        var parsed=E.Parse(args);Check(parsed.Run==run&&parsed.ManifestSha==manifest&&parsed.ParentPid==10&&parsed.ParentBirth==100&&parsed.Session==2&&parsed.Sid==sid);
        Reject(()=>E.Parse(null));Reject(()=>E.Parse(new string[10]));Reject(()=>E.Parse(Changed(args,0,"--normal-sampling")));Reject(()=>E.Parse(Changed(args,2,new string('0',64))));Reject(()=>E.Parse(Changed(args,5,"4294967296")));Reject(()=>E.Parse(Changed(args,6,"0100")));Reject(()=>E.Parse(Changed(args,7,"0")));Reject(()=>E.Parse(Changed(args,8,"S-1-5-21-1-2-3-01001")));
        string temp=FixtureW3BManifestV2.Obs8TempPath(@"C:\Program Files",run);Check(temp==@"C:\Program Files\AIOSGovernorW3BOBS8Temp-"+run&&FixtureW3BManifestV2.MatchesObs8TempEnvironment(temp,temp,temp));
        Reject(()=>FixtureW3BManifestV2.Obs8TempPath(@"C:\Program Files\..",run));Reject(()=>FixtureW3BManifestV2.Obs8TempPath(@"\\server\Program Files",run));Reject(()=>FixtureW3BManifestV2.Obs8TempPath(@"C:\Program Files",new string('0',32)));Reject(()=>FixtureW3BManifestV2.Obs8TempPath(@"C:\Program Files",run+"\\other"));
        Check(!FixtureW3BManifestV2.MatchesObs8TempEnvironment(temp,null,temp)&&!FixtureW3BManifestV2.MatchesObs8TempEnvironment(temp,temp,temp+"\\")&&!FixtureW3BManifestV2.MatchesObs8TempEnvironment(temp,temp,temp.Replace("OBS8Temp","StartupTemp"))&&!FixtureW3BManifestV2.MatchesObs8TempEnvironment(@"C:\Temp",@"C:\Temp",@"C:\Temp"));
        string lifecycleManifest="AIOS_GOVERNOR_W3B_LIFECYCLE_V1\nrun "+run+"\nstage_control_sha256 "+new string('d',64)+"\nlifecycle_control_sha256 "+new string('f',64)+"\nfixture_sha256 "+new string('e',64)+"\nbootstrap_sha256 "+new string('c',64)+"\n";
        var lifecyclePins=FixtureW3BManifestV2.ParseLifecycleActorPins(Raw(lifecycleManifest));Check(lifecyclePins.Length==5&&lifecyclePins[2]==new string('f',64));
        Reject(()=>FixtureW3BManifestV2.ParseObs8Pins(Raw(lifecycleManifest)));Reject(()=>FixtureW3BManifestV2.ParseLifecycleActorPins(Raw(lifecycleManifest.Replace("lifecycle_control_sha256","actor_sha256"))));
        Reject(()=>FixtureW3BManifestV2.ParseLifecycleActorPins(Raw(lifecycleManifest.Replace(new string('f',64),new string('d',64)))));
        var lifecycleArgs=Changed(args,0,"--lifecycle-actor");Check(E.ParseLifecycle(lifecycleArgs).Run==run);Reject(()=>E.Parse(lifecycleArgs));Reject(()=>E.ParseLifecycle(args));
        string lifecycleTemp=FixtureW3BManifestV2.LifecycleActorTempPath(@"C:\Program Files",run);Check(lifecycleTemp==@"C:\Program Files\AIOSGovernorW3BLifecycleTemp-"+run&&FixtureW3BManifestV2.MatchesLifecycleActorTempEnvironment(lifecycleTemp,lifecycleTemp,lifecycleTemp));
        Check(!FixtureW3BManifestV2.MatchesObs8TempEnvironment(lifecycleTemp,lifecycleTemp,lifecycleTemp)&&!FixtureW3BManifestV2.MatchesLifecycleActorTempEnvironment(temp,temp,temp));
        string lifecyclePrefix=run+" "+manifest+" 10 100 11 101";var lifecycleSetup=new I.SetupTranscript(run,manifest,binding.Parent,binding.Actor,true);
        Check(Encoding.ASCII.GetString(lifecycleSetup.AcceptChallenge(Raw("LIFECYCLE-SETUP-CHALLENGE "+lifecyclePrefix+" "+nonce+"\n")))=="LIFECYCLE-SETUP-READY "+lifecyclePrefix+" "+nonce+"\n");
        var wrongPurpose=new I.SetupTranscript(run,manifest,binding.Parent,binding.Actor,true);Reject(()=>wrongPurpose.AcceptChallenge(Raw("OBS8-SETUP-CHALLENGE "+lifecyclePrefix+" "+nonce+"\n")));
        IntegrityShape();
        return 0;
    }
}
