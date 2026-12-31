// Dedicated OBS8 setup and same-handle handoff. No process creation, UAC,
// general command or stage mutation. Only the single actor watchdog samples.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using P=FixtureW3BParentConsent;
using G=FixtureW3BStageObservationGate;
using C=StageFrameCodecV2;
using R=NormalSamplingActorDraft.RequestSnapshot;

internal static partial class FixtureW3BObs8ActorIpcDraft {
    [DllImport("kernel32.dll",SetLastError=true)]static extern SafeWaitHandle OpenProcess(uint rights,bool inherit,uint pid);
    internal sealed class HighOffer {
        internal readonly uint Pid;internal readonly ulong Birth;internal readonly string Nonce;
        internal HighOffer(uint pid,ulong birth,string nonce){Pid=pid;Birth=birth;Nonce=nonce;}
    }
    // Closed pure setup transcript. Values are shape-only here; the native
    // owner must authenticate retained process/pipe identities independently.
    internal sealed class SetupTranscript {
        readonly G.Pin parent,actor;readonly string[] prefix;readonly string verbPrefix;
        readonly HashSet<string> nonces=new HashSet<string>(StringComparer.Ordinal);
        int step;bool failed;string requestNonce;HighOffer high;NormalSamplingLiveSnapshot previous;
        internal bool Complete{get{return !failed&&step==7;}}
        internal bool Failed{get{return failed;}}
        internal readonly bool AuthorizesDispatch=false,NativeEvidence=false,AuthenticatedTransport=false;
        internal readonly string Decision="HOLD";
        internal int PreviousSequence{get{return previous==null?0:previous.Sequence;}}
        internal string[] Nonces{get{Check(Complete&&nonces.Count==4);var result=new string[4];nonces.CopyTo(result);return result;}}
        internal SetupTranscript(string run,string manifest,G.Pin independentParent,G.Pin independentActor,bool lifecycle=false){
            Check(HexRun(run)&&C.ValidNonce(manifest)&&independentParent!=null&&independentActor!=null&&independentParent.Valid(false)&&independentActor.Valid(false)&&
                independentParent.Pid!=independentActor.Pid&&independentParent.Birth<=independentActor.Birth&&independentParent.Session==independentActor.Session&&independentParent.Sid==independentActor.Sid);
            parent=independentParent;actor=independentActor;verbPrefix=lifecycle?"LIFECYCLE-SETUP-":"OBS8-SETUP-";prefix=new[]{run,manifest,N(parent.Pid),N(parent.Birth),N(actor.Pid),N(actor.Birth)};
        }
        static bool HexRun(string value){return value!=null&&value.Length==32&&C.ValidNonce(value+value);}
        static ulong Number(string value){ulong n;Check(UInt64.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out n)&&n>0&&N(n)==value);return n;}
        string[] Input(byte[] frame,string verb,int count){
            Check(!failed);string[] fields=ExactFrame(frame).Split(' ');Check(fields.Length==count&&fields[0]==verb);for(int i=0;i<prefix.Length;i++)Check(fields[1+i]==prefix[i]);return fields;
        }
        byte[] Output(string verb,string[] body){var fields=new List<string>();fields.Add(verb);fields.AddRange(prefix);fields.AddRange(body);byte[] frame=Encoding.ASCII.GetBytes(String.Join(" ",fields.ToArray())+"\n");ExactFrame(frame);return frame;}
        void NewNonce(string value){Check(C.ValidNonce(value)&&nonces.Add(value));requestNonce=value;}
        internal void RejectTransport(){failed=true;requestNonce=null;}
        internal byte[] AcceptChallenge(byte[] frame){
            try{Check(step==0);string[] f=Input(frame,verbPrefix+"CHALLENGE",8);NewNonce(f[7]);byte[] ready=Output(verbPrefix+"READY",new[]{requestNonce});step=1;return ready;}
            catch(Exception){RejectTransport();throw;}
        }
        internal void AcceptGet(byte[] frame,bool post){
            try{Check(step==(post?5:1));string[] f=Input(frame,verbPrefix+"GET",10);Check(f[7]==(post?"POST":"PRE")&&f[9]==N((ulong)PreviousSequence));NewNonce(f[8]);step=post?6:2;}
            catch(Exception){RejectTransport();throw;}
        }
        internal byte[] EncodeLive(R receipt,long transfer){
            try{
                Check(!failed&&(step==2||step==6)&&receipt!=null&&receipt.Decision=="HOLD"&&!receipt.AuthorizesDispatch&&!receipt.InventoryVerified&&!receipt.NativeEvidence);
                var s=receipt.Snapshot;NormalSamplingLiveSnapshot.RequireRequestFresh(s,PreviousSequence,previous==null?-1:previous.StartedMs,transfer,receipt.RequestCutoffMs);
                if(previous!=null)Check(receipt.RequestCutoffMs>=previous.ElapsedMs&&s.ElapsedMs>=previous.ElapsedMs&&s.PeakRamMiB>=previous.PeakRamMiB&&s.PeakVramMiB>=previous.PeakVramMiB&&s.MinimumAvailableMiB<=previous.MinimumAvailableMiB&&s.MinimumCommitMiB<=previous.MinimumCommitMiB);
                byte[] live=Output(verbPrefix+"LIVE",new[]{step==2?"PRE":"POST",requestNonce,N((ulong)s.Sequence),N((ulong)receipt.RequestCutoffMs),N((ulong)s.StartedMs),N((ulong)s.ElapsedMs),N((ulong)s.AgeMs),N(s.PeakRamMiB),N(s.PeakVramMiB),N(s.MinimumAvailableMiB),N(s.MinimumCommitMiB),"HOLD","0","0"});
                previous=s;step=step==2?3:7;return live;
            }catch(Exception){RejectTransport();throw;}
        }
        internal HighOffer AcceptHigh(byte[] frame){
            try{Check(step==3);string[] f=Input(frame,verbPrefix+"HIGH",10);ulong pid=Number(f[7]),birth=Number(f[8]);
                Check(pid<=UInt32.MaxValue&&pid!=parent.Pid&&pid!=actor.Pid&&birth>=actor.Birth);NewNonce(f[9]);high=new HighOffer((uint)pid,birth,requestNonce);step=4;return high;}
            catch(Exception){RejectTransport();throw;}
        }
        // The native caller must supply the actual independently retained high
        // process observation. Merely receiving the offered PID is not proof.
        internal byte[] ConfirmHigh(G.Pin observed){
            try{Check(!failed&&step==4&&high!=null&&observed!=null&&observed.Valid(true)&&observed.Pid==high.Pid&&observed.Birth==high.Birth&&observed.Session==parent.Session&&observed.Sid==parent.Sid&&observed.ImageSha256==parent.ImageSha256);
                byte[] ready=Output(verbPrefix+"HIGH-READY",new[]{N(high.Pid),N(high.Birth),high.Nonce});step=5;return ready;}
            catch(Exception){RejectTransport();throw;}
        }
    }
    // Setup owns one connected actor pipe and one independently observed high
    // query/sync handle. High offer wait alone may span operator UAC; never
    // carry PRE freshness across that gap or restamp its receipt.
    internal static void ExchangeSetupAndStage(FixtureW3BManifestV2 manifest,NormalSamplingActorDraft actor,SafeWaitHandle parentHandle,P.Pin independentParent){
        Check(manifest!=null&&manifest.IsObs8);ExchangeSetupCore(manifest,actor,parentHandle,independentParent,false);
    }
    internal static void ExchangeLifecycleSetupAndStage(FixtureW3BManifestV2 manifest,NormalSamplingActorDraft actor,SafeWaitHandle parentHandle,P.Pin independentParent){
        Check(manifest!=null&&manifest.IsLifecycleActor);ExchangeSetupCore(manifest,actor,parentHandle,independentParent,true);
    }
    static void ExchangeSetupCore(FixtureW3BManifestV2 manifest,NormalSamplingActorDraft actor,SafeWaitHandle parentHandle,P.Pin independentParent,bool lifecycle){
        SafeFileHandle pipe=null;SafeWaitHandle highHandle=null;bool parentRef=false,highRef=false;SetupTranscript setup=null;
        try{
            Check(manifest!=null&&(lifecycle?manifest.IsLifecycleActor:manifest.IsObs8)&&actor!=null&&parentHandle!=null&&!parentHandle.IsInvalid&&!parentHandle.IsClosed&&independentParent!=null);
            P.Pin self=actor.Identity;Check(self!=null&&!self.High&&!independentParent.High&&self.Image==manifest.Image&&independentParent.Image==manifest.BootstrapImage);
            setup=new SetupTranscript(manifest.Run,manifest.ManifestSha256,ToShape(independentParent,manifest.BootstrapSha256),ToShape(self,manifest.ImageSha256),lifecycle);
            Clock clock=new Clock();Window initial=new Window(clock.Now(false),0);parentHandle.DangerousAddRef(ref parentRef);Check(parentRef);IntPtr parent=parentHandle.DangerousGetHandle();Check(parent!=IntPtr.Zero&&parent!=Invalid);
            using(Process current=Process.GetCurrentProcess()){
                IntPtr actorHandle=current.Handle;Check(actorHandle!=IntPtr.Zero&&actorHandle!=Invalid);
                Action observeMedium=delegate{manifest.Verify();Check(P.Same(independentParent,P.Observe(parent,manifest.BootstrapImage,false,self.Sid))&&P.Same(self,P.Observe(actorHandle,manifest.Image,false,self.Sid)));manifest.Verify();};
                observeMedium();actor.RequireSamplingHealthy();RequireWindow(initial,clock);
                pipe=CreateFileW((lifecycle?@"\\.\pipe\aios-w3b-lifecycle-actor-":@"\\.\pipe\aios-w3b-obs8-actor-")+manifest.Run,ClientAccess,0,IntPtr.Zero,3,0x00110000,IntPtr.Zero);Check(pipe!=null&&!pipe.IsInvalid);uint mode=3;Check(SetNamedPipeHandleState(pipe,ref mode,IntPtr.Zero,IntPtr.Zero));PipePeer(pipe,independentParent.Pid);observeMedium();RequireWindow(initial,clock);
                Received challenge=Read(pipe,independentParent.Pid,clock,initial,actor,observeMedium);Window challengeWindow=new Window(challenge.StartFloor,0);byte[] ready=setup.AcceptChallenge(challenge.Bytes);Write(pipe,independentParent.Pid,clock,challengeWindow,initial,actor,observeMedium,ready,true);
                Received pre=Read(pipe,independentParent.Pid,clock,challengeWindow,actor,observeMedium);Window preRequest=new Window(pre.StartFloor,0);setup.AcceptGet(pre.Bytes,false);observeMedium();RequireWindow(challengeWindow,clock);
                Check(actor.SetupPreviousSequence==setup.PreviousSequence);int wait=Math.Min(4000,preRequest.Remaining(clock.Now(true))-1);Check(wait>0);
                var sample=actor.WaitForFreshSetupRequest(setup.PreviousSequence,wait);observeMedium();Window preWindow=new Window(pre.StartFloor,sample.Snapshot.AgeMs);RequireWindow(preWindow,clock);
                byte[] preLive=setup.EncodeLive(sample,clock.Now(true)-pre.StartFloor);Write(pipe,independentParent.Pid,clock,preWindow,null,actor,observeMedium,preLive,true);
                // Parent consumes PRE before runas; operator wait is bounded by
                // this same whole clock and healthy sampler, not PRE renewal.
                Received offered=Read(pipe,independentParent.Pid,clock,null,actor,observeMedium);Window offerWindow=new Window(offered.StartFloor,0);HighOffer offer=setup.AcceptHigh(offered.Bytes);observeMedium();RequireWindow(offerWindow,clock);
                highHandle=OpenProcess(0x00101000,false,offer.Pid);Check(highHandle!=null&&!highHandle.IsInvalid&&!highHandle.IsClosed);highHandle.DangerousAddRef(ref highRef);Check(highRef);IntPtr high=highHandle.DangerousGetHandle();Check(high!=IntPtr.Zero&&high!=Invalid&&high!=parent&&high!=actorHandle);
                P.Pin actualHigh=P.Observe(high,manifest.BootstrapImage,true,self.Sid);observeMedium();RequireWindow(offerWindow,clock);
                byte[] highReady=setup.ConfirmHigh(ToShape(actualHigh,manifest.BootstrapSha256));G.Binding expected=Bound(manifest,independentParent,self,actualHigh);
                Func<G.Binding> observe=delegate{manifest.Verify();P.Pin p=P.Observe(parent,manifest.BootstrapImage,false,self.Sid),a=P.Observe(actorHandle,manifest.Image,false,self.Sid),h=P.Observe(high,manifest.BootstrapImage,true,self.Sid);Check(P.Same(p,independentParent)&&P.Same(a,self)&&P.Same(h,actualHigh));manifest.Verify();G.Binding pin=Bound(manifest,p,a,h);Check(expected.Same(pin));return pin;};
                Action observeAll=delegate{observe();};Write(pipe,independentParent.Pid,clock,offerWindow,null,actor,observeAll,highReady,true);
                Received post=Read(pipe,independentParent.Pid,clock,offerWindow,actor,observeAll);Window postRequest=new Window(post.StartFloor,0);setup.AcceptGet(post.Bytes,true);observeAll();RequireWindow(offerWindow,clock);
                Check(actor.SetupPreviousSequence==setup.PreviousSequence);wait=Math.Min(4000,postRequest.Remaining(clock.Now(true))-1);Check(wait>0);
                sample=actor.WaitForFreshSetupRequest(setup.PreviousSequence,wait);observeAll();Window postWindow=new Window(post.StartFloor,sample.Snapshot.AgeMs);RequireWindow(postWindow,clock);
                byte[] postLive=setup.EncodeLive(sample,clock.Now(true)-post.StartFloor);actor.SealObs8Setup();RequireWindow(postWindow,clock);Write(pipe,independentParent.Pid,clock,postWindow,null,actor,observeAll,postLive,true);
                // No reconnect or new clock; POST stays the original accepted
                // handoff freshness through the first stage challenge.
                ExchangeConnected(pipe,independentParent.Pid,clock,postWindow,actor,expected,observe,setup);
            }
        }catch(Exception){if(setup!=null)setup.RejectTransport();if(actor!=null)actor.AbortObservation();throw;}
        finally{if(pipe!=null)pipe.Dispose();if(highRef)highHandle.DangerousRelease();if(highHandle!=null)highHandle.Dispose();if(parentRef)parentHandle.DangerousRelease();}
    }
}
