// Dedicated observation-only OBS8 actor IPC source. No Main, launcher, UAC,
// account/SCM/stage mutation or model/dispatch. The actor endpoint connects
// to the retained medium parent; the high controller uses a separate pipe.
// No native acceptance is claimed by this compile-only seam.
using System;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using P=FixtureW3BParentConsent;
using G=FixtureW3BStageObservationGate;
using C=StageFrameCodecV2;
using A=FixtureW3BStageActorReceiptDraft;

internal static partial class FixtureW3BObs8ActorIpcDraft {
    const uint ClientAccess=0x00100183;static readonly IntPtr Invalid=new IntPtr(-1);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool SetNamedPipeHandleState(SafeFileHandle pipe,ref uint mode,IntPtr max,IntPtr timeout);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetNamedPipeServerProcessId(SafeFileHandle pipe,out uint pid);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetNamedPipeInfo(SafeFileHandle pipe,out uint flags,IntPtr output,IntPtr input,out uint maxInstances);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]static extern bool GetNamedPipeHandleStateW(SafeFileHandle pipe,out uint mode,IntPtr instances,IntPtr max,IntPtr timeout,IntPtr user,uint size);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool ReadFile(SafeFileHandle pipe,byte[] buf,uint size,out uint read,IntPtr overlap);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool WriteFile(SafeFileHandle pipe,byte[] buf,uint size,out uint written,IntPtr overlap);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool PeekNamedPipe(SafeFileHandle pipe,IntPtr buf,uint size,out uint read,out uint available,out uint left);
    static void Check(bool yes){if(!yes)throw new InvalidOperationException("OBS8 actor transport HOLD");}
    static string N(ulong n){return n.ToString(CultureInfo.InvariantCulture);}

    // Conservative receiver-local clock, independent of actor watchdog clock.
    // Pure arithmetic helper; native exchange always owns the real origin.
    internal static long ProjectElapsed(long ticks,long frequency,bool ceil){
        Check(ticks>=0&&frequency>0&&frequency<=Int64.MaxValue/1000);
        long whole=ticks/frequency,fraction=(ticks%frequency)*1000;Check(whole<=Int64.MaxValue/1000);
        long milliseconds=whole*1000;long part=fraction/frequency;Check(milliseconds<=Int64.MaxValue-part);
        milliseconds+=part;if(ceil&&fraction%frequency!=0){Check(milliseconds<Int64.MaxValue);milliseconds++;}return milliseconds;
    }
    sealed class Clock {
        readonly long origin=Stopwatch.GetTimestamp(),frequency=Stopwatch.Frequency;
        internal long Now(bool ceil){long tick=Stopwatch.GetTimestamp();Check(origin>=0&&tick>=origin);long value=ProjectElapsed(tick-origin,frequency,ceil);Check(value<240000);return value;}
    }
    internal sealed class Window {
        readonly long start,age;
        internal Window(long floorStart,long sampleAge){Check(floorStart>=0&&sampleAge>=0&&sampleAge<5000);start=floorStart;age=sampleAge;}
        internal int Remaining(long conservativeNow){Check(conservativeNow>=start&&conservativeNow-start<5000&&age<5000-(conservativeNow-start));return (int)(5000-age-(conservativeNow-start));}
    }
    static void RequireWindow(Window w,Clock clock){Check(w!=null);w.Remaining(clock.Now(true));}
    static string ExactFrame(byte[] frame){
        Check(frame!=null&&frame.Length>=2&&frame.Length<=512&&frame[frame.Length-1]==10);
        for(int i=0;i<frame.Length-1;i++)Check(frame[i]>=32&&frame[i]<=126);
        string text=Encoding.ASCII.GetString(frame,0,frame.Length-1);
        foreach(string value in text.Split(' '))Check(value.Length>0);return text;
    }
    static string[] Wire(G.Binding b){Check(b!=null&&b.Valid());return new[]{b.Run,b.ManifestSha256,N(b.Parent.Pid),N(b.Parent.Birth),N(b.Actor.Pid),N(b.Actor.Birth),N(b.Controller.Pid),N(b.Controller.Birth)};}
    // Exact challenge and fixed READY output; authentic origin is a separate
    // retained native parent/high transport invariant, not proved by bytes.
    internal static string ParseChallenge(byte[] frame,G.Binding independent){
        string[] fields=ExactFrame(frame).Split(' ');string[] binding=Wire(independent);
        Check(fields.Length==10&&fields[0]=="STAGE-SAMPLE-CHALLENGE");for(int i=0;i<binding.Length;i++)Check(fields[i+1]==binding[i]);
        Check(C.ValidNonce(fields[9]));return fields[9];
    }
    internal static byte[] Ready(G.Binding independent,string nonce){
        Check(C.ValidNonce(nonce));byte[] frame=Encoding.ASCII.GetBytes("STAGE-SAMPLE-READY "+String.Join(" ",Wire(independent))+" "+nonce+"\n");ExactFrame(frame);return frame;
    }
    internal static int ClassifyFinalClose(bool ok,uint count,int error){Check(!ok&&count==0);if(error==109)return 1;if(error==232)return 0;throw new InvalidOperationException("OBS8 final pipe close HOLD");}
    internal static int ClassifyRead(bool ok,uint count,int error){if(ok){Check(count>=2&&count<=512);return 1;}Check(count==0&&error==232);return 0;}
    static G.Pin ToShape(P.Pin pin,string digest){return new G.Pin(pin.Pid,pin.Birth,pin.Session,pin.Sid,digest,pin.High);}
    static G.Binding Bound(FixtureW3BManifestV2 manifest,P.Pin parent,P.Pin self,P.Pin high){
        var binding=new G.Binding(manifest.Run,manifest.ManifestSha256,ToShape(parent,manifest.BootstrapSha256),ToShape(self,manifest.ImageSha256),ToShape(high,manifest.BootstrapSha256));Check(binding.Valid());return binding;
    }
    static void PipePeer(SafeFileHandle pipe,uint pid){
        uint observed,flags,instances,mode;Check(pipe!=null&&!pipe.IsInvalid&&!pipe.IsClosed&&GetNamedPipeServerProcessId(pipe,out observed)&&observed==pid&&
            GetNamedPipeInfo(pipe,out flags,IntPtr.Zero,IntPtr.Zero,out instances)&&(flags&5)==4&&instances==1&&GetNamedPipeHandleStateW(pipe,out mode,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,0)&&(mode&3)==3);
    }
    static void Empty(SafeFileHandle pipe){uint n,a,l;Check(PeekNamedPipe(pipe,IntPtr.Zero,0,out n,out a,out l)&&n==0&&a==0&&l==0);}
    sealed class Received {internal readonly byte[] Bytes;internal readonly long StartFloor;internal Received(byte[] bytes,long floor){Bytes=bytes;StartFloor=floor;}}
    static Received Read(SafeFileHandle pipe,uint parentPid,Clock clock,Window prior,NormalSamplingActorDraft actor,Action observe){
        // Wait on a single nonblocking message handle. No reconnect, partial
        // message accumulation, excess data or arbitrary command handling.
        observe();if(prior!=null)RequireWindow(prior,clock);byte[] buffer=new byte[512];
        for(;;){
            if(prior!=null)RequireWindow(prior,clock);actor.RequireSamplingHealthy();long floor=clock.Now(false);PipePeer(pipe,parentPid);uint n;
            bool ok=ReadFile(pipe,buffer,(uint)buffer.Length,out n,IntPtr.Zero);int error=ok?0:Marshal.GetLastWin32Error();
            if(ClassifyRead(ok,n,error)==1){var raw=new byte[(int)n];Array.Copy(buffer,raw,(int)n);ExactFrame(raw);PipePeer(pipe,parentPid);Empty(pipe);observe();PipePeer(pipe,parentPid);if(prior!=null)RequireWindow(prior,clock);RequireWindow(new Window(floor,0),clock);return new Received(raw,floor);}
            // no data only; ERROR_MORE_DATA is HOLD, never accumulate fragments
            Thread.Sleep(10);
        }
    }
    static void Write(SafeFileHandle pipe,uint parentPid,Clock clock,Window response,Window prior,NormalSamplingActorDraft actor,Action observe,byte[] frame,bool samplerLive){
        ExactFrame(frame);observe();PipePeer(pipe,parentPid);Empty(pipe);if(samplerLive)actor.RequireSamplingHealthy();
        if(prior!=null)RequireWindow(prior,clock);RequireWindow(response,clock);uint n;Check(WriteFile(pipe,frame,(uint)frame.Length,out n,IntPtr.Zero)&&n==frame.Length);
        // After terminal write, the parent is allowed to close immediately
        // following its high-channel close. No live pipe probe on an expected
        // closed handle; the exact close is verified below on this same handle.
        RequireWindow(response,clock);if(samplerLive)PipePeer(pipe,parentPid);observe();if(samplerLive){PipePeer(pipe,parentPid);actor.RequireSamplingHealthy();}
        if(prior!=null)RequireWindow(prior,clock);RequireWindow(response,clock);
    }
    // Private continuation only: the setup owner retains this exact already
    // connected actor pipe, all process handles, and the original POST window.
    static void ExchangeConnected(SafeFileHandle pipe,uint parentPid,Clock clock,Window initial,NormalSamplingActorDraft actor,G.Binding expected,Func<G.Binding> observe,SetupTranscript setup){
        A state=null;Action verify=delegate{observe();};
        try{
                Check(setup!=null&&setup.Complete&&expected!=null&&expected.Parent.Pid==parentPid);verify();actor.RequireSamplingHealthy();PipePeer(pipe,parentPid);RequireWindow(initial,clock);
                Received challenge=Read(pipe,parentPid,clock,initial,actor,verify);string nonce=ParseChallenge(challenge.Bytes,expected);
                Window readyWindow=new Window(challenge.StartFloor,0);state=new A(expected,nonce,clock.Now(true),setup.Nonces);Write(pipe,parentPid,clock,readyWindow,initial,actor,verify,Ready(expected,nonce),true);
                Window prior=readyWindow;
                for(int phase=1;phase<=8;phase++){
                    Received get=Read(pipe,parentPid,clock,prior,actor,verify);Window request=new Window(get.StartFloor,0);
                    // Strictly parse before the genuine actor-clock cutoff;
                    // no caller-supplied timestamp or additional GPU query.
                    C.ParseGet(get.Bytes,Wire(expected),phase,state.PreviousSequence);G.Binding observed=observe();long cutoff=actor.CaptureStageRequestCutoff();
                    RequireWindow(prior,clock);RequireWindow(request,clock);state.AcceptGet(get.Bytes,clock.Now(true),cutoff,observed);
                    int remaining=Math.Min(4000,request.Remaining(clock.Now(true))-1);Check(remaining>0);
                    var receipt=actor.WaitForFreshRequest(state.PreviousSequence,remaining);observed=observe();Window liveWindow=new Window(get.StartFloor,receipt.Snapshot.AgeMs);RequireWindow(liveWindow,clock);
                    // The preceding window was checked at GET acceptance.
                    // This is a genuine next phase, not renewal of that sample.
                    byte[] live=state.EncodeLive(receipt,clock.Now(true),observed);Write(pipe,parentPid,clock,liveWindow,null,actor,verify,live,true);prior=liveWindow;
                }
                Received stop=Read(pipe,parentPid,clock,prior,actor,verify);Window stopRequest=new Window(stop.StartFloor,0);G.Binding stopPins=observe();RequireWindow(prior,clock);RequireWindow(stopRequest,clock);state.AcceptStop(stop.Bytes,clock.Now(true),stopPins);
                // Exactly one actual normal watchdog stop; a late result
                // cannot renew the pre-existing final-phase observation.
                var report=actor.StopAndReportNormalObservation();G.Binding finalPins=observe();Window finalWindow=new Window(stop.StartFloor,report.LastSampleAgeMs);
                RequireWindow(prior,clock);RequireWindow(finalWindow,clock);byte[] final=state.EncodeFinal(report,clock.Now(true),finalPins);
                Check(state.TerminalFrameEncoded);Write(pipe,parentPid,clock,finalWindow,prior,actor,verify,final,false);
                // Parent closes this retained channel after high-channel
                // close. No ACK, extra byte, reopen, or native exit claim.
                var closeWindow=new Window(clock.Now(false),0);byte[] extra=new byte[512];
                for(;;){
                    RequireWindow(prior,clock);RequireWindow(finalWindow,clock);RequireWindow(closeWindow,clock);uint n;bool ok=ReadFile(pipe,extra,(uint)extra.Length,out n,IntPtr.Zero);int error=ok?0:Marshal.GetLastWin32Error();
                    if(ClassifyFinalClose(ok,n,error)==1){observe();RequireWindow(prior,clock);RequireWindow(finalWindow,clock);RequireWindow(closeWindow,clock);break;}
                    // ERROR_NO_DATA can race the expected disconnect between
                    // read and a peer query. Keep this same handle, reobserve
                    // retained processes, and require the exact broken-pipe
                    // read; never reconnect or infer close from peer lookup.
                    observe();Thread.Sleep(10);
                }
                Check(state.TerminalFrameEncoded&&!state.AuthorizesDispatch&&!state.NativeEvidence&&!state.AuthenticatedTransport);
        }catch(Exception){if(state!=null)state.RejectTransport();if(actor!=null)actor.AbortObservation();throw;}
    }
}
