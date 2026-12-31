// Dedicated compile-only OBS8 medium actor entry. Not staged or authorized.
// No process launch, elevation, service/account/stage operation or dispatch.
using System;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
using P=FixtureW3BParentConsent;

internal static class FixtureW3BObs8ActorEntryDraft {
    internal const int IntentionalObservationHold=46,FailureHold=47;
    [DllImport("kernel32.dll",SetLastError=true)]static extern SafeWaitHandle OpenProcess(uint rights,bool inherit,uint pid);
    internal sealed class Args {
        internal readonly string Run,ManifestSha,ActorSha,BootstrapSha,Sid;internal readonly uint ParentPid,Session;internal readonly ulong ParentBirth;
        internal Args(string run,string manifest,string actor,string bootstrap,uint pid,ulong birth,uint session,string sid){Run=run;ManifestSha=manifest;ActorSha=actor;BootstrapSha=bootstrap;ParentPid=pid;ParentBirth=birth;Session=session;Sid=sid;}
    }
    static void Check(bool yes){if(!yes)throw new InvalidOperationException("OBS8 actor entry HOLD");}
    static bool Hex(string value,int length){return value!=null&&value.Length==length&&Regex.IsMatch(value,@"\A[0-9a-f]+\z")&&value!=new string('0',length);}
    static bool Number(string value,out ulong number){return UInt64.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out number)&&number>0&&number.ToString(CultureInfo.InvariantCulture)==value;}
    static bool Sid(string value){if(value==null||value.Length>80||!Regex.IsMatch(value,@"\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z"))return false;try{return new SecurityIdentifier(value).Value==value;}catch(ArgumentException){return false;}}
    internal static Args Parse(string[] argv){return ParseCore(argv,false);}
    internal static Args ParseLifecycle(string[] argv){return ParseCore(argv,true);}
    static Args ParseCore(string[] argv,bool lifecycle){
        ulong pid=0,birth=0,session=0;Check(argv!=null&&argv.Length==9&&argv[0]==(lifecycle?"--lifecycle-actor":"--obs8-actor")&&Hex(argv[1],32)&&Hex(argv[2],64)&&Hex(argv[3],64)&&Hex(argv[4],64)&&
            Number(argv[5],out pid)&&pid<=UInt32.MaxValue&&Number(argv[6],out birth)&&Number(argv[7],out session)&&session<=UInt32.MaxValue&&Sid(argv[8]));
        return new Args(argv[1],argv[2],argv[3],argv[4],(uint)pid,birth,(uint)session,argv[8]);
    }
    public static int Main(string[] argv){return RunCore(argv,false);}
    internal static int RunLifecycleActor(string[] argv){return RunCore(argv,true);}
    static int RunCore(string[] argv,bool lifecycle){
        try{Args a=ParseCore(argv,lifecycle);
            using(FixtureW3BManifestV2 manifest=lifecycle?FixtureW3BManifestV2.OpenLifecycleActor(a.ManifestSha,a.BootstrapSha):FixtureW3BManifestV2.OpenObs8(a.ManifestSha,a.BootstrapSha)){
                Check((lifecycle?manifest.IsLifecycleActor:manifest.IsObs8)&&manifest.Run==a.Run&&manifest.ImageSha256==a.ActorSha);manifest.Verify();
                P.Pin self;using(Process current=Process.GetCurrentProcess())self=P.Observe(current.Handle,manifest.Image,false,a.Sid);
                Check(self.Session==a.Session&&self.Pid!=a.ParentPid&&self.Birth>=a.ParentBirth);
                // Exactly one retained parent query/sync handle. Independently
                // observe actual birth/token/path instead of trusting argv PID.
                using(SafeWaitHandle parent=OpenProcess(0x00101000,false,a.ParentPid)){
                    Check(parent!=null&&!parent.IsInvalid&&!parent.IsClosed);bool retained=false;
                    try{parent.DangerousAddRef(ref retained);Check(retained);P.Pin observed=P.Observe(parent.DangerousGetHandle(),manifest.BootstrapImage,false,a.Sid);
                        Check(observed.Pid==a.ParentPid&&observed.Birth==a.ParentBirth&&observed.Session==a.Session&&observed.Sid==self.Sid);manifest.Verify();
                        using(NormalSamplingActorDraft actor=NormalSamplingActorDraft.Begin(manifest,a.Run,a.ActorSha,a.Sid)){
                            Check(P.Same(actor.Identity,self));if(lifecycle)FixtureW3BObs8ActorIpcDraft.ExchangeLifecycleSetupAndStage(manifest,actor,parent,observed);else FixtureW3BObs8ActorIpcDraft.ExchangeSetupAndStage(manifest,actor,parent,observed);
                        }
                    }finally{if(retained)parent.DangerousRelease();}
                }
                manifest.Verify();
            }
            // Observation-only intentional HOLD; outer must independently
            // validate actual retained process exit, absence and evidence.
            return IntentionalObservationHold;
        }catch(Exception){return FailureHold;}
    }
}

// Separate explicit /main for future reviewed lifecycle actor package only.
internal static class FixtureW3BLifecycleActorEntryDraft {
    public static int Main(string[] argv){return FixtureW3BObs8ActorEntryDraft.RunLifecycleActor(argv);}
}
