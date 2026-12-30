// REVIEW-ONLY normal actor entrypoint. No native launch/elevation/SCM/account
// or dispatch path. Build a separately approved normal-only stage-control.exe
// artifact, NOT a W3B staging controller. The retained manifest/IPC identities
// must bind the native parent; the result is normal observation-only HOLD.
using System;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
using P=FixtureW3BParentConsent;
internal static class NormalSamplingActorEntryDraft {
    internal const int IntentionalObservationHold=46,FailureHold=47;
    [DllImport("kernel32.dll",SetLastError=true)]static extern SafeWaitHandle OpenProcess(uint rights,bool inherit,uint pid);
    internal sealed class Args {
        internal readonly string Run,ManifestSha,ActorSha,BootstrapSha,Sid;internal readonly uint ParentPid,Session;internal readonly ulong ParentBirth;
        internal Args(string run,string manifest,string actor,string bootstrap,uint pid,ulong birth,uint session,string sid){Run=run;ManifestSha=manifest;ActorSha=actor;BootstrapSha=bootstrap;ParentPid=pid;ParentBirth=birth;Session=session;Sid=sid;}
    }
    static void Check(bool yes){if(!yes)throw new InvalidOperationException("normal-only sampling entry HOLD");}
    static bool Hex(string value,int length){return value!=null&&value.Length==length&&Regex.IsMatch(value,@"\A[0-9a-f]+\z")&&value!=new string('0',length);}
    static bool Number(string value,out ulong number){return UInt64.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out number)&&number>0&&number.ToString(CultureInfo.InvariantCulture)==value;}
    static bool Sid(string value){if(value==null||value.Length>80||!Regex.IsMatch(value,@"\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z"))return false;try{return new SecurityIdentifier(value).Value==value;}catch(ArgumentException){return false;}}
    internal static Args Parse(string[] argv){
        ulong pid=0,birth=0,session=0;Check(argv!=null&&argv.Length==9&&argv[0]=="--normal-sampling"&&Hex(argv[1],32)&&Hex(argv[2],64)&&Hex(argv[3],64)&&Hex(argv[4],64)&&
            Number(argv[5],out pid)&&pid<=UInt32.MaxValue&&Number(argv[6],out birth)&&Number(argv[7],out session)&&session<=UInt32.MaxValue&&Sid(argv[8]));
        return new Args(argv[1],argv[2],argv[3],argv[4],(uint)pid,birth,(uint)session,argv[8]);
    }
    public static int Main(string[] argv){
        try{Args a=Parse(argv);
            using(FixtureW3BManifestV2 manifest=FixtureW3BManifestV2.Open(a.ManifestSha,a.BootstrapSha)){
                Check(manifest.Run==a.Run&&manifest.ImageSha256==a.ActorSha);manifest.Verify();
                // Verify actual current medium token before the first probe.
                P.Pin self;using(Process current=Process.GetCurrentProcess())self=P.Observe(current.Handle,manifest.Image,false,a.Sid);
                Check(self.Session==a.Session&&self.Pid!=a.ParentPid&&self.Birth>=a.ParentBirth);
                // Exactly one retained parent open, query/synchronize only.
                // No PID reopening or token manipulation; parent is the exact
                // protected native bootstrap image from the same manifest.
                using(SafeWaitHandle parent=OpenProcess(0x00101000,false,a.ParentPid)){
                    Check(parent!=null&&!parent.IsInvalid&&!parent.IsClosed);bool retained=false;
                    try{parent.DangerousAddRef(ref retained);Check(retained);P.Pin observed=P.Observe(parent.DangerousGetHandle(),manifest.BootstrapImage,false,a.Sid);
                        Check(observed.Pid==a.ParentPid&&observed.Birth==a.ParentBirth&&observed.Session==a.Session&&observed.Sid==self.Sid);manifest.Verify();
                        using(NormalSamplingActorDraft actor=NormalSamplingActorDraft.Begin(manifest,a.Run,a.ActorSha,a.Sid)){
                            Check(P.Same(actor.Identity,self));NormalSamplingActorIpcDraft.Exchange(manifest,actor,parent,observed);
                        }
                    }finally{if(retained)parent.DangerousRelease();}
                }
                manifest.Verify();
            }
            // Report only the bounded normal observation exchange completed.
            // No canary exit, resource authority, cleanup or dispatch claim.
            return IntentionalObservationHold;
        }catch(Exception){return FailureHold;}
    }
}
