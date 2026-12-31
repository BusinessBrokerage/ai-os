// Strict compile-only child entry. No native dispatch, startup, stage mutation or IPC.
using System;
using System.Globalization;
using System.Security.Principal;
using System.Text.RegularExpressions;
internal static class FixtureW3BLifecycleChildEntryDraft {
    internal const bool NativeActivationEnabled=false,TerminalVerifierIntegrated=false;
    internal const int FailureHold=47;
    internal sealed class Args {
        internal readonly string Run,ManifestSha,ActorSha,ChildSha,FixtureSha,BootstrapSha,Sid;
        internal readonly uint ParentPid,ActorPid,HighPid,Session;
        internal readonly ulong ParentBirth,ActorBirth,HighBirth,OverallFloor,HandoffFloor;
        internal Args(string[] a,uint parent,ulong pb,uint actor,ulong ab,uint high,ulong hb,uint session,ulong born,ulong handoff){
            Run=a[1];ManifestSha=a[2];ActorSha=a[3];ChildSha=a[4];FixtureSha=a[5];BootstrapSha=a[6];Sid=a[14];ParentPid=parent;ParentBirth=pb;ActorPid=actor;ActorBirth=ab;HighPid=high;HighBirth=hb;Session=session;OverallFloor=born;HandoffFloor=handoff;
        }
        internal bool Matches(FixtureW3BManifestV2 m){return m!=null&&m.IsLifecycleChild&&!m.IsLifecycleActor&&!m.IsObs8&&Run==m.Run&&ManifestSha==m.ManifestSha256&&ActorSha==m.ImageSha256&&ChildSha==m.LifecycleControllerSha256&&FixtureSha==m.FixtureSha256&&BootstrapSha==m.BootstrapSha256;}
    }
    static void Check(bool yes){if(!yes)throw new InvalidOperationException("lifecycle child HOLD");}
    static bool Hex(string value,int length){return value!=null&&value.Length==length&&Regex.IsMatch(value,@"\A[0-9a-f]+\z")&&value!=new string('0',length);}
    static ulong N(string value){ulong n;Check(UInt64.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out n)&&n>0&&n.ToString(CultureInfo.InvariantCulture)==value);return n;}
    static uint Pid(string s){ulong n=N(s);Check(n<=UInt32.MaxValue);return (uint)n;}
    static bool Sid(string value){if(value==null||value.Length>80||!Regex.IsMatch(value,@"\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z"))return false;try{return new SecurityIdentifier(value).Value==value;}catch(ArgumentException){return false;}}
    internal static Args Parse(string[] argv){
        Check(argv!=null&&argv.Length==17&&argv[0]=="--lifecycle-child"&&Hex(argv[1],32)&&Sid(argv[14]));
        var hashes=new System.Collections.Generic.HashSet<string>(StringComparer.Ordinal);for(int i=2;i<=6;i++)Check(Hex(argv[i],64)&&hashes.Add(argv[i]));
        uint p=Pid(argv[7]),a=Pid(argv[9]),h=Pid(argv[11]),s=Pid(argv[13]);ulong pb=N(argv[8]),ab=N(argv[10]),hb=N(argv[12]),b=N(argv[15]),w=N(argv[16]);
        Check(p!=a&&p!=h&&a!=h&&pb<=ab&&ab<=hb&&w>=b&&w-b<240000&&w<=(ulong)Int64.MaxValue);
        return new Args(argv,p,pb,a,ab,h,hb,s,b,w);
    }
    // Gate executes before ANY protected path read, sensor, IPC or stage call.
    // No compile-only placeholder reports success, and no caller can supply a permit.
    internal static void RequireDisabledBoundary(){Check(NativeActivationEnabled&&TerminalVerifierIntegrated);}
    public static int Main(string[] argv){try{Args a=Parse(argv);RequireDisabledBoundary();
        using(FixtureW3BManifestV2 m=FixtureW3BManifestV2.OpenLifecycleChild(a.ManifestSha,a.BootstrapSha)){Check(a.Matches(m));m.Verify();}
        // Missing authenticated native child transport and actual terminal path.
        return FailureHold;
    }catch(Exception){return FailureHold;}}
}
