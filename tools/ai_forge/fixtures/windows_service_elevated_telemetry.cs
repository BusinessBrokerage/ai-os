// W2 component only: no Main, UAC launcher, staging, service or account mutation.
// Expected SID must come from an independently authenticated medium parent;
// a caller-provided string is not launch authorization. Do not execute elevated
// until the separate protected launch and retained-process observer are reviewed.
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Threading;

internal static class FixtureElevatedTelemetry {
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentThread();
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenThreadToken(IntPtr h,uint access,bool self,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr h,uint access,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetTokenInformation(IntPtr token,uint kind,IntPtr data,uint size,out uint used);

    static void Check(bool ok){if(!ok)throw new InvalidOperationException("W2 telemetry HOLD");}
    static bool LocalSid(string sid){
        if(sid==null||sid.Length>80||!Regex.IsMatch(sid,@"\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z"))return false;
        try{return new SecurityIdentifier(sid).Value==sid;}catch(ArgumentException){return false;}
    }

    // Only identity acceptance, never permission to start work.
    internal static void RequireHighFacts(int pointerSize,int session,bool noThreadToken,
        uint elevation,uint elevationType,uint integrity,bool enabledAdmin,string sid,string expectedSid){
        Check(pointerSize==8&&session>0&&noThreadToken&&elevation==1&&elevationType==2&&
            integrity==12288&&enabledAdmin&&LocalSid(sid)&&LocalSid(expectedSid)&&
            String.Equals(sid,expectedSid,StringComparison.Ordinal));
    }

    static uint Scalar(IntPtr token,uint kind){
        IntPtr p=Marshal.AllocHGlobal(4);
        try{uint used;Check(GetTokenInformation(token,kind,p,4,out used)&&used==4);return unchecked((uint)Marshal.ReadInt32(p));}
        finally{Marshal.FreeHGlobal(p);}
    }

    internal static uint ParseIntegrity(IntPtr data,uint used){
        Check(data!=IntPtr.Zero&&used>=IntPtr.Size+12&&used<=4096);
        IntPtr sid=Marshal.ReadIntPtr(data);
        ulong start=unchecked((ulong)data.ToInt64()),addr=unchecked((ulong)sid.ToInt64());
        Check(addr>=start);
        ulong offset=addr-start;
        Check(offset>=(ulong)Marshal.SizeOf(typeof(Label))&&offset<=used-12u&&offset%4==0);
        Check(Marshal.ReadByte(sid,0)==1&&Marshal.ReadByte(sid,1)==1);
        for(int i=2;i<7;i++)Check(Marshal.ReadByte(sid,i)==0);
        Check(Marshal.ReadByte(sid,7)==16);
        return unchecked((uint)Marshal.ReadInt32(sid,8));
    }
    [StructLayout(LayoutKind.Sequential)] struct Label { public IntPtr Sid; public uint Attributes; }
    static uint Integrity(IntPtr token){
        uint length;Check(!GetTokenInformation(token,25,IntPtr.Zero,0,out length)&&
            Marshal.GetLastWin32Error()==122&&length>=IntPtr.Size+12&&length<=4096);
        IntPtr p=Marshal.AllocHGlobal((int)length);
        try{uint used;Check(GetTokenInformation(token,25,p,length,out used)&&used<=length);return ParseIntegrity(p,used);}
        finally{Marshal.FreeHGlobal(p);}
    }

    internal static void RequireCurrentHigh(string expectedSid){
        // Never duplicate tokens, enable privileges or accept impersonation.
        IntPtr thread;
        if(OpenThreadToken(GetCurrentThread(),8,true,out thread)){
            CloseHandle(thread);Check(false);
        }
        Check(Marshal.GetLastWin32Error()==1008);
        using(Process process=Process.GetCurrentProcess()){
            IntPtr token;Check(OpenProcessToken(process.Handle,8,out token));
            try{
                using(WindowsIdentity identity=new WindowsIdentity(token)){
                    RequireHighFacts(IntPtr.Size,process.SessionId,true,Scalar(token,20),Scalar(token,18),
                        Integrity(token),FixtureTokenGroups.HasEnabledAdministrator(token),
                        identity.User==null?null:identity.User.Value,expectedSid);
                }
            }finally{Check(CloseHandle(token));}
        }
    }

    internal static void RequireReport(ServiceFixtureWatchdog.Report report){
        Check(report!=null&&report.ObservationOK&&report.WatchdogExited&&report.Failure==null&&
            report.Decision=="HOLD"&&!report.AuthorizesDispatch&&!report.InventoryVerified&&
            report.Samples>=3&&report.Samples<=241&&report.ElapsedMs>=4000&&report.ElapsedMs<240000&&
            report.LastSampleAgeMs>=0&&report.LastSampleAgeMs<5000&&report.LastSampleAgeMs<=report.ElapsedMs&&
            ServiceHostGuard.FitsSetupCeilings(report.SampledPeakRamMiB,report.MinimumAvailableMiB,
                report.MinimumCommitMiB,report.SampledPeakVramMiB));
    }

    // Not an entrypoint. A future pinned W2 launcher must independently verify
    // same-account high process identity and exit; this report alone is not proof.
    internal static ServiceFixtureWatchdog.Report Observe(string expectedSid){
        RequireCurrentHigh(expectedSid);
        ServiceHostGuard.RequireFreshSetup();
        using(var watchdog=ServiceFixtureWatchdog.Begin()){
            for(int i=0;i<4;i++){Thread.Sleep(1000);watchdog.RequireHealthy();}
            var report=watchdog.StopAndReport();
            RequireReport(report);
            RequireCurrentHigh(expectedSid);
            return report;
        }
    }
}
