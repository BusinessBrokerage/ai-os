// Opt-in normal-user telemetry preflight only. Compile using the inbox x64
// Framework compiler with windows_service_host_guard.cs and
// windows_service_host_watchdog.cs. No service, account, UAC, or model code.
using System;
using System.Diagnostics;
using System.Security.Principal;
using System.Threading;

internal static class FixtureReadOnlyProbe {
    public static int Main(string[] args){
        if(args==null||args.Length!=1||args[0]!="--readonly")return 2;
        string phase="identity";
        try{
            using(WindowsIdentity identity=WindowsIdentity.GetCurrent())
            using(Process process=Process.GetCurrentProcess()){
                if(IntPtr.Size!=8||process.SessionId==0||
                    new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new InvalidOperationException("interactive normal user required");
            }
            phase="single_sample";
            var sample=ServiceHostGuard.RequireFreshSetup();
            Console.WriteLine("SAMPLE ram_mib={0} vram_mib={1} available_mib={2} commit_mib={3} elapsed_ms={4}",
                sample.RamUsedMiB,sample.VramUsedMiB,sample.PhysicalAvailableMiB,sample.CommitAvailableMiB,sample.SampleElapsedMs);
            phase="watchdog_start";
            using(var watchdog=ServiceFixtureWatchdog.Begin()){
                phase="watchdog_sample";
                for(int i=0;i<4;i++){Thread.Sleep(1000);watchdog.RequireHealthy();}
                phase="watchdog_stop";
                var report=watchdog.StopAndReport();
                if(!report.ObservationOK||!report.WatchdogExited||report.Samples<3||
                   report.AuthorizesDispatch||report.InventoryVerified)
                    throw new InvalidOperationException("watchdog evidence incomplete");
                Console.WriteLine("WATCHDOG PASS samples={0} peak_ram_mib={1} peak_vram_mib={2} min_available_mib={3} min_commit_mib={4} elapsed_ms={5} dispatch=false",
                    report.Samples,report.SampledPeakRamMiB,report.SampledPeakVramMiB,report.MinimumAvailableMiB,report.MinimumCommitMiB,report.ElapsedMs);
            }
            return 0;
        }catch(Exception){
            // Closed phase only, never raw exception text or identifiers.
            Console.Error.WriteLine("READONLY HOLD phase="+phase);
            return 1;
        }
    }
}
