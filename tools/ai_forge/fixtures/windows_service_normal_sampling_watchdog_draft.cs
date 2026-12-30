// Normal-only sampling actor draft copied from W2 watchdog; no Main/launch.
// Compile with service-host-guard-draft.cs. No Main or automatic operations.
// No service/account mutation. Existing fixed W2 query is the only worker.
using System;
using System.Diagnostics;
using System.Threading;

internal sealed class NormalSamplingWatchdog : IDisposable {
    const int PeriodMs=1000, MaxAgeMs=5000, TotalDeadlineMs=240000, JoinMs=10000;
    const int MaxSamples=241;
    readonly object gate=new object();
    readonly ManualResetEvent stopping=new ManualResetEvent(false);
    readonly Stopwatch clock=Stopwatch.StartNew();
    Thread worker;
    bool stopped,disposed;
    string failure;
    long lastStarted=-1;
    int count;
    ulong peakRam,peakVram,minAvailable=UInt64.MaxValue,minCommit=UInt64.MaxValue;

    public sealed class Report {
        public readonly bool ObservationOK,WatchdogExited;
        public readonly string Failure,Decision="HOLD";
        public readonly bool AuthorizesDispatch=false,InventoryVerified=false;
        public readonly int Samples;
        public readonly ulong SampledPeakRamMiB,SampledPeakVramMiB,MinimumAvailableMiB,MinimumCommitMiB;
        public readonly long ElapsedMs,LastSampleAgeMs;
        internal Report(bool ok,bool exited,string failure,int samples,ulong ram,ulong vram,
                        ulong available,ulong commit,long elapsed,long age) {
            ObservationOK=ok;WatchdogExited=exited;Failure=failure;Samples=samples;
            SampledPeakRamMiB=ram;SampledPeakVramMiB=vram;MinimumAvailableMiB=available;
            MinimumCommitMiB=commit;ElapsedMs=elapsed;LastSampleAgeMs=age;
        }
    }

    NormalSamplingWatchdog(){}
    void FailLocked(string why) {
        if(failure==null)failure=why; // never clear failure after later observations
        stopping.Set();
    }
    void CheckClockLocked() {
        long now=clock.ElapsedMilliseconds;
        if(now>=TotalDeadlineMs)FailLocked("fixture_deadline");
        else if(lastStarted>=0 && now-lastStarted>=MaxAgeMs)FailLocked("sample_stale");
    }
    void Sample() {
        long started=clock.ElapsedMilliseconds;
        // A new sample cannot revive an earlier stale window or dead controller.
        lock(gate) {
            CheckClockLocked();
            if(failure!=null)return;
        }
        ServiceHostGuard.Observation observation;
        try {observation=ServiceHostGuard.RequireFreshSetup();}
        catch(Exception) {
            lock(gate)FailLocked("resource_observation_or_headroom_hold");
            return;
        }
        lock(gate) {
            long now=clock.ElapsedMilliseconds;
            // Do not accept slow or concurrently stale samples.
            if(now-started>=MaxAgeMs || now>=TotalDeadlineMs || count>=MaxSamples
                || (lastStarted>=0 && now-lastStarted>=MaxAgeMs)) {
                FailLocked("sample_stale_or_deadline");return;
            }
            if(failure!=null)return;
            lastStarted=started;count++;
            peakRam=Math.Max(peakRam,observation.RamUsedMiB);
            peakVram=Math.Max(peakVram,observation.VramUsedMiB);
            minAvailable=Math.Min(minAvailable,observation.PhysicalAvailableMiB);
            minCommit=Math.Min(minCommit,observation.CommitAvailableMiB);
        }
    }
    void Loop() {
        try {
            while(!stopping.WaitOne(PeriodMs)) {
                Sample();
                if(stopping.WaitOne(0))break;
            }
        } catch(Exception) {
            lock(gate)FailLocked("watchdog_worker_failed");
        }
    }
    // Establish the setup sample BEFORE launching any fixture mutation.
    public static NormalSamplingWatchdog Begin() {
        NormalSamplingWatchdog watchdog=new NormalSamplingWatchdog();
        try {
            watchdog.Sample();
            watchdog.RequireHealthy();
            watchdog.worker=new Thread(watchdog.Loop);
            watchdog.worker.IsBackground=true;
            watchdog.worker.Start();
            return watchdog;
        }catch{watchdog.Dispose();throw;}
    }
    // Call before every mutating fixture step and during bounded waits; on
    // failure stop new steps and execute controller-owned cleanup only.
    public void RequireHealthy() {
        lock(gate) {
            if(disposed || stopped)throw new InvalidOperationException("watchdog unavailable");
            CheckClockLocked();
            if(failure!=null || count==0 || stopping.WaitOne(0))
                throw new InvalidOperationException("fixture resource HOLD");
        }
    }
    // Live snapshot reads the existing locked state, never runs another GPU
    // query and never stops/restarts the watchdog. Latched errors stay fatal.
    // Capture request cutoff in the SAME monotonic clock as Sample().
    internal long CaptureRequestCutoff(){
        lock(gate){if(disposed||stopped)throw new InvalidOperationException("normal sampling unavailable");CheckClockLocked();
            if(failure!=null||count==0||lastStarted<0||stopping.WaitOne(0))throw new InvalidOperationException("normal sampling HOLD");return clock.ElapsedMilliseconds;}
    }
    internal NormalSamplingLiveSnapshot ReadLive(){
        lock(gate){
            if(disposed||stopped)throw new InvalidOperationException("normal sampling unavailable");
            CheckClockLocked();long now=clock.ElapsedMilliseconds;
            if(failure!=null||count==0||lastStarted<0||stopping.WaitOne(0))throw new InvalidOperationException("normal sampling HOLD");
            var snapshot=new NormalSamplingLiveSnapshot(count,lastStarted,now,now-lastStarted,peakRam,peakVram,minAvailable,minCommit,false);
            try{NormalSamplingLiveSnapshot.RequireFresh(snapshot,0,-1,0);return snapshot;}catch(InvalidOperationException){FailLocked("live_snapshot_stale_or_invalid");throw;}
        }
    }

    public bool AbortRequested {
        get {
            lock(gate) {
                if(disposed || stopped)return true;
                CheckClockLocked();
                return failure!=null || count==0 || stopping.WaitOne(0);
            }
        }
    }
    // Stop only after controller-owned cleanup. Never terminates the service,
    // account, or an arbitrary process; a stuck watchdog is unresolved HOLD.
    public Report StopAndReport() {
        lock(gate) {
            if(disposed || stopped)throw new InvalidOperationException("watchdog already stopped");
            CheckClockLocked();
            stopped=true;stopping.Set();
        }
        bool exited=worker==null || worker.Join(JoinMs);
        lock(gate) {
            if(!exited)FailLocked("watchdog_exit_unconfirmed");
            CheckClockLocked();
            long now=clock.ElapsedMilliseconds;
            return new Report(exited && failure==null && count>0,exited,failure,count,
                peakRam,peakVram,count==0?0:minAvailable,count==0?0:minCommit,
                now,lastStarted<0?-1:now-lastStarted);
        }
    }
    public void Dispose() {
        lock(gate) {
            if(disposed)return;
            disposed=true;stopping.Set();
        }
        if(worker!=null && worker.IsAlive && !worker.Join(JoinMs))
            throw new InvalidOperationException("watchdog exit unconfirmed");
        stopping.Dispose();
    }
}
