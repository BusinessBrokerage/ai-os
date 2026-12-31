// Source-only exact normal actor. Future separately approved artifact bundle
// must build ONLY normal sampling code as stage-control.exe (V2 envelope),
// not the stage controller. No Main, IPC, elevation, dispatch or stage action.
using System;
using System.Diagnostics;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Threading;
internal sealed class NormalSamplingActorDraft : IDisposable {
    readonly FixtureW3BManifestV2 manifest;readonly string run,expectedActorSha,expectedSid;
    readonly FixtureW3BParentConsent.Pin self;readonly NormalSamplingWatchdog watchdog;
    int sequence;long started=-1;bool stopped,disposed,failed,watchdogDisposeAttempted;
    int setupSequence,setupCount;long setupStarted=-1;bool setupSealed;
    // Future stage transport needs the real actor-clock cutoff, not a value
    // reconstructed from the later sample. This immutable, nonauthorizing
    // pair validates the same bounded request that existing canary uses.
    internal sealed class RequestSnapshot {
        internal readonly long RequestCutoffMs;
        internal readonly NormalSamplingLiveSnapshot Snapshot;
        internal readonly string Decision="HOLD";
        internal readonly bool AuthorizesDispatch=false,InventoryVerified=false,NativeEvidence=false;
        internal RequestSnapshot(NormalSamplingLiveSnapshot snapshot,int previousSequence,long previousStartedMs,long transferElapsedMs,long requestCutoffMs){
            NormalSamplingLiveSnapshot.RequireRequestFresh(snapshot,previousSequence,previousStartedMs,transferElapsedMs,requestCutoffMs);
            Snapshot=snapshot;RequestCutoffMs=requestCutoffMs;
        }
    }
    static void Check(bool ok){if(!ok)throw new InvalidOperationException("normal-only sampling HOLD");}
    void RequirePin(){
        Check(!disposed&&!stopped&&!failed&&manifest.Run==run&&manifest.ImageSha256==expectedActorSha);manifest.Verify();
        using(Process current=Process.GetCurrentProcess()){
            var observed=FixtureW3BParentConsent.Observe(current.Handle,manifest.Image,false,expectedSid);
            Check(FixtureW3BParentConsent.Same(self,observed));
        }manifest.Verify();
    }
    static bool CanonicalSid(string sid){
        if(sid==null||sid.Length>80||!Regex.IsMatch(sid,@"\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z"))return false;
        try{return new SecurityIdentifier(sid).Value==sid;}catch(ArgumentException){return false;}
    }
    void DisposeWatchdogOnce(){if(watchdogDisposeAttempted)return;watchdogDisposeAttempted=true;if(watchdog!=null)watchdog.Dispose();}
    void LatchFailure(){failed=true;try{DisposeWatchdogOnce();}catch(Exception){/* cleanup unresolved; never report exit or revive */}}
    NormalSamplingActorDraft(FixtureW3BManifestV2 protectedManifest,string approvedRun,string independentlyApprovedActorSha,string independentlyApprovedSid){
        Check(protectedManifest!=null&&protectedManifest.Run==approvedRun&&protectedManifest.ImageSha256==independentlyApprovedActorSha&&CanonicalSid(independentlyApprovedSid));
        manifest=protectedManifest;run=approvedRun;expectedActorSha=independentlyApprovedActorSha;expectedSid=independentlyApprovedSid;
        manifest.Verify();using(Process current=Process.GetCurrentProcess())self=FixtureW3BParentConsent.Observe(current.Handle,manifest.Image,false,expectedSid);
        RequirePin();watchdog=NormalSamplingWatchdog.Begin();try{RequirePin();}catch{LatchFailure();throw;}
    }
    internal static NormalSamplingActorDraft Begin(FixtureW3BManifestV2 manifest,string run,string actorSha,string sid){return new NormalSamplingActorDraft(manifest,run,actorSha,sid);}
    // Exact read-only phase request; consumer must wait for a genuinely new
    // sequence, not relabel a previous sample. No additional nvidia-smi child.
    internal FixtureW3BParentConsent.Pin Identity {get{return self;}}
    internal void AbortObservation(){LatchFailure();}
    internal void RequireSamplingHealthy(){try{Check(!failed&&!disposed&&!stopped);watchdog.RequireHealthy();}catch(Exception){LatchFailure();throw;}}
    // OBS8 only: separate cutoff before accepting its GET, not a sample or sequence mutation.
    internal long CaptureStageRequestCutoff(){
        try{Check(manifest.IsStageObservation&&setupSealed);RequirePin();return watchdog.CaptureRequestCutoff();}
        catch(Exception){LatchFailure();throw;}
    }
    internal NormalSamplingLiveSnapshot ReadLive(){return WaitForFreshLive(sequence,4000);}
    internal NormalSamplingLiveSnapshot WaitForFreshLive(int requestedPrevious,int maxWaitMs){
        // Preserve the deployed canary frame/API shape; future stage-only
        // consumers can take the bound pair instead of losing its cutoff.
        return WaitForFreshRequest(requestedPrevious,maxWaitMs).Snapshot;
    }
    // Two OBS8-only setup requests (pre-UAC and post-UAC) share the
    // existing watchdog, but never mutate the stage protocol sequence.
    internal RequestSnapshot WaitForFreshSetupRequest(int requestedPrevious,int maxWaitMs){
        try{Check(manifest.IsStageObservation&&!setupSealed&&setupCount<2&&sequence==0&&requestedPrevious==setupSequence);
            var receipt=WaitForFreshPair(setupSequence,setupStarted,maxWaitMs);
            setupSequence=receipt.Snapshot.Sequence;setupStarted=receipt.Snapshot.StartedMs;setupCount++;return receipt;
        }catch(Exception){LatchFailure();throw;}
    }
    internal int SetupPreviousSequence {get{return setupSequence;}}
    internal void SealObs8Setup(){
        try{Check(manifest.IsStageObservation&&!setupSealed&&setupCount==2&&setupSequence>=2&&setupStarted>=0&&sequence==0);RequirePin();watchdog.RequireHealthy();setupSealed=true;}
        catch(Exception){LatchFailure();throw;}
    }
    internal RequestSnapshot WaitForFreshRequest(int requestedPrevious,int maxWaitMs){
        try{Check(requestedPrevious==sequence&&(!manifest.IsStageObservation||setupSealed));
            // OBS8 first stage GET still names sequence zero, but the actual
            // sample must be strictly newer than the two setup observations.
            int baseline=manifest.IsStageObservation&&sequence==0?setupSequence:sequence;
            long baselineStart=manifest.IsStageObservation&&sequence==0?setupStarted:started;
            var receipt=WaitForFreshPair(baseline,baselineStart,maxWaitMs);
            sequence=receipt.Snapshot.Sequence;started=receipt.Snapshot.StartedMs;return receipt;
        }catch(Exception){LatchFailure();throw;}
    }
    RequestSnapshot WaitForFreshPair(int baseline,long baselineStart,int maxWaitMs){
        Check(maxWaitMs>0&&maxWaitMs<=4000);var clock=Stopwatch.StartNew();
        long cutoff=watchdog.CaptureRequestCutoff();RequirePin();int seen=baseline;long seenStart=baselineStart;
        for(;;){Check(clock.ElapsedMilliseconds<maxWaitMs);var snapshot=watchdog.ReadLive();
            Check(snapshot.Sequence>=seen&&(snapshot.Sequence==seen?snapshot.StartedMs==seenStart:snapshot.StartedMs>seenStart));
            seen=snapshot.Sequence;seenStart=snapshot.StartedMs;
            if(snapshot.Sequence>baseline&&snapshot.StartedMs>=cutoff){RequirePin();Check(clock.ElapsedMilliseconds<maxWaitMs);
                return new RequestSnapshot(snapshot,baseline,baselineStart,clock.ElapsedMilliseconds,cutoff);}
            // Wait for next genuine watchdog sample, no additional query.
            Thread.Sleep(25);
        }
    }
    // Ends observation only. The caller must independently verify its retained
    // canary exit and cleanup; this report cannot establish either fact.
    internal NormalSamplingWatchdog.Report StopAndReportNormalObservation(){
        try{RequirePin();stopped=true;var report=watchdog.StopAndReport();
            Check(report!=null&&report.ObservationOK&&report.WatchdogExited&&report.Failure==null&&report.Decision=="HOLD"&&!report.AuthorizesDispatch&&!report.InventoryVerified&&
                report.Samples>=3&&report.Samples<=241&&report.ElapsedMs>=4000&&report.ElapsedMs<240000&&report.LastSampleAgeMs>=0&&report.LastSampleAgeMs<5000&&
                ServiceHostGuard.FitsSetupCeilings(report.SampledPeakRamMiB,report.MinimumAvailableMiB,report.MinimumCommitMiB,report.SampledPeakVramMiB));
            manifest.Verify();using(Process current=Process.GetCurrentProcess())Check(FixtureW3BParentConsent.Same(self,FixtureW3BParentConsent.Observe(current.Handle,manifest.Image,false,expectedSid)));manifest.Verify();return report;
        }catch(Exception){LatchFailure();throw;}
    }
    public void Dispose(){if(disposed)return;disposed=true;try{DisposeWatchdogOnce();}catch(Exception){failed=true;throw;}/* caller owns manifest leases */}
}
