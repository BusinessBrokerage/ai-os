// Pure live sampling evidence contract. Not an admission decision or authority.
using System;
internal sealed class NormalSamplingLiveSnapshot {
    internal readonly int Sequence;
    internal readonly long StartedMs,ElapsedMs,AgeMs;
    internal readonly ulong PeakRamMiB,PeakVramMiB,MinimumAvailableMiB,MinimumCommitMiB;
    internal readonly bool FailureLatched,AuthorizesDispatch=false,InventoryVerified=false;
    internal readonly string Decision="HOLD";
    internal NormalSamplingLiveSnapshot(int sequence,long started,long elapsed,long age,ulong ram,ulong vram,ulong available,ulong commit,bool failed){
        Sequence=sequence;StartedMs=started;ElapsedMs=elapsed;AgeMs=age;PeakRamMiB=ram;PeakVramMiB=vram;MinimumAvailableMiB=available;MinimumCommitMiB=commit;FailureLatched=failed;
    }
    // Consumer supplies independently retained previous sequence/start and
    // conservative elapsed transfer/verification time. Reuse is never fresh.
    internal static void RequireFresh(NormalSamplingLiveSnapshot s,int previousSequence,long previousStartedMs,long transferElapsedMs){
        if(s==null||s.FailureLatched||s.Decision!="HOLD"||s.AuthorizesDispatch||s.InventoryVerified||previousSequence<0||previousSequence>240||previousStartedMs< -1||
            (previousSequence==0&&previousStartedMs!=-1)||(previousSequence>0&&previousStartedMs<0)||s.Sequence<=previousSequence||s.Sequence>241||s.StartedMs<=previousStartedMs||
            s.StartedMs<0||s.ElapsedMs<s.StartedMs||s.ElapsedMs>=240000||s.AgeMs!=s.ElapsedMs-s.StartedMs||s.AgeMs<0||s.AgeMs>=5000||
            transferElapsedMs<0||transferElapsedMs>=5000||s.AgeMs>=5000-transferElapsedMs||
            !ServiceHostGuard.FitsSetupCeilings(s.PeakRamMiB,s.MinimumAvailableMiB,s.MinimumCommitMiB,s.PeakVramMiB))
            throw new InvalidOperationException("normal sampling live evidence HOLD");
    }
    internal static void RequireRequestFresh(NormalSamplingLiveSnapshot sample,int previousSequence,long previousStartedMs,long transferElapsedMs,long requestCutoffMs){
        RequireFresh(sample,previousSequence,previousStartedMs,transferElapsedMs);
        if(requestCutoffMs<0||requestCutoffMs>sample.ElapsedMs||sample.StartedMs<requestCutoffMs)throw new InvalidOperationException("normal sampling predates accepted request");
    }
}
