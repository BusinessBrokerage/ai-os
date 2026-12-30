// Pure actor-side stage receipt shapes after a synthetic pinned challenge.
// No native transport, actor invocation, challenge/cleanup/exit proof or authority.
using System;
using System.Collections.Generic;
using System.Globalization;
using G=FixtureW3BStageObservationGate;
using C=StageFrameCodecV2;
using R=NormalSamplingActorDraft.RequestSnapshot;

internal sealed class FixtureW3BStageActorReceiptDraft {
    readonly G.Binding expected;readonly string[] wireBinding;
    readonly HashSet<string> nonces=new HashSet<string>(StringComparer.Ordinal);
    C.PhaseRequest pending;NormalSamplingLiveSnapshot previous;
    int nextPhase=1;bool failed,stopAccepted,terminalEncoded;string stopNonce;
    long first,last,requestAt,requestCutoff,encodedAt,remaining,stopAt;
    internal readonly string Decision="HOLD";
    internal readonly bool AuthenticatedTransport=false,NativeEvidence=false,AuthorizesDispatch=false,InventoryVerified=false;
    internal bool Failed{get{return failed;}}
    internal bool TerminalFrameEncoded{get{return !failed&&terminalEncoded;}}
    internal int PreviousSequence{get{return previous==null?0:previous.Sequence;}}
    static void Check(bool yes){if(!yes)throw new InvalidOperationException("synthetic stage actor receipt HOLD");}
    static string N(ulong n){return n.ToString(CultureInfo.InvariantCulture);}
    internal FixtureW3BStageActorReceiptDraft(G.Binding independentPins,string syntheticChallengeNonce,long startMs):this(independentPins,syntheticChallengeNonce,startMs,null){}
    // Dedicated OBS8 setup consumes four nonces before the stage challenge.
    // The stage state retains them so earlier setup values cannot be replayed.
    internal FixtureW3BStageActorReceiptDraft(G.Binding independentPins,string syntheticChallengeNonce,long startMs,IEnumerable<string> priorNonces){
        Check(independentPins!=null&&independentPins.Valid()&&C.ValidNonce(syntheticChallengeNonce)&&startMs>=0);
        expected=independentPins;wireBinding=new[]{expected.Run,expected.ManifestSha256,N(expected.Parent.Pid),N(expected.Parent.Birth),N(expected.Actor.Pid),N(expected.Actor.Birth),N(expected.Controller.Pid),N(expected.Controller.Birth)};
        if(priorNonces!=null){foreach(string nonce in priorNonces)Check(nonces.Count<4&&C.ValidNonce(nonce)&&nonces.Add(nonce));Check(nonces.Count==4);}
        Check(nonces.Add(syntheticChallengeNonce));first=last=startMs;
    }
    void RequirePinsAndClock(G.Binding observed,long now){Check(!failed&&expected.Same(observed)&&now>=last&&now-first<240000);last=now;}
    void RequireOriginalWindow(long now){Check(previous!=null&&now>=encodedAt&&now-encodedAt<remaining);}
    internal void RejectTransport(){failed=true;pending=null;}
    // The cutoff observation must be from the actor's sampling clock after
    // GET acceptance in any future native transport. Here it is synthetic.
    internal void AcceptGet(byte[] frame,long now,long actorClockCutoff,G.Binding observed){
        try{
            RequirePinsAndClock(observed,now);Check(pending==null&&nextPhase<=8&&actorClockCutoff>=0&&actorClockCutoff<240000&&PreviousSequence<241);
            if(previous!=null){RequireOriginalWindow(now);Check(actorClockCutoff>=previous.ElapsedMs);}
            var parsed=C.ParseGet(frame,wireBinding,nextPhase,PreviousSequence);Check(nonces.Add(parsed.Nonce));
            pending=parsed;requestAt=now;requestCutoff=actorClockCutoff;
        }catch(Exception){RejectTransport();throw;}
    }
    // Consumes the single retained GET, never receives a caller's phase or
    // nonce to relabel an earlier sample. In a real transport, capture clock
    // and full pins around write too; this pure result is shape evidence only.
    internal byte[] EncodeLive(R receipt,long now,G.Binding observed){
        try{
            RequirePinsAndClock(observed,now);Check(pending!=null&&receipt!=null&&receipt.Decision=="HOLD"&&!receipt.AuthorizesDispatch&&!receipt.InventoryVerified&&!receipt.NativeEvidence&&receipt.RequestCutoffMs>=requestCutoff);
            long transfer=now-requestAt;var s=receipt.Snapshot;
            NormalSamplingLiveSnapshot.RequireRequestFresh(s,PreviousSequence,previous==null?-1:previous.StartedMs,transfer,receipt.RequestCutoffMs);
            if(previous!=null)Check(receipt.RequestCutoffMs>=previous.ElapsedMs&&s.ElapsedMs>=previous.ElapsedMs&&s.PeakRamMiB>=previous.PeakRamMiB&&s.PeakVramMiB>=previous.PeakVramMiB&&s.MinimumAvailableMiB<=previous.MinimumAvailableMiB&&s.MinimumCommitMiB<=previous.MinimumCommitMiB);
            var payload=new C.LiveReceipt(pending.Phase,pending.Nonce,s.Sequence,(ulong)receipt.RequestCutoffMs,(ulong)s.StartedMs,(ulong)s.ElapsedMs,(ulong)s.AgeMs,s.PeakRamMiB,s.PeakVramMiB,s.MinimumAvailableMiB,s.MinimumCommitMiB);
            byte[] frame=C.EncodeLive(wireBinding,payload);
            previous=s;encodedAt=now;remaining=5000-transfer-s.AgeMs;pending=null;nextPhase++;return frame;
        }catch(Exception){RejectTransport();throw;}
    }
    // A validated STOP shape consumes only the actor's terminal request.
    // Controller high-final checks and actual watchdog stop are NOT performed.
    internal void AcceptStop(byte[] frame,long now,G.Binding observed){
        try{
            RequirePinsAndClock(observed,now);Check(nextPhase==9&&pending==null&&!stopAccepted&&!terminalEncoded);RequireOriginalWindow(now);
            string parsed=C.ParseStop(frame,wireBinding,PreviousSequence);Check(nonces.Add(parsed));
            stopAccepted=true;stopNonce=parsed;stopAt=now;
        }catch(Exception){RejectTransport();throw;}
    }
    // The supplied report is synthetic. Even a successful watchdog-thread
    // observation cannot certify process exit, stage cleanup, or authority.
    internal byte[] EncodeFinal(NormalSamplingWatchdog.Report report,long now,G.Binding observed){
        try{
            RequirePinsAndClock(observed,now);Check(stopAccepted&&!terminalEncoded&&report!=null&&report.ObservationOK&&report.WatchdogExited&&report.Failure==null&&report.Decision=="HOLD"&&!report.AuthorizesDispatch&&!report.InventoryVerified);
            RequireOriginalWindow(now);long transfer=now-stopAt;
            Check(report.Samples>=8&&report.Samples>=PreviousSequence&&report.Samples<=241&&report.ElapsedMs>=previous.ElapsedMs&&report.ElapsedMs>=4000&&report.ElapsedMs<240000&&
                transfer>=0&&transfer<5000&&report.LastSampleAgeMs>=0&&report.LastSampleAgeMs<5000-transfer&&report.LastSampleAgeMs<=report.ElapsedMs);
            long started=report.ElapsedMs-report.LastSampleAgeMs;
            Check((report.Samples==PreviousSequence?started==previous.StartedMs:started>previous.StartedMs)&&
                report.SampledPeakRamMiB>=previous.PeakRamMiB&&report.SampledPeakVramMiB>=previous.PeakVramMiB&&report.MinimumAvailableMiB<=previous.MinimumAvailableMiB&&report.MinimumCommitMiB<=previous.MinimumCommitMiB);
            byte[] frame=C.EncodeFinal(wireBinding,new C.FinalReceipt(stopNonce,report.Samples,(ulong)report.ElapsedMs,(ulong)report.LastSampleAgeMs,report.SampledPeakRamMiB,report.SampledPeakVramMiB,report.MinimumAvailableMiB,report.MinimumCommitMiB));
            terminalEncoded=true;return frame;
        }catch(Exception){RejectTransport();throw;}
    }
}
