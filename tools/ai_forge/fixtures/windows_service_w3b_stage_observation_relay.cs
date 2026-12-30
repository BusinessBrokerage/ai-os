// Pure composition of canonical stage frames and the observation shape gate.
// Every operation requires independently supplied synthetic full process pins.
// No native transport, process sampling, authority, launch or cleanup action.
using System;
using System.Globalization;
using G=FixtureW3BStageObservationGate;

internal sealed class FixtureW3BStageObservationRelay {
    readonly G.Binding expected;readonly G gate;readonly StageFrameCodecV2 codec;
    G.Phase current;bool failed,hasCurrentWindow;
    internal readonly bool AuthenticatedTransport=false,NativeEvidence=false,AuthorizesDispatch=false,InventoryVerified=false;
    internal readonly string Decision="HOLD";
    internal bool Failed{get{return failed||gate.Failed||codec.Failed;}}
    internal bool ShapeComplete{get{return !Failed&&gate.ShapeComplete&&codec.ShapeComplete;}}
    static string N(ulong value){return value.ToString(CultureInfo.InvariantCulture);}
    internal FixtureW3BStageObservationRelay(G.Binding independentPins){
        gate=new G(independentPins);expected=independentPins;
        codec=new StageFrameCodecV2(new[]{expected.Run,expected.ManifestSha256,N(expected.Parent.Pid),N(expected.Parent.Birth),N(expected.Actor.Pid),N(expected.Actor.Birth),N(expected.Controller.Pid),N(expected.Controller.Birth)});
    }
    void Check(bool yes){if(!yes)throw new InvalidOperationException("synthetic stage relay HOLD");}
    void RequirePins(G.Binding observed,long now){Check(!Failed&&now>=0&&expected.Same(observed));}
    internal void RejectTransport(){failed=true;gate.RejectTransport();}
    // Both validators remain private. Any disagreement poisons the combined
    // relay; a partial phase advance cannot be reused or become authority.
    internal byte[] Accept(byte[] frame,long now,G.Binding observed){
        try{
            RequirePins(observed,now);
            // GET, STOP and FINAL cannot cross the prior accepted phase's
            // original expiry. In particular FINAL must not renew this gate.
            if(hasCurrentWindow)gate.RequireWindow(current,now);
            byte[] canonical=codec.Accept(frame,(ulong)now);
            var request=codec.LastRequest;var live=codec.LastLive;
            if(request!=null){Check(live==null);current=(G.Phase)request.Phase;gate.BeginPhase(current,request.Nonce,now);hasCurrentWindow=false;}
            if(live!=null){
                Check((int)current==live.Phase);
                // Codec validated the exact HOLD/0/0 tail and bounded all
                // counts. Convert under checked casts; never renew its age.
                gate.AcceptPhase(new G.Receipt(observed,current,live.Nonce,live.Sequence,checked((long)live.Cutoff),checked((long)live.Started),checked((long)live.Elapsed),checked((long)live.Age),live.Ram,live.Vram,live.Available,live.Commit,false,false,false),now);
                hasCurrentWindow=true;
            }
            return canonical;
        }catch(Exception){RejectTransport();throw;}
    }
    internal void RequireCurrent(G.Phase phase,long now,G.Binding observed,G.DirectRam direct){
        try{
            RequirePins(observed,now);Check(phase==current&&direct!=null&&direct.ObservedAtMs==now);
            codec.RequireCurrent((ulong)now,(ulong)direct.ObservedAtMs,direct.UsedMiB,direct.AvailableMiB,direct.CommitMiB);
            // Even the FINAL codec receipt cannot refresh the gate's eight
            // phase observation window. Both validators must still agree.
            gate.RequireCurrent(phase,now,direct);
        }catch(Exception){RejectTransport();throw;}
    }
    internal void AssertSyntheticHighFinalVerified(long now,G.Binding observed,bool assertion){
        try{RequirePins(observed,now);Check(gate.ShapeComplete);codec.AssertSyntheticHighFinalVerified((ulong)now,assertion);}
        catch(Exception){RejectTransport();throw;}
    }
    internal void RejectNativeActivation(){RejectTransport();throw new InvalidOperationException("synthetic relay cannot authorize native action");}
}
