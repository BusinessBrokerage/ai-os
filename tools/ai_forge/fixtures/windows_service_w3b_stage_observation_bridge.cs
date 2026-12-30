// Pure source seam for W3-B stage observations. No launcher, native transport,
// elevated GPU, resource reservation, cleanup action or dispatch. A synthetic
// provider cannot establish authenticated identity or permit native operation.
using System;
using C=FixtureW3BStageControl;
using G=FixtureW3BStageObservationGate;
internal sealed class FixtureW3BStageObservationBridge {
    // These are synthetic inputs for contract tests, not trusted measurements.
    internal interface SyntheticProvider {
        string NextNonce();
        long MonotonicNowMs();
        G.Receipt ObservePhase(G.Phase phase,string nonce);
        G.DirectRam ObserveDirectRam();
    }
    readonly G gate;readonly SyntheticProvider source;
    G.Phase current;
    internal readonly bool AuthenticatedTransport=false,NativeEvidence=false,AuthorizesDispatch=false,InventoryVerified=false;
    internal readonly string Decision="HOLD";
    internal FixtureW3BStageObservationBridge(G.Binding expected,SyntheticProvider provider){
        if(provider==null)throw new InvalidOperationException("synthetic stage provider missing");gate=new G(expected);source=provider;
    }
    internal static G.Phase MapPreflight(C.PreflightFor preflight){
        switch(preflight){
            case C.PreflightFor.RecoveryRoot:return G.Phase.RecoveryRoot;
            case C.PreflightFor.AccountCreate:return G.Phase.AccountCreate;
            case C.PreflightFor.StageCreate:return G.Phase.StageCreate;
            case C.PreflightFor.StageEvidence:return G.Phase.StageEvidence;
            case C.PreflightFor.AccountArchive:return G.Phase.AccountArchive;
            case C.PreflightFor.StageEvidenceFinalize:return G.Phase.StageEvidenceFinalize;
            default:throw new InvalidOperationException("unknown stage preflight HOLD");
        }
    }
    void Check(bool yes){if(!yes){gate.RejectTransport();throw new InvalidOperationException("synthetic stage bridge HOLD");}}
    void Begin(G.Phase phase){
        try{
            Check(!gate.Failed);string nonce=source.NextNonce();long requested=source.MonotonicNowMs();
            gate.BeginPhase(phase,nonce,requested);G.Receipt sample=source.ObservePhase(phase,nonce);
            gate.AcceptPhase(sample,source.MonotonicNowMs());current=phase;
        }catch(Exception){gate.RejectTransport();throw;}
    }
    internal void BeginPreflight(C.PreflightFor preflight){try{Begin(MapPreflight(preflight));}catch(Exception){gate.RejectTransport();throw;}}
    internal void BeginStageRemove(){Begin(G.Phase.StageRemove);}
    internal void BeginFinalVerify(){Begin(G.Phase.FinalVerify);}
    // Reuses original accepted phase/window, never requests another nonce or
    // sample and never relabels a stale receipt. Direct RAM is synthetic here.
    internal void RequireCurrent(){
        try{Check(!gate.Failed&&(int)current>0);G.DirectRam ram=source.ObserveDirectRam();gate.RequireCurrent(current,source.MonotonicNowMs(),ram);}
        catch(Exception){gate.RejectTransport();throw;}
    }
    internal bool Failed{get{return gate.Failed;}}
    internal bool ShapeComplete{get{return gate.ShapeComplete;}}
    internal void RejectTransport(){gate.RejectTransport();}
    // There intentionally is no native adapter entry. A future adapter must
    // establish real authenticated transport and scope-specific human consent.
    // Calling this synthetic seam as a native gate permanently rejects it.
    internal void RejectNativeActivation(){gate.RejectTransport();throw new InvalidOperationException("synthetic observation cannot authorize native action");}
}
