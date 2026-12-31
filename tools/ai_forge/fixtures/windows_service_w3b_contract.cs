// Pure W3-B stage-only sequencing contract. No native calls, Main, launcher,
// control events, service registration/start, account process, or dispatch.
// A future independently approved adapter must provide exact ownership,
// protected evidence and absence observations. A simulated result is not
// native evidence or authorization.
using System;

internal static class FixtureW3BStageControl {
    internal enum Stage { None, Preflight, RecoveryRoot, AccountCreate,
        AccountVerify, StageCreate, StageVerify, StageEvidence,
        NoLaunchCleanup, AccountRemove, AccountAbsence, StageRemove,
        StageAbsence, AccountArchive, StageEvidenceFinalize, FinalVerify }
    internal enum PreflightFor { RecoveryRoot, AccountCreate, StageCreate,
        StageEvidence, AccountArchive, StageEvidenceFinalize }
    // Pure phase schedule seam. Implementations must not confer authority.
    // Native callers need an independently authenticated live transport,
    // same-phase fresh direct checks and a separately approved exact run.
    internal enum ObservationPhase { RecoveryRoot=1, AccountCreate, StageCreate,
        StageEvidence, StageRemove, AccountArchive, StageEvidenceFinalize, FinalVerify }
    internal interface PhaseObservations {
        void Begin(ObservationPhase phase); // one new observation, no relabel/retry
        void RequireCurrent(); // original window; never renew the observation
        void Reject(); // sticky failure; no cleanup or recovery authority
    }
    internal interface Operations {
        // Phase-specific absence/ownership and fresh authenticated resource
        // checks; later phases must not require already-owned roots absent.
        void RequireFreshPreflight(PreflightFor next);
        void CreateRecoveryRoot();
        void CreateAccount(); // returning normally means retained owned account
        void VerifyAccount(); // exact SAM SID, Users-only, no profile/launch
        void CreateStage(); // returning normally means retained four-object pins
        void VerifyStage(); // independent exact inventory, identities, ACLs/hash,
                            // empty control/observation, no service/store/process
        void RecordVerifiedStageEvidence(); // durable separate protected receipt
        void VerifyNoLaunchAndRecordAccountCleanup(); // exact account, zero pins
        void RemoveOwnedAccount(); // once; durable SID pin
        void VerifyAccountAndServiceAbsent(); // stage may still exist
        void RemoveOwnedStage(); // once; reverify exact stage pins and absence
        void VerifyStageAndServiceAbsent(); // root absence, not missing child
        void ArchiveAccountOnly(); // exact six-state account-only receipt
        void FinalizeStageEvidence(); // independently verify removal, no W4 seal
        void VerifyFinalEvidence(); // account + stage evidence, no service/process
    }
    internal sealed class Result {
        internal readonly Stage PrimaryFailure,AccountCleanupFailure;
        internal readonly bool AccountAbsenceVerified,StageAbsenceVerified,
            AccountMayExist,StageMayExist,Complete;
        internal readonly bool AuthorizesDispatch=false,InventoryVerified=false;
        internal readonly bool NativeEvidence=false;
        internal Result(Stage primary,Stage accountCleanup,
            bool accountAbsent,bool stageAbsent,bool accountMayExist,bool stageMayExist,bool complete){
            PrimaryFailure=primary;AccountCleanupFailure=accountCleanup;
            AccountAbsenceVerified=accountAbsent;StageAbsenceVerified=stageAbsent;
            AccountMayExist=accountMayExist;StageMayExist=stageMayExist;Complete=complete;
        }
    }
    // A verified pin establishes ownership, not final absence.
    internal static bool RequiresManualStageInspection(Result result,bool stageMutationAttempted){
        return stageMutationAttempted&&(result==null||!result.StageAbsenceVerified);
    }
    internal static Result Run(Operations ops){return RunCore(ops,null);}
    // Pure scheduling only: never attach a synthetic observer to native ops.
    internal static Result RunWithObservationSchedule(Operations ops,PhaseObservations observations){
        if(observations==null)throw new ArgumentNullException("observations");
        return RunCore(ops,observations);
    }
    static void Begin(PhaseObservations o,ObservationPhase p){if(o!=null)o.Begin(p);}
    static void Current(PhaseObservations o){if(o!=null)o.RequireCurrent();}
    static Result RunCore(Operations ops,PhaseObservations observations){
        if(ops==null)throw new ArgumentNullException("ops");
        Stage stage=Stage.Preflight,primary=Stage.None,accountCleanup=Stage.None;
        bool accountAttempted=false,accountOwned=false,stageAttempted=false;
        bool noLaunch=false,accountRemoveAttempted=false,accountAbsent=false,stageAbsent=false,complete=false;
        try{
            Begin(observations,ObservationPhase.RecoveryRoot);
            Current(observations);ops.RequireFreshPreflight(PreflightFor.RecoveryRoot);
            stage=Stage.Preflight;Current(observations);stage=Stage.RecoveryRoot;ops.CreateRecoveryRoot();
            stage=Stage.Preflight;Current(observations);Begin(observations,ObservationPhase.AccountCreate);
            Current(observations);ops.RequireFreshPreflight(PreflightFor.AccountCreate);
            stage=Stage.Preflight;Current(observations);stage=Stage.AccountCreate;accountAttempted=true;ops.CreateAccount();accountOwned=true;
            stage=Stage.Preflight;Current(observations);stage=Stage.AccountVerify;ops.VerifyAccount();
            stage=Stage.Preflight;Current(observations);Begin(observations,ObservationPhase.StageCreate);
            Current(observations);ops.RequireFreshPreflight(PreflightFor.StageCreate);
            stage=Stage.Preflight;Current(observations);stage=Stage.StageCreate;stageAttempted=true;ops.CreateStage();
            stage=Stage.Preflight;Current(observations);stage=Stage.StageVerify;ops.VerifyStage();
            stage=Stage.Preflight;Current(observations);Begin(observations,ObservationPhase.StageEvidence);
            Current(observations);ops.RequireFreshPreflight(PreflightFor.StageEvidence);
            stage=Stage.Preflight;Current(observations);stage=Stage.StageEvidence;ops.RecordVerifiedStageEvidence();
            stage=Stage.Preflight;Current(observations);Begin(observations,ObservationPhase.StageRemove);
            stage=Stage.Preflight;Current(observations);stage=Stage.NoLaunchCleanup;ops.VerifyNoLaunchAndRecordAccountCleanup();noLaunch=true;
            stage=Stage.Preflight;Current(observations);stage=Stage.AccountRemove;accountRemoveAttempted=true;ops.RemoveOwnedAccount();
            stage=Stage.Preflight;Current(observations);stage=Stage.AccountAbsence;ops.VerifyAccountAndServiceAbsent();accountAbsent=true;
            stage=Stage.Preflight;Current(observations);stage=Stage.StageRemove;ops.RemoveOwnedStage();
            stage=Stage.Preflight;Current(observations);stage=Stage.StageAbsence;ops.VerifyStageAndServiceAbsent();stageAbsent=true;
            stage=Stage.Preflight;Current(observations);Begin(observations,ObservationPhase.AccountArchive);
            Current(observations);ops.RequireFreshPreflight(PreflightFor.AccountArchive);
            stage=Stage.Preflight;Current(observations);stage=Stage.AccountArchive;ops.ArchiveAccountOnly();
            stage=Stage.Preflight;Current(observations);Begin(observations,ObservationPhase.StageEvidenceFinalize);
            Current(observations);ops.RequireFreshPreflight(PreflightFor.StageEvidenceFinalize);
            stage=Stage.Preflight;Current(observations);stage=Stage.StageEvidenceFinalize;ops.FinalizeStageEvidence();
            stage=Stage.Preflight;Current(observations);Begin(observations,ObservationPhase.FinalVerify);
            stage=Stage.Preflight;Current(observations);stage=Stage.FinalVerify;ops.VerifyFinalEvidence();
            Current(observations);complete=true;
        }catch(Exception){primary=stage;if(observations!=null)try{observations.Reject();}catch(Exception){/* retain primary fault */}}
        // Scheduled failures preserve unresolved objects for independently authorized
        // inspection; there is no unguarded ownership-only cleanup. Legacy
        // error cleanup is intentionally not a new provisioning or recovery
        // attempt. Never guess ownership after a failed creation; never retry
        // an attempted removal/cleanup. Each adapter cleanup must revalidate
        // exact owned-object identity even if admission resources are stale.
        if(observations==null&&primary!=Stage.None&&accountOwned&&!accountRemoveAttempted&&primary!=Stage.NoLaunchCleanup){
            try{
                if(!noLaunch){stage=Stage.NoLaunchCleanup;ops.VerifyNoLaunchAndRecordAccountCleanup();}
                stage=Stage.AccountRemove;accountRemoveAttempted=true;ops.RemoveOwnedAccount();
                stage=Stage.AccountAbsence;ops.VerifyAccountAndServiceAbsent();accountAbsent=true;
            }catch(Exception){accountCleanup=stage;}
        }
        // A stage failure or earlier fault leaves any possibly created stage
        // intact for diagnosis. There is no stage-removal retry or automatic
        // cleanup of uncertain stage ownership. The normal removal is reachable
        // only after independent verification, durable evidence, and account/
        // service absence. Its failure preserves unresolved stage evidence.
        // No archive/finalization is attempted after a primary failure. An
        // archive already written before a later failure stays retained HOLD.
        return new Result(primary,accountCleanup,accountAbsent,stageAbsent,
            accountAttempted&&!accountAbsent,stageAttempted&&!stageAbsent,complete);
    }
}
