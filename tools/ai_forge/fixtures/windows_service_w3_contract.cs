// Pure component-only W3-A receipt contract: no account, service, process,
// filesystem or UAC operations. Does not establish native evidence, cleanup,
// W4 acceptance, inventory trust or dispatch authority.
using System;

internal static class FixtureW3Contract {
    internal sealed class AccountRow {
        internal readonly string State,Sid;
        internal readonly uint Pid;
        internal readonly ulong Birth;
        internal AccountRow(string state,string sid,uint pid,ulong birth){
            State=state;Sid=sid;Pid=pid;Birth=birth;
        }
    }


    // W3-A means never attempted launch, not merely "no process pinned".
    // The existing general journal intentionally allows a failed launch
    // followed by cleanup with zero pins; this narrower contract forbids it.
    internal static bool MatchesAccountOnly(string independentlyExpectedSid,AccountRow[] rows){
        if(independentlyExpectedSid==null||rows==null||rows.Length!=6)return false;
        for(int i=0;i<rows.Length;i++){
            AccountRow row=rows[i];
            if(row==null||!DisposableDeniedAccount.ValidAccountOnlyReceiptAt(i,independentlyExpectedSid,
                row.State,row.Sid,row.Pid,row.Birth))return false;
        }
        return true;
    }
}

// Pure sequencing boundary. No native adapter, no entry point, no UAC and no
// callable process/service launch surface. The eventual adapter must bind an
// independently authenticated run and retain specific owned-object identities.
internal static class FixtureW3AccountControl {
    internal enum Stage { None, Preflight, RecoveryRoot, AccountCreate,
        AccountVerify, NoLaunchCleanup, AccountRemove, AbsenceVerify,
        Archive, FinalVerify }
    internal interface Operations {
        void RequireFreshPreflight();
        void CreateRecoveryRoot();
        void CreateAccount(); // returning normally means retained owned account
        void VerifyAccount(); // exact SAM SID, Users-only, no profile
        void VerifyNoLaunchAndRecordCleanup(); // strictly zero pins
        void RemoveOwnedAccount(); // exactly one attempt with durable SID pin
        void VerifyAccountAndFixtureAbsent();
        void ArchiveExactAccountOnly();
        void VerifyArchiveAndSourceAbsent();
    }
    internal sealed class Result {
        internal readonly Stage PrimaryFailure;
        internal readonly Stage CleanupFailure;
        internal readonly bool AccountAbsenceVerified;
        internal readonly bool Complete;
        internal readonly bool AuthorizesDispatch=false;
        internal Result(Stage primary,Stage cleanup,bool absent,bool complete){
            PrimaryFailure=primary;CleanupFailure=cleanup;AccountAbsenceVerified=absent;Complete=complete;
        }
    }
    internal static Result Run(Operations ops){
        if(ops==null)throw new ArgumentNullException("ops");
        Stage stage=Stage.Preflight,primary=Stage.None,cleanup=Stage.None;
        bool owned=false,noLaunch=false,removeAttempted=false,absent=false,complete=false;
        try{
            ops.RequireFreshPreflight();
            stage=Stage.RecoveryRoot;ops.CreateRecoveryRoot();
            stage=Stage.Preflight;ops.RequireFreshPreflight();
            stage=Stage.AccountCreate;ops.CreateAccount();owned=true;
            stage=Stage.AccountVerify;ops.VerifyAccount();
            stage=Stage.NoLaunchCleanup;ops.VerifyNoLaunchAndRecordCleanup();noLaunch=true;
            stage=Stage.AccountRemove;removeAttempted=true;ops.RemoveOwnedAccount();
            stage=Stage.AbsenceVerify;ops.VerifyAccountAndFixtureAbsent();absent=true;
            stage=Stage.Preflight;ops.RequireFreshPreflight();
            stage=Stage.Archive;ops.ArchiveExactAccountOnly();
            stage=Stage.FinalVerify;ops.VerifyArchiveAndSourceAbsent();complete=true;
        }catch(Exception){primary=stage;}
        // Never guess that CreateAccount succeeded after it throws. Never
        // retry failed cleanup/removal or archive a failed run. When ownership
        // is retained and cleanup has not failed, allow exact owned cleanup.
        if(primary!=Stage.None&&owned&&!removeAttempted&&primary!=Stage.NoLaunchCleanup){
            try{
                if(!noLaunch){stage=Stage.NoLaunchCleanup;ops.VerifyNoLaunchAndRecordCleanup();}
                stage=Stage.AccountRemove;ops.RemoveOwnedAccount();
                stage=Stage.AbsenceVerify;ops.VerifyAccountAndFixtureAbsent();absent=true;
            }catch(Exception){cleanup=stage;}
        }
        return new Result(primary,cleanup,absent,complete);
    }
}
