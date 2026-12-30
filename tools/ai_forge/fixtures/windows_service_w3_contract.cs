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
    static readonly string[] AccountOnlyOrder={
        "account-intent","account-added","account-pinned",
        "process-cleaned","account-remove-intent","account-removed"
    };

    // W3-A means never attempted launch, not merely "no process pinned".
    // The existing general journal intentionally allows a failed launch
    // followed by cleanup with zero pins; this narrower contract forbids it.
    internal static bool MatchesAccountOnly(string independentlyExpectedSid,AccountRow[] rows){
        if(independentlyExpectedSid==null||rows==null||rows.Length!=AccountOnlyOrder.Length)return false;
        string previousState=null,previousSid=null;
        for(int i=0;i<rows.Length;i++){
            AccountRow row=rows[i];
            if(row==null||row.State!=AccountOnlyOrder[i]||row.Pid!=0||row.Birth!=0||
                row.Sid!=(i<2?null:independentlyExpectedSid))return false;
            // Reuse the canonical SID and lifecycle validation from the
            // actual account journal. No independent permissive parser.
            if(!DisposableDeniedAccount.ValidReceiptTransition(previousState,previousSid,0,0,
                row.State,row.Sid,row.Pid,row.Birth))return false;
            previousState=row.State;previousSid=row.Sid;
        }
        return true;
    }
}
