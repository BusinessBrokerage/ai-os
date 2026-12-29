// Exact fixed service receipt contract. Pure content checks only; these do not
// identify a process, prove ACL enforcement, authorize dispatch or prove cleanup.
using System;
using System.Globalization;
using System.Text.RegularExpressions;

internal static class FixtureNativeReceipts {
    static void Check(bool ok,string reason){if(!ok)throw new InvalidOperationException(reason);}
    static string N(ulong n){return n.ToString(CultureInfo.InvariantCulture);}
    static string Run(string run){Check(run!=null&&Regex.IsMatch(run,@"\A[0-9a-f]{32}\z"),"invalid run pin");return run;}
    static string Sid(string sid,bool broker){
        string pattern=broker?@"\AS-1-5-80-(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*)){4}\z":@"\AS-1-5-21-(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*)){3}\z";
        Check(sid!=null&&sid.Length<=80&&Regex.IsMatch(sid,pattern),"invalid principal SID");
        foreach(string value in sid.Split('-')){uint word;Check(value=="S"||UInt32.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out word),"SID component overflow");}
        return sid;
    }
    static string Principal(string sid,uint pid,ulong birth,bool broker){
        Check(pid!=0&&birth!=0,"invalid process pin");
        return "{\"sid\":\""+Sid(sid,broker)+"\",\"pid\":"+N(pid)+",\"birth\":"+N(birth)+"}";
    }
    static string Prefix(string run){return "{\"run\":\""+Run(run)+"\"";}
    const string Final=",\"dispatch_allowed\":false}\n";
    static void Exact(string observed,string expected){Check(observed==expected,"fixed receipt mismatch");}
    public static void Ready(string observed,string run,string storeId,string broker,uint pid,ulong birth){
        Check(run!=storeId,"distinct store pin required");
        Exact(observed,Prefix(run)+",\"store_id\":\""+Run(storeId)+"\",\"service_process\":"+Principal(broker,pid,birth,true)+",\"sqlite\":true,\"rollback_journal\":true"+Final);
    }
    public static void Exchange(string observed,string run,string phase,string client,uint pid,ulong birth){
        Check(phase=="before"||phase=="after","invalid exchange phase");
        Exact(observed,Prefix(run)+",\"phase\":\""+phase+"\",\"client_seen_by_server\":"+Principal(client,pid,birth,false)+",\"effective_client_sid\":\""+client+"\",\"response\":\"HOLD\""+Final);
    }
    public static void Denied(string observed,string run,string denied,uint pid,ulong birth){
        // Console.WriteLine produces CRLF on Windows; file receipts always LF.
        if(observed!=null&&observed.EndsWith("\r\n",StringComparison.Ordinal))observed=observed.Substring(0,observed.Length-2)+"\n";
        Exact(observed,Prefix(run)+",\"denied_process\":"+Principal(denied,pid,birth,false)+",\"pipe_open_error\":5,\"store_read_error\":5,\"store_write_error\":5"+Final);
    }
    public static void ExchangesComplete(string observed,string run){
        Exact(observed,Prefix(run)+",\"exchanges_disconnected\":true"+Final);
    }
    public static void Cleanup(string observed,string run){
        Exact(observed,Prefix(run)+",\"completed\":true,\"protected_absent\":true,\"pipe_closed\":true,\"decision\":\"HOLD\""+Final);
    }
    public static IntPtr[] StoreReferences(string observed,string run){
        Run(run);Check(observed!=null&&observed.Length<=512,"invalid store receipt size");
        Match m=Regex.Match(observed,"\\A\\{\"run\":\""+run+"\",\"directory_handle\":([1-9][0-9]{0,18}),\"sqlite_handle\":([1-9][0-9]{0,18}),\"journal_handle\":([1-9][0-9]{0,18}),\"dispatch_allowed\":false\\}\\n\\z");
        Check(m.Success,"invalid store receipt format");
        long[] values=new long[3];
        for(int i=0;i<3;i++){Check(Int64.TryParse(m.Groups[i+1].Value,NumberStyles.None,CultureInfo.InvariantCulture,out values[i])&&values[i]>0,"invalid handle reference");}
        Check(values[0]!=values[1]&&values[0]!=values[2]&&values[1]!=values[2],"duplicate handle reference");
        Check(IntPtr.Size==8,"x64 controller required");
        // Untrusted integer references: only the independently pinned SCM
        // process may be the source of the subsequent metadata-only duplicate.
        return new[]{new IntPtr(values[0]),new IntPtr(values[1]),new IntPtr(values[2])};
    }
}
