// Pure W3-C never-started service contract. Synthetic pins/observations only.
// No SCM, account, filesystem, process, UAC, dispatch or mutation APIs.
// A match is not native evidence, approval, or permission to create/delete.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

internal static class FixtureW3CNeverStartedService {
    internal const uint ManagerCreateAccess=0x3; // SC_MANAGER_CONNECT|CREATE_SERVICE
    internal const uint ServiceCreateAccess=0x10005; // DELETE|QUERY_CONFIG|QUERY_STATUS
    internal const uint ManagerQueryAccess=0x1; // SC_MANAGER_CONNECT only
    internal const uint AbsenceQueryAccess=0x1; // QUERY_CONFIG, no start/stop/change
    internal const uint OwnProcess=0x10,DemandStart=3,ErrorNormal=1,Stopped=1;
    internal const int ServiceDoesNotExist=1060,NeverStarted=1077;
    // MS-SCMR RQueryServiceStatus (Opnum 6) specifies 1077 when no start
    // attempt occurred since boot. Require a separate successful observation;
    // do not infer this value from STOPPED or QueryServiceStatusEx alone.

    internal sealed class Pins {
        internal readonly string Run,StoreId,ProgramData,ImageHash,ImageIdentity,BrokerSid,ClientSid,DeniedSid;
        internal readonly ulong OwnedHandle;
        internal Pins(string run,string store,string programData,string imageHash,string imageIdentity,
            string broker,string client,string denied,ulong handle){
            Run=run;StoreId=store;ProgramData=programData;ImageHash=imageHash;ImageIdentity=imageIdentity;
            BrokerSid=broker;ClientSid=client;DeniedSid=denied;OwnedHandle=handle;
        }
        internal string Name {get{return "AIOSGovernorFixture-"+Run;}}
        internal string Image {get{return ProgramData+"\\"+Name+"\\fixture.exe";}}
        internal string Account {get{return "NT SERVICE\\"+Name;}}
        internal string Command {get{return "\""+Image+"\" service "+Run+" "+StoreId+" "+BrokerSid+" "+ClientSid+" "+DeniedSid;}}
    }
    // Query-only image census has explicit completeness and count evidence.
    // Unknown counts are nullable, not silently zero. These are synthetic inputs.
    // Current native scope is deliberately empty candidate-name snapshots only.
    // Unsupported nonempty candidates HOLD before any process or file access.
    internal static bool CandidateName(string name){return String.Equals(name,"fixture.exe",StringComparison.OrdinalIgnoreCase);}
    internal static bool EmptyCandidatePair(int? first,int? second){return first==0&&second==0;}
    internal static bool WithinCandidateCaptureDeadline(long elapsedMilliseconds){return elapsedMilliseconds>=0&&elapsedMilliseconds<2000;}
    internal sealed class Census {
        internal bool Complete;
        internal string Image,ImageIdentity;
        internal int? Candidates,Inspected,MatchingProcesses;
    }
    internal sealed class Absence {
        internal int? Sequence,OpenError;
        internal string Run,Name;
        internal uint? ManagerAccess,QueryAccess;
        internal bool? HandleReturned;
        internal bool ImageLeaseHeld;
        internal Census Images;
    }
    internal sealed class Snapshot {
        internal int? Sequence;
        internal string Run,Name,Display,Command,Account,ResolvedSid,Group,Dependencies,ImageHash,ImageIdentity;
        internal ulong? Handle;
        internal uint? Type,Start,ErrorControl,Tag,StatusType,State,Pid,Flags,Controls,ServiceError,Checkpoint,WaitHint;
        internal int? NeverStartedStatusCode;
        internal bool ConfigQuerySucceeded,StatusQuerySucceeded,NeverStartedQuerySucceeded;
        internal bool RetainedOwnedHandle,ImageLeaseHeld,DirectSingleLinkImage;
        internal Census Images;
    }
    internal sealed class Scenario {
        internal Absence Before,After;
        internal Snapshot Registered,BeforeDelete;
        internal uint? ManagerAccess,ServiceAccess;
        internal int? CreateAttempts,DeleteAttempts,StartAttempts,StopAttempts,ChangeConfigAttempts,ProcessLaunches,ModelCalls;
        internal ulong? CreatedHandle,DeletedHandle;
        internal bool CreatedNew,NullVirtualAccountPassword,DeleteSucceeded,ServiceHandleClosedBeforeAbsence,LeaseReleasedAfterAbsence;
    }
    internal sealed class Result {
        internal readonly bool MatchesPureContract;
        internal readonly string[] Failures;
        internal readonly string Decision="HOLD";
        internal readonly bool AuthorizesDispatch=false,NativeServiceVerified=false,InventoryVerified=false,ReleaseEvidence=false;
        internal Result(List<string> failures){Failures=failures.ToArray();MatchesPureContract=failures.Count==0;}
    }
    static bool Run(string s){return s!=null&&Regex.IsMatch(s,@"\A[0-9a-f]{32}\z")&&s!=new String('0',32);}
    static bool Hex(string s,int length){return s!=null&&s.Length==length&&Regex.IsMatch(s,@"\A[0-9a-f]+\z");}
    static bool UserSid(string s){
        if(s==null||s.Length>80||!Regex.IsMatch(s,@"\AS-1-5-21-(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*)){3}\z"))return false;
        string[] fields=s.Split('-');
        for(int i=4;i<fields.Length;i++){uint value;if(!UInt32.TryParse(fields[i],NumberStyles.None,CultureInfo.InvariantCulture,out value))return false;}
        return true;
    }
    internal static string ServiceSid(string run){
        if(!Run(run))return null;
        byte[] digest;
        using(SHA1 sha=SHA1.Create())digest=sha.ComputeHash(Encoding.Unicode.GetBytes(("AIOSGovernorFixture-"+run).ToUpperInvariant()));
        string sid="S-1-5-80";
        for(int i=0;i<5;i++){
            int p=i*4;uint n=(uint)digest[p]|((uint)digest[p+1]<<8)|((uint)digest[p+2]<<16)|((uint)digest[p+3]<<24);
            sid+="-"+n.ToString(CultureInfo.InvariantCulture);
        }
        return sid;
    }
    // The true OS-known ProgramData path and direct ancestor evidence must be
    // supplied independently by a future adapter. This is only lexical shape.
    static bool DirectRoot(string root){
        if(root==null||root.Length>220||!Regex.IsMatch(root,@"\A[A-Za-z]:\\[^\\]+(?:\\[^\\]+)*\z")||
            root.IndexOfAny(new[]{'"','<','>','|','?','*','\r','\n','\0','/'})>=0||root.Substring(2).Contains(":"))return false;
        foreach(char ch in root)if(ch<32)return false;
        foreach(string part in root.Substring(3).Split('\\'))
            if(part=="."||part==".."||part.EndsWith(".")||part.EndsWith(" ")||part.Length==0)return false;
        return true;
    }
    static bool Valid(Pins p){
        return p!=null&&Run(p.Run)&&Run(p.StoreId)&&p.Run!=p.StoreId&&DirectRoot(p.ProgramData)&&Hex(p.ImageHash,64)&&
            p.ImageIdentity!=null&&Regex.IsMatch(p.ImageIdentity,@"\A[0-9a-f]{8}:[0-9a-f]{16}:[0-9a-f]{16}\z")&&
            p.ImageIdentity.Substring(9,16)!=new String('0',16)&&p.ImageIdentity.Substring(26,16)!=new String('0',16)&&
            p.BrokerSid==ServiceSid(p.Run)&&UserSid(p.ClientSid)&&UserSid(p.DeniedSid)&&p.ClientSid!=p.DeniedSid&&p.OwnedHandle!=0&&p.OwnedHandle!=UInt64.MaxValue;
    }
    static bool ImagesMatch(Pins p,Census c){
        return c!=null&&c.Complete&&c.Image==p.Image&&c.ImageIdentity==p.ImageIdentity&&c.Candidates.HasValue&&
            c.Candidates.Value>=0&&c.Candidates.Value<=65536&&c.Inspected==c.Candidates&&c.MatchingProcesses==0;
    }
    internal static bool ExactAbsence(uint? managerAccess,uint? queryAccess,bool? returned,int? error){
        return managerAccess==ManagerQueryAccess&&queryAccess==AbsenceQueryAccess&&returned==false&&error==ServiceDoesNotExist;
    }
    internal static bool WithinAbsenceDeadline(long elapsedMilliseconds){
        return elapsedMilliseconds>=0&&elapsedMilliseconds<5000;
    }
    internal static bool ExactOwnedHandle(ulong expected,ulong observed){
        return expected!=0&&expected!=UInt64.MaxValue&&expected==observed;
    }
    static bool Absent(Pins p,Absence a,int sequence){
        return a!=null&&a.Sequence==sequence&&a.Run==p.Run&&a.Name==p.Name&&
            ExactAbsence(a.ManagerAccess,a.QueryAccess,a.HandleReturned,a.OpenError)&&a.ImageLeaseHeld&&ImagesMatch(p,a.Images);
    }
    static bool StoppedOwned(Pins p,Snapshot s,int sequence){
        return s!=null&&s.Sequence==sequence&&s.Run==p.Run&&s.Name==p.Name&&s.Display==p.Name&&
            s.Handle.HasValue&&ExactOwnedHandle(p.OwnedHandle,s.Handle.Value)&&s.RetainedOwnedHandle&&s.ConfigQuerySucceeded&&s.StatusQuerySucceeded&&
            s.Type==OwnProcess&&s.Start==DemandStart&&s.ErrorControl==ErrorNormal&&s.Tag==0&&s.Group==""&&s.Dependencies==""&&
            s.Command==p.Command&&s.Account==p.Account&&s.ResolvedSid==p.BrokerSid&&
            s.ImageLeaseHeld&&s.DirectSingleLinkImage&&s.ImageHash==p.ImageHash&&s.ImageIdentity==p.ImageIdentity&&
            s.StatusType==OwnProcess&&s.State==Stopped&&s.Pid==0&&s.Flags==0&&s.Controls==0&&s.ServiceError==0&&
            s.Checkpoint==0&&s.WaitHint==0&&s.NeverStartedQuerySucceeded&&s.NeverStartedStatusCode==NeverStarted&&ImagesMatch(p,s.Images);
    }
    internal static Result Evaluate(Pins p,Scenario s){
        var failures=new List<string>();
        if(!Valid(p)){failures.Add("independent_pins");return new Result(failures);}
        if(s==null){failures.Add("scenario");return new Result(failures);}
        if(!Absent(p,s.Before,0))failures.Add("initial_absence");
        if(s.ManagerAccess!=ManagerCreateAccess||s.ServiceAccess!=ServiceCreateAccess||
            s.CreateAttempts!=1||!s.CreatedNew||!s.NullVirtualAccountPassword||s.CreatedHandle!=p.OwnedHandle)
            failures.Add("create_rights_ownership");
        if(s.StartAttempts!=0||s.StopAttempts!=0||s.ChangeConfigAttempts!=0||s.ProcessLaunches!=0||s.ModelCalls!=0)
            failures.Add("forbidden_lifecycle");
        if(!StoppedOwned(p,s.Registered,1))failures.Add("registered_identity");
        if(!StoppedOwned(p,s.BeforeDelete,2))failures.Add("pre_delete_identity");
        if(s.DeleteAttempts!=1||!s.DeleteSucceeded||s.DeletedHandle!=p.OwnedHandle||!s.ServiceHandleClosedBeforeAbsence)
            failures.Add("owned_delete");
        if(!Absent(p,s.After,3))failures.Add("final_absence");
        if(!s.LeaseReleasedAfterAbsence)failures.Add("lease_release");
        return new Result(failures);
    }
}
