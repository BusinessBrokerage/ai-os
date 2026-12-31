// W3-C durable ownership boundary, source-only. No SCM, filesystem or
// process operations here. A reviewed authenticated fixed-purpose native
// controller must supply observed facts; successful shape is HOLD, never
// a receipt of actual service creation or permission to recover by name.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using C=FixtureW3CNeverStartedService;

internal sealed class W3CNeverStartedJournalDraft {
    internal const string DirAcl="O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    internal const string FileAcl="O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
    static readonly string[] Names={"create-intent.txt","created-handle.txt","registered.txt","delete-intent.txt",
        "delete-returned.txt","closed-absent.txt","final.txt"};
    const int Cap=16384;
    static readonly UTF8Encoding Utf8=new UTF8Encoding(false,true);
    static void Check(bool x,string why){if(!x)throw new InvalidOperationException(why);}
    static bool Match(string s,string pattern){return s!=null&&Regex.IsMatch(s,pattern);}
    static bool Run(string s){return Match(s,@"\A[0-9a-f]{32}\z")&&s!=new string('0',32);}
    static bool Hash(string s){return Match(s,@"\A[0-9a-f]{64}\z");}
    static bool ObjectId(string s){return Match(s,@"\A[0-9a-f]{8}:[0-9a-f]{16}\z")&&s.Substring(9)!=new string('0',16);}
    static bool StageId(string s){return Match(s,@"\A[0-9a-f]{8}:[0-9a-f]{16}:[0-9a-f]{16}\z")&&ObjectId(s.Substring(0,25))&&s.Substring(26)!=new string('0',16);}
    static bool UserSid(string s){
        if(!Match(s,@"\AS-1-5-21-(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*)){3}\z")||s.Length>80)return false;
        try{return new SecurityIdentifier(s).Value==s;}catch(ArgumentException){return false;}
    }
    static string N(ulong n){return n.ToString(CultureInfo.InvariantCulture);}
    static string Enc(string s){return Convert.ToBase64String(Utf8.GetBytes(s));}
    static string Digest(byte[] bytes){using(var h=SHA256.Create())return BitConverter.ToString(h.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();}
    static byte[] Bytes(string s){byte[] b=Utf8.GetBytes(s);Check(b.Length>0&&b.Length<=Cap,"journal byte bound");return b;}
    static bool Equal(byte[] a,byte[] b){if(a==null||b==null||a.Length!=b.Length)return false;for(int i=0;i<a.Length;i++)if(a[i]!=b[i])return false;return true;}

    // All values supplied by the independently authenticated W3-C launch
    // controller, including manifest/controller artifact and real stage pins.
    internal sealed class Binding {
        internal readonly string Run,StoreId,Common,ManifestHash,ControllerHash,Client,Denied,Broker,JournalPath,
            RootIdentity,ImageIdentity,BinaryHash,AccountJournalIdentity,StageJournalIdentity,StagePinsHash;
        internal readonly uint ControllerPid;
        internal readonly ulong ControllerBirth;
        internal Binding(string run,string store,string common,string manifest,string controllerHash,uint pid,ulong birth,
            string client,string denied,string broker,string stageRootId,string imageId,string imageHash,
            string accountJournalId,string stageJournalId,string stagePinsHash){
            Check(RunValue(run)&&RunValue(store)&&run!=store&&Match(common,@"\A[A-Za-z]:\\ProgramData\z")&&
                Hash(manifest)&&Hash(controllerHash)&&Hash(imageHash)&&controllerHash!=imageHash&&pid>0&&birth>0&&
                UserSid(client)&&UserSid(denied)&&client!=denied&&broker==C.ServiceSid(run)&&
                StageId(stageRootId)&&StageId(imageId)&&ObjectId(accountJournalId)&&ObjectId(stageJournalId)&&Hash(stagePinsHash),"independent controller/stage binding required");
            var ids=new HashSet<string>(StringComparer.Ordinal){stageRootId.Substring(0,25),imageId.Substring(0,25),accountJournalId,stageJournalId};
            Check(ids.Count==4,"cross-role identity collision");
            Run=run;StoreId=store;Common=common;ManifestHash=manifest;ControllerHash=controllerHash;ControllerPid=pid;ControllerBirth=birth;
            Client=client;Denied=denied;Broker=broker;RootIdentity=stageRootId;ImageIdentity=imageId;BinaryHash=imageHash;
            AccountJournalIdentity=accountJournalId;StageJournalIdentity=stageJournalId;StagePinsHash=stagePinsHash;
            JournalPath=Path.Combine(common,"AIOSGovernorSCMJournal-"+run);
        }
        // Separate helper avoids the same-name field hiding the outer function.
        static bool RunValue(string s){return W3CNeverStartedJournalDraft.Run(s);}
        internal string Name{get{return "AIOSGovernorFixture-"+Run;}}
        internal string Image{get{return Common+"\\"+Name+"\\fixture.exe";}}
        internal string Account{get{return "NT SERVICE\\"+Name;}}
        internal string Command{get{return "\""+Image+"\" service "+Run+" "+StoreId+" "+Broker+" "+Client+" "+Denied;}}
        internal C.Pins Pins(ulong handle){return new C.Pins(Run,StoreId,Common,BinaryHash,ImageIdentity,Broker,Client,Denied,handle);}
    }
    internal sealed class FileObservation {
        internal readonly string Name,Identity,Acl;
        internal readonly bool Direct;
        internal readonly uint Links;
        readonly byte[] content;
        internal FileObservation(string n,string id,string acl,bool direct,uint links,byte[] bytes){
            Check(bytes!=null&&bytes.Length>0&&bytes.Length<=Cap,"invalid protected readback bytes");
            Name=n;Identity=id;Acl=acl;Direct=direct;Links=links;content=(byte[])bytes.Clone();
        }
        internal byte[] Content{get{return (byte[])content.Clone();}}
    }
    internal sealed class RootObservation {
        internal readonly string Path,Identity,Acl;
        internal readonly bool Direct;
        readonly FileObservation[] files;
        internal RootObservation(string path,string id,string acl,bool direct,FileObservation[] inventory){
            Check(inventory!=null&&inventory.Length<=Names.Length,"bounded journal inventory");
            Path=path;Identity=id;Acl=acl;Direct=direct;files=(FileObservation[])inventory.Clone();
        }
        internal FileObservation[] Files{get{return (FileObservation[])files.Clone();}}
    }
    internal interface Boundary {
        // Fresh retained controller PID/FILETIME, user SID, high split token
        // (no thread impersonation), exact controller binary/manifest and peer
        // kernel identity, independent approved run and resource guard.
        // Cleanup is separately reviewed, may HOLD without automatic action.
        void RequireAuthenticatedController(Binding binding,bool beforeCreate);
        // Direct trusted NTFS path, exact protected ACL, exclusive create-new,
        // retained root/ancestor handles. Return independently observed ID.
        string CreateNewRoot(Binding binding);
        // Read exact direct root and all retained files, independently re-open
        // named paths and compare IDs, ACL/one-link and bounded exact bytes.
        RootObservation ReadProtected(Binding binding);
        // Exclusive fixed named file CREATE_NEW; write-through Flush(true),
        // then reopen and retain restrictive read handle. Return observed ID.
        // Never retry or overwrite a failed/partial write.
        string WriteNewAndFlush(Binding binding,string name,byte[] exactBytes);
    }
    readonly Binding binding;readonly Boundary boundary;
    readonly Dictionary<string,byte[]> saved=new Dictionary<string,byte[]>(StringComparer.Ordinal);
    readonly Dictionary<string,string> ids=new Dictionary<string,string>(StringComparer.Ordinal);
    readonly HashSet<string> identities=new HashSet<string>(StringComparer.Ordinal);
    string rootId,previousHash;ulong ownedHandle;int next;bool failed,createReady,deleteReady,createRecheckAttempted,deleteRecheckAttempted;
    private W3CNeverStartedJournalDraft(Binding b,Boundary io){
        Check(b!=null&&io!=null,"missing journal inputs");binding=b;boundary=io;
        identities.Add(b.RootIdentity.Substring(0,25));identities.Add(b.ImageIdentity.Substring(0,25));
        identities.Add(b.AccountJournalIdentity);identities.Add(b.StageJournalIdentity);
    }
    internal static W3CNeverStartedJournalDraft Prepare(Binding b,Boundary io){return new W3CNeverStartedJournalDraft(b,io);}
    internal bool IsBoundTo(Binding expected){return !failed&&Object.ReferenceEquals(expected,binding);}
    void Step(int index,Action action){
        Check(!failed&&next==index,"journal transition unavailable");
        try{boundary.RequireAuthenticatedController(binding,index==0);action();boundary.RequireAuthenticatedController(binding,index==0);}
        catch{failed=true;throw;}
    }
    void Readback(){
        RootObservation root=boundary.ReadProtected(binding);
        Check(root!=null&&root.Path==binding.JournalPath&&root.Identity==rootId&&root.Direct&&root.Acl==DirAcl&&root.Files.Length==saved.Count,
            "protected journal root/inventory changed");
        var seen=new HashSet<string>(StringComparer.Ordinal);
        foreach(var f in root.Files){
            byte[] expected;string id;
            Check(f!=null&&seen.Add(f.Name)&&saved.TryGetValue(f.Name,out expected)&&ids.TryGetValue(f.Name,out id)&&
                f.Identity==id&&f.Direct&&f.Links==1&&f.Acl==FileAcl&&Equal(f.Content,expected),"protected journal file changed");
        }
    }
    void Save(int index,string body){
        Readback();string name=Names[index];
        byte[] raw=Bytes("AIOS_W3C_"+name.ToUpperInvariant().Replace('-','_').Replace(".TXT","")+"_V2\n"+
            "run "+binding.Run+"\nstore "+binding.StoreId+"\ncontroller_pid "+N(binding.ControllerPid)+"\ncontroller_birth "+N(binding.ControllerBirth)+
            "\nmanifest_sha256 "+binding.ManifestHash+"\ncontroller_sha256 "+binding.ControllerHash+"\nfixture_sha256 "+binding.BinaryHash+
            "\nservice_name "+binding.Name+"\nservice_command_b64 "+Enc(binding.Command)+"\nclient_sid "+binding.Client+"\ndenied_sid "+binding.Denied+
            "\nbroker_sid "+binding.Broker+"\nstage_root_identity "+binding.RootIdentity+"\nimage_identity "+binding.ImageIdentity+
            "\naccount_journal_identity "+binding.AccountJournalIdentity+"\nstage_journal_identity "+binding.StageJournalIdentity+
            "\nstage_pins_sha256 "+binding.StagePinsHash+"\nscm_journal_identity "+rootId+"\nprevious_sha256 "+(previousHash??new string('0',64))+
            "\n"+body+"decision HOLD\nauthorizes_dispatch false\ninventory_verified false\nnative_evidence false\n");
        string id=boundary.WriteNewAndFlush(binding,name,(byte[])raw.Clone());
        Check(ObjectId(id)&&identities.Add(id),"journal file identity collision");
        saved.Add(name,raw);ids.Add(name,id);Readback();Readback();previousHash=Digest(raw);next++;
    }
    bool Census(C.Census c){
        return c!=null&&c.Complete&&c.Image==binding.Image&&c.ImageIdentity==binding.ImageIdentity&&c.Candidates.HasValue&&
            c.Candidates.Value>=0&&c.Candidates.Value<=65536&&c.Inspected==c.Candidates&&c.MatchingProcesses==0;
    }
    string CensusText(C.Census c){return "image_candidates "+N((ulong)c.Candidates.Value)+"\nimage_inspected "+N((ulong)c.Inspected.Value)+"\nimage_matches 0\n";}
    string Absence(C.Absence a,int seq){
        Check(a!=null&&a.Sequence==seq&&a.Run==binding.Run&&a.Name==binding.Name&&
            C.ExactAbsence(a.ManagerAccess,a.QueryAccess,a.HandleReturned,a.OpenError)&&a.ImageLeaseHeld&&Census(a.Images),"exact service/image absence required");
        return "observed_sequence "+N((ulong)seq)+"\nabsence_manager_access 1\nquery_access 1\nopen_error 1060\nhandle_returned false\nimage_lease_held true\n"+CensusText(a.Images);
    }
    string Snapshot(C.Snapshot s,int seq){
        Check(s!=null&&s.Sequence==seq&&s.Run==binding.Run&&s.Name==binding.Name&&s.Display==binding.Name&&
            s.Handle.HasValue&&C.ExactOwnedHandle(ownedHandle,s.Handle.Value)&&s.RetainedOwnedHandle&&s.ConfigQuerySucceeded&&s.StatusQuerySucceeded&&
            s.Type==C.OwnProcess&&s.Start==C.DemandStart&&s.ErrorControl==C.ErrorNormal&&s.Tag==0&&s.Group==""&&s.Dependencies==""&&
            s.Command==binding.Command&&s.Account==binding.Account&&s.ResolvedSid==binding.Broker&&
            s.ImageLeaseHeld&&s.DirectSingleLinkImage&&s.ImageHash==binding.BinaryHash&&s.ImageIdentity==binding.ImageIdentity&&
            s.StatusType==C.OwnProcess&&s.State==C.Stopped&&s.Pid==0&&s.Flags==0&&s.Controls==0&&s.ServiceError==0&&
            s.Checkpoint==0&&s.WaitHint==0&&s.NeverStartedQuerySucceeded&&s.NeverStartedStatusCode==C.NeverStarted&&Census(s.Images),
            "exact owned never-started service observation required");
        return "observed_sequence "+N((ulong)seq)+"\ncontroller_handle "+N(ownedHandle)+"\nconfig_type 16\nstart_type 3\nerror_control 1\n"+
            "tag 0\ngroup_empty true\ndependencies_empty true\nstatus_type 16\nstatus_stopped 1\npid 0\nflags 0\ncontrols 0\nservice_error 0\n"+
            "checkpoint 0\nwait_hint 0\nnever_started_status 1077\nimage_lease_held true\ndirect_single_link_image true\n"+CensusText(s.Images);
    }
    string initialAbsence,registeredSnapshot,deleteSnapshot,finalAbsence;
    // Before CreateServiceW, durable exact initial 1060 observation and intent.
    internal void RecordCreateIntent(C.Absence before){
        Step(0,delegate{
            initialAbsence=Absence(before,0);rootId=boundary.CreateNewRoot(binding);
            Check(ObjectId(rootId)&&identities.Add(rootId),"exclusive journal root identity required");
            Save(0,initialAbsence+"manager_access 3\nservice_access 65541\nvirtual_account_password null\ncreate_attempt 1\n");
        });
    }
    // Reobserve actual SCM absence after durable intent and immediately
    // before native creation. No journal I/O after this check returns.
    internal void VerifyReadyForCreate(Func<C.Absence> observeFresh){
        Check(!failed&&next==1&&!createRecheckAttempted,"create intent recheck unavailable");createRecheckAttempted=true;
        try{boundary.RequireAuthenticatedController(binding,true);Readback();Check(observeFresh!=null&&Absence(observeFresh(),0)==initialAbsence,"fresh create absence changed");
            boundary.RequireAuthenticatedController(binding,true);createReady=true;}
        catch{failed=true;throw;}
    }
    // Immediately after noninvalid returned handle, before first status query.
    // The value is only meaningful in this retained controller (PID+birth).
    // No reopen/delete-by-name is authorized on failure or process exit.
    internal void RecordReturnedOwnedHandle(ulong handle){
        Step(1,delegate{
            Check(createReady&&handle!=0&&handle!=UInt64.MaxValue,"invalid returned service handle or absent fresh intent");
            ownedHandle=handle;Save(1,"created_new true\ncontroller_handle "+N(handle)+"\nhandle_scope current_retained_controller_only\n");
        });
    }
    internal void RecordRegistered(C.Snapshot registered){
        Step(2,delegate{registeredSnapshot=Snapshot(registered,1);Save(2,registeredSnapshot);});
    }
    // Immediately before DeleteService on same retained handle only.
    internal void RecordDeleteIntent(C.Snapshot beforeDelete){
        Step(3,delegate{deleteSnapshot=Snapshot(beforeDelete,2);Save(3,deleteSnapshot+"delete_attempt 1\n");});
    }
    // Fresh exact same-handle stopped/no-start observation after durable
    // delete intent and immediately before native DeleteService.
    internal void VerifyReadyForDelete(Func<C.Snapshot> observeFresh){
        Check(!failed&&next==4&&!deleteRecheckAttempted,"delete intent recheck unavailable");deleteRecheckAttempted=true;
        try{boundary.RequireAuthenticatedController(binding,false);Readback();Check(observeFresh!=null&&Snapshot(observeFresh(),2)==deleteSnapshot,"fresh delete identity changed");
            boundary.RequireAuthenticatedController(binding,false);deleteReady=true;}
        catch{failed=true;throw;}
    }
    internal void RecordDeleteReturned(ulong handle,bool succeeded){
        Step(4,delegate{Check(deleteReady&&handle==ownedHandle&&succeeded,"exact owned DeleteService success and fresh intent required");
            Save(4,"controller_handle "+N(handle)+"\ndelete_returned_success true\n");});
    }
    // After one verified CloseServiceHandle and observed SCM1060/census,
    // before releasing stage image lease. Failed closure must not be retried.
    internal void RecordClosedAndAbsent(bool handleClosed,C.Absence after){
        Step(5,delegate{Check(handleClosed,"exact owned handle closure unverified");
            finalAbsence=Absence(after,3);Save(5,"service_handle_closed true\n"+finalAbsence);});
    }
    // Compare exact earlier native observations to final scenario. This is
    // pure cross-check; caller separately verifies stage/account cleanup.
    internal string Finalize(C.Scenario observed){
        Step(6,delegate{
            Check(observed!=null&&C.Evaluate(binding.Pins(ownedHandle),observed).MatchesPureContract&&
                Absence(observed.Before,0)==initialAbsence&&Snapshot(observed.Registered,1)==registeredSnapshot&&
                Snapshot(observed.BeforeDelete,2)==deleteSnapshot&&Absence(observed.After,3)==finalAbsence,"scenario differs from retained journal observations");
            Save(6,"start_attempts 0\nstop_attempts 0\nchange_config_attempts 0\nprocess_launches 0\nmodel_calls 0\nlease_released_after_absence true\n");
        });
        return previousHash;
    }
    internal string VerifyFinal(){
        Check(!failed&&next==Names.Length,"SCM journal incomplete");
        try{boundary.RequireAuthenticatedController(binding,false);Readback();boundary.RequireAuthenticatedController(binding,false);return previousHash;}
        catch{failed=true;throw;}
    }
}
