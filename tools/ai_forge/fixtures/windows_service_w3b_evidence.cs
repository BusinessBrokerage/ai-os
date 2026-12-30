// W3-B source-only durable evidence boundary; never an admission or W4 seal.
// An independently reviewed adapter must implement protected handle-based I/O
// and actual native absence queries. This class does not provision or mutate host state.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

internal sealed class FixtureW3BStageEvidence {
    internal const string RootAcl="O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    internal const string FileAcl="O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
    internal const string ObservationName="stage-observation.txt", FinalName="stage-final.txt";
    const int Cap=16384;
    static readonly UTF8Encoding Utf8=new UTF8Encoding(false,true);
    static void Check(bool x,string why){if(!x)throw new InvalidOperationException(why);}
    static bool Match(string s,string pattern){return s!=null&&Regex.IsMatch(s,pattern);}
    static bool HashPin(string s){return Match(s,@"\A[0-9a-f]{64}\z");}
    static bool ObjectId(string s){return Match(s,@"\A[0-9a-f]{8}:[0-9a-f]{16}\z")&&s.Substring(9)!="0000000000000000";}
    static bool Sid(string s,string pattern){
        if(!Match(s,pattern)||s.Length>80)return false;
        try{return new SecurityIdentifier(s).Value==s;}catch(ArgumentException){return false;}
    }
    const string UserSid=@"\AS-1-5-21-(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*)){3}\z";
    const string ServiceSid=@"\AS-1-5-80-(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*)){4}\z";
    static string N(ulong n){return n.ToString(CultureInfo.InvariantCulture);}
    static string Digest(byte[] bytes){using(var h=SHA256.Create())return BitConverter.ToString(h.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();}
    static byte[] Bytes(string s){byte[] b=Utf8.GetBytes(s);Check(b.Length>0&&b.Length<=Cap,"bounded evidence required");return b;}
    static bool Equal(byte[] a,byte[] b){if(a==null||b==null||a.Length!=b.Length)return false;for(int i=0;i<a.Length;i++)if(a[i]!=b[i])return false;return true;}
    static string Enc(string s){return Convert.ToBase64String(Utf8.GetBytes(s));}
    // Same independently implemented Windows service SID derivation used by
    // windows_service_scm.cs and windows_service_positive.cs: SHA1 of uppercase
    // service name encoded UTF-16LE, then five unsigned little-endian words.
    // SHA1 here is a Windows naming algorithm, not a cryptographic trust hash.
    static string ExpectedServiceSid(string run){
        byte[] digest;
        using(var sha=SHA1.Create())digest=sha.ComputeHash(Encoding.Unicode.GetBytes(("AIOSGovernorFixture-"+run).ToUpperInvariant()));
        var b=new StringBuilder("S-1-5-80");
        for(int i=0;i<20;i+=4){uint word=(uint)digest[i]|((uint)digest[i+1]<<8)|((uint)digest[i+2]<<16)|((uint)digest[i+3]<<24);b.Append('-').Append(N(word));}
        return b.ToString();
    }
    internal sealed class Binding {
        internal readonly string Run,Common,StageRoot,ArchiveRoot,JournalId,ClientSid,DeniedSid,BrokerSid,ManifestHash,FixtureHash;
        internal readonly uint ControllerPid;
        internal readonly ulong ControllerBirth;
        internal Binding(string run,string common,string journalId,string client,string denied,string broker,
            uint controllerPid,ulong controllerBirth,string manifestHash,string fixtureHash){
            Check(Match(run,@"\A[0-9a-f]{32}\z")&&run!=new string('0',32)&&
                Match(common,@"\A[A-Za-z]:\\ProgramData\z")&&ObjectId(journalId)&&
                Sid(client,UserSid)&&Sid(denied,UserSid)&&client!=denied&&Sid(broker,ServiceSid)&&broker==ExpectedServiceSid(run)&&
                controllerPid!=0&&controllerBirth!=0&&HashPin(manifestHash)&&HashPin(fixtureHash),"independent binding required");
            Run=run;Common=common;StageRoot=Path.Combine(common,"AIOSGovernorFixture-"+run);
            ArchiveRoot=Path.Combine(common,"AIOSGovernorStageEvidence-"+run);JournalId=journalId;
            ClientSid=client;DeniedSid=denied;BrokerSid=broker;ControllerPid=controllerPid;ControllerBirth=controllerBirth;
            ManifestHash=manifestHash;FixtureHash=fixtureHash;
        }
    }
    // Values MUST come from a fresh direct handle observation, not caller-plan
    // constants; exact root inventory obtained while leases prevent mutation.
    internal sealed class FileObservation {
        internal readonly string Name,Identity,Acl;
        internal readonly bool Direct;
        internal readonly uint Links;
        readonly byte[] bytes;
        internal FileObservation(string name,string identity,string acl,bool direct,uint links,byte[] content){
            Name=name;Identity=identity;Acl=acl;Direct=direct;Links=links;
            Check(content!=null&&content.Length>0&&content.Length<=Cap,"invalid file observation bytes");
            bytes=(byte[])content.Clone();
        }
        internal byte[] Content{get{return (byte[])bytes.Clone();}}
    }
    internal sealed class Snapshot {
        internal readonly string Root,RootIdentity,Acl;
        internal readonly bool Direct;
        readonly FileObservation[] files;
        internal Snapshot(string root,string identity,string acl,bool direct,FileObservation[] inventory){
            Root=root;RootIdentity=identity;Acl=acl;Direct=direct;
            Check(inventory!=null&&inventory.Length<=2,"unexpected archive inventory");
            files=(FileObservation[])inventory.Clone();
        }
        internal FileObservation[] Files{get{return (FileObservation[])files.Clone();}}
    }
    internal sealed class Absence {
        // Fresh native probes: account status, service open error, pipe error,
        // exact root attrs/errors (stage, service-evidence, journal), complete
        // run-scoped image/process absence. Inventory of other jobs is unknown.
        internal readonly uint AccountStatus;
        internal readonly int ServiceError,PipeError;
        internal readonly bool NoFixtureProcesses;
        readonly uint[] attrs;readonly int[] errors;
        internal Absence(uint account,int service,int pipe,uint[] attributes,int[] pathErrors,bool noProcesses){
            AccountStatus=account;ServiceError=service;PipeError=pipe;NoFixtureProcesses=noProcesses;
            Check(attributes!=null&&pathErrors!=null&&attributes.Length==3&&pathErrors.Length==3,"exact absence probes required");
            attrs=(uint[])attributes.Clone();errors=(int[])pathErrors.Clone();
        }
        internal void Verify(){
            Check(AccountStatus==2221&&ServiceError==1060&&PipeError==2&&NoFixtureProcesses,"fixture absence unverified");
            for(int i=0;i<3;i++)Check(attrs[i]==UInt32.MaxValue&&errors[i]==2,"fixture root absence unverified");
        }
    }
    internal interface Boundary {
        // The adapter must independently verify current authenticated pins and
        // watchdog. Root must be exclusively created, protected and retained.
        void RequireFreshAuthenticatedBinding(Binding binding);
        // Open exact root via trusted fixed NTFS ancestors, reject reparse,
        // hardlinks, owner/DACL mismatch; return exact native observations,
        // including bytes read under retained restrictive handles, inventory.
        Snapshot ReadProtected(Binding binding);
        // Exclusive CREATE_NEW directory operation at exact binding.ArchiveRoot;
        // retain direct handle and return independently observed new identity.
        // Existing root or unknown result is fatal, never adopt or retry it.
        string CreateNewProtectedRoot(Binding binding);
        // Must call the same retained FixedStageHost.VerifyStage() instance,
        // not deserialize, synthesize or copy construction/receipt pins. An
        // internal StageVerification ctor/shape is NOT provenance by itself.
        FixedStageHost.StageVerification ObserveVerifiedStage(Binding binding);
        // CREATE_NEW with exact protected file ACL and write-through + Flush(true).
        // Never overwrite/retry/remove; partial evidence retained on failure.
        void WriteNewAndFlush(Binding binding,string name,byte[] exactBytes);
        // Reobserve exact native account/service/pipe/paths/process absence;
        // never infer from Cleanup return or copied observation fields.
        Absence ObserveFinalAbsence(Binding binding);
        // Must call actual account archive.VerifyAccountOnlyFor and return its
        // freshly re-read ManifestHash under independent expected run/SID/pins.
        string VerifyAccountOnlyArchive(Binding binding);
        // Exact retained independent stage-intent journal final verifier.
        string VerifyStageJournalFinal(Binding binding);
    }
    readonly Binding binding;
    readonly Boundary boundary;
    byte[] observation;
    readonly HashSet<string> sourceIds=new HashSet<string>(StringComparer.Ordinal);
    string rootId,observationId,finalId,stageJournalPin;
    byte[] final;
    bool recordAttempted,recorded,cleanupCheckAttempted,cleanupReady,finalAttempted,finalized;
    private FixtureW3BStageEvidence(Binding expected,Boundary io){
        Check(expected!=null&&io!=null,"missing stage evidence inputs");
        binding=expected;boundary=io;
    }
    internal static FixtureW3BStageEvidence Prepare(Binding expected,Boundary io){return new FixtureW3BStageEvidence(expected,io);}
    byte[] ObserveStage(bool initial){
        var verified=boundary.ObserveVerifiedStage(binding);
        Check(verified!=null,"fresh stage verification required");
        // Revalidate the precise stage snapshot against independently pinned
        // principal/path/artifact values. StageVerification ctor alone is not trust.
        var pins=verified.Pins;
        object[] rows=new object[pins.Length];
        for(int i=0;i<pins.Length;i++){
            Check(pins[i]!=null,"missing stage row");
            rows[i]=new Hashtable{{"path",pins[i].Path},{"directory",pins[i].Directory},
                {"identity",pins[i].Identity},{"acl",pins[i].Acl}};
        }
        var receipt=new Hashtable{{"scope","staging_verify_only"},{"decision","HOLD"},
            {"authorizes_dispatch",verified.AuthorizesDispatch},{"model_invoked",verified.ModelInvoked},
            {"run",verified.Run},{"binary_sha256",verified.BinarySha256},{"protected_absent",verified.ProtectedAbsent},
            {"service_absent",verified.ServiceAbsent},{"control_empty",verified.ControlEmpty},
            {"observation_empty",verified.ObservationEmpty},{"owned_objects",rows}};
        Check(verified.Root==binding.StageRoot,"stage root differs");
        FixedStageHost.ValidateVerificationReceipt(receipt,pins,binding.Run,binding.StageRoot,
            binding.FixtureHash,binding.BrokerSid,binding.ClientSid,binding.DeniedSid);
        var b=new StringBuilder("AIOS_W3B_STAGE_OBSERVATION_V1\n");
        b.Append("run "+binding.Run+"\nmanifest_sha256 "+binding.ManifestHash+"\nfixture_sha256 "+binding.FixtureHash+
            "\nclient_sid "+binding.ClientSid+"\ndenied_sid "+binding.DeniedSid+"\nbroker_sid "+binding.BrokerSid+
            "\ncontroller_pid "+N(binding.ControllerPid)+"\ncontroller_birth "+N(binding.ControllerBirth)+
            "\njournal_identity "+binding.JournalId+"\n");
        var observedIds=new HashSet<string>(StringComparer.Ordinal);observedIds.Add(binding.JournalId);
        foreach(var p in pins){
            Check(observedIds.Add(p.Identity.Substring(0,25)),"source object identity collision");
            b.Append("object "+Enc(p.Path)+" "+(p.Directory?"directory":"file")+" "+p.Identity+" "+Enc(p.Acl)+"\n");
        }
        if(initial)sourceIds.UnionWith(observedIds);
        return Bytes(b.Append("protected_absent true\nservice_absent true\ncontrol_empty true\nobservation_empty true\n"+
            "decision HOLD\nauthorizes_dispatch false\ninventory_verified false\nmodel_invoked false\n").ToString());
    }
    Snapshot Read(int count){
        Snapshot snap=boundary.ReadProtected(binding);
        Check(snap!=null&&snap.Root==binding.ArchiveRoot&&snap.Direct&&snap.Acl==RootAcl&&
            ObjectId(snap.RootIdentity)&&!sourceIds.Contains(snap.RootIdentity)&&snap.Files.Length==count,"archive root/inventory observation mismatch");
        if(rootId!=null)Check(rootId==snap.RootIdentity,"archive root replaced");
        return snap;
    }
    FileObservation Find(Snapshot snap,string name,byte[] expected){
        FileObservation found=null;
        foreach(var f in snap.Files){
            Check(f!=null&&(f.Name==ObservationName||f.Name==FinalName)&&f.Direct&&f.Links==1&&
                f.Acl==FileAcl&&ObjectId(f.Identity)&&!sourceIds.Contains(f.Identity)&&f.Identity!=snap.RootIdentity,"invalid protected archive entry");
            if(f.Name==name){Check(found==null,"duplicate archive entry");found=f;}
        }
        Check(found!=null&&Equal(found.Content,expected),"archive readback bytes differ");
        return found;
    }
    void ReadObservation(Snapshot snap){
        var file=Find(snap,ObservationName,observation);
        Check(observationId==file.Identity,"observation identity changed");
    }
    // Concrete sequencing boundary for W3B.RecordVerifiedStageEvidence.
    // Once attempted (even failure), no retry; hold source stage for review.
    internal void RecordBeforeCleanup(){
        Check(!recordAttempted,"observation already attempted");recordAttempted=true;
        boundary.RequireFreshAuthenticatedBinding(binding);
        observation=ObserveStage(true);
        rootId=boundary.CreateNewProtectedRoot(binding);
        Check(ObjectId(rootId)&&!sourceIds.Contains(rootId),"exclusive archive root identity unavailable");
        Read(0);Check(Equal(observation,ObserveStage(false)),"stage changed before archive write");
        boundary.WriteNewAndFlush(binding,ObservationName,(byte[])observation.Clone());
        observationId=Find(Read(1),ObservationName,observation).Identity;
        ReadObservation(Read(1));Check(Equal(observation,ObserveStage(false)),"stage changed during archive readback");
        boundary.RequireFreshAuthenticatedBinding(binding);
        recorded=true;
    }
    // Adapter must call immediately before RemoveOwnedStage and retain the
    // same stage handles. Failed recheck leaves source stage untouched.
    internal void VerifyReadyForCleanup(){
        Check(recorded&&!finalAttempted&&!cleanupCheckAttempted,"durable observation and one cleanup check required");cleanupCheckAttempted=true;
        boundary.RequireFreshAuthenticatedBinding(binding);ReadObservation(Read(1));
        Check(Equal(observation,ObserveStage(false)),"stage changed before cleanup");
        boundary.RequireFreshAuthenticatedBinding(binding);cleanupReady=true;
    }
    // Caller must invoke this after cleanup + independently verified account-only
    // archive; raw absence and account archive are re-observed, not booleans from Run.
    internal void FinalizeAfterCleanup(){
        Check(recorded&&cleanupReady&&!finalAttempted,"durable observation and fresh pre-cleanup check required; finalization once only");
        finalAttempted=true;boundary.RequireFreshAuthenticatedBinding(binding);
        ReadObservation(Read(1));boundary.ObserveFinalAbsence(binding).Verify();
        string accountHash=boundary.VerifyAccountOnlyArchive(binding);
        Check(HashPin(accountHash),"fresh account-only archive digest required");
        stageJournalPin=boundary.VerifyStageJournalFinal(binding);
        Check(stageJournalPin!=null&&Regex.IsMatch(stageJournalPin,@"\A[0-9a-f]{8}:[0-9a-f]{16}:[0-9a-f]{64}\z")&&ObjectId(stageJournalPin.Substring(0,25))&&stageJournalPin.Substring(0,25)!=rootId&&!sourceIds.Contains(stageJournalPin.Substring(0,25)),"fresh distinct stage journal pin required");
        final=Bytes("AIOS_W3B_STAGE_FINAL_V1\nrun "+binding.Run+"\nmanifest_sha256 "+binding.ManifestHash+
            "\narchive_identity "+rootId+"\nobservation_identity "+observationId+
            "\nobservation_sha256 "+Digest(observation)+"\naccount_manifest_sha256 "+accountHash+
            "\nstage_journal_identity "+stageJournalPin.Substring(0,25)+"\nstage_journal_sha256 "+stageJournalPin.Substring(26)+
            "\naccount_absent true\nservice_absent true\npipe_absent true\nstage_absent true\n"+
            "service_evidence_absent true\njournal_absent true\nfixture_processes_absent true\n"+
            "decision HOLD\nauthorizes_dispatch false\ninventory_verified false\nmodel_invoked false\n");
        boundary.WriteNewAndFlush(binding,FinalName,(byte[])final.Clone());
        Snapshot snap=Read(2);ReadObservation(snap);
        finalId=Find(snap,FinalName,final).Identity;Check(finalId!=observationId,"duplicate evidence identity");
        VerifyFinalCore(accountHash);finalized=true;
    }
    void VerifyFinalCore(string accountHash){
        Snapshot snap=Read(2);ReadObservation(snap);
        Check(Find(snap,FinalName,final).Identity==finalId,"final receipt replaced");
        boundary.ObserveFinalAbsence(binding).Verify();
        Check(boundary.VerifyAccountOnlyArchive(binding)==accountHash,"account archive changed");
        Check(boundary.VerifyStageJournalFinal(binding)==stageJournalPin,"stage journal changed");
        boundary.RequireFreshAuthenticatedBinding(binding);
    }
    // Reverify after finalization. No exposed COMPLETE result can authorize dispatch.
    internal void VerifyFinalEvidence(){
        Check(finalized,"final evidence incomplete");
        boundary.RequireFreshAuthenticatedBinding(binding);
        string accountHash=boundary.VerifyAccountOnlyArchive(binding);
        Check(HashPin(accountHash),"fresh account archive digest required");
        // Compare pinned original final bytes to fresh account hash rather than
        // letting a substituted valid archive become the expected value.
        Check(Utf8.GetString(final).Contains("\naccount_manifest_sha256 "+accountHash+"\n"),"account archive pin differs");
        VerifyFinalCore(accountHash);
    }
}
