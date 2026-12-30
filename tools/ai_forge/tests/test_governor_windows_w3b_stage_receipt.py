"""Pure W3-B stage verification receipt regression; no runspace or native calls."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


def run_probe(host, stage, compiler, assemblies):
    """Compile the actual host source and invoke only the pure test Main."""
    digest = hashlib.sha256(stage.read_bytes()).hexdigest()
    if digest not in host.read_text(encoding="utf-8"):
        raise AssertionError("stage literal hash does not match host")
    source = r"""
using System; using System.Collections; using System.IO;
using Pin=FixedStageHost.StagePin;
internal static class StageReceiptProbe {
    static readonly string Run=new string('a',32), Hash=new string('b',64);
    static readonly string Root=@"C:\ProgramData\AIOSGovernorFixture-"+Run;
    const string Broker="S-1-5-80-278864509-716417496-437406818-2088614628-1978329724", Client="S-1-5-21-1-2-3-1001", Denied="S-1-5-21-1-2-3-1002";
    static readonly string[] Paths={Root,Path.Combine(Root,"fixture.exe"),Path.Combine(Root,"control"),Path.Combine(Root,"observation")};
    const string Prefix="O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
    const string Inherited="O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    // Independent literal ACL controls: do not generate from validator.
    static readonly string[] Acls={
        Prefix+"(A;;0x001200ad;;;"+Broker+")(A;;0x001000a0;;;"+Client+")(A;;0x001000a0;;;"+Denied+")",
        Prefix+"(A;;FRFX;;;"+Broker+")(A;;FRFX;;;"+Client+")(A;;FRFX;;;"+Denied+")",
        Inherited+"(A;OICI;FRFX;;;"+Broker+")(A;;0x001000a0;;;"+Client+")",
        Inherited+"(A;;0x001200ab;;;"+Broker+")(A;OIIO;0x001301bf;;;"+Broker+")"
    };
    static void TestExactAbsence(){
        Check(AiosGovernorStageNativeV1.IsExactAbsence(uint.MaxValue,2));
        foreach(int error in new[]{0,3,5,32,87,123})
            Check(!AiosGovernorStageNativeV1.IsExactAbsence(uint.MaxValue,error));
        Check(!AiosGovernorStageNativeV1.IsExactAbsence(0,2));
        Check(!AiosGovernorStageNativeV1.IsExactAbsence(16,2));
    }
    static void Check(bool good){if(!good)throw new Exception("W3-B stage receipt regression");}
    static Pin[] Original(){
        Pin[] rows=new Pin[4];
        for(int i=0;i<4;i++)rows[i]=new Pin(Paths[i],i!=1,"12345678:"+((ulong)i+1).ToString("x16")+":0102030405060708",Acls[i]);
        return rows;
    }
    static Hashtable Receipt(Pin[] original){
        object[] rows=new object[4];
        for(int i=0;i<4;i++)rows[i]=new Hashtable(StringComparer.Ordinal){
            {"path",original[i].Path},{"directory",original[i].Directory},
            {"identity",original[i].Identity},{"acl",original[i].Acl}};
        return new Hashtable(StringComparer.Ordinal){
            {"scope","staging_verify_only"},{"decision","HOLD"},{"authorizes_dispatch",false},{"model_invoked",false},
            {"run",Run},{"binary_sha256",Hash},{"protected_absent",true},{"service_absent",true},
            {"control_empty",true},{"observation_empty",true},{"owned_objects",rows}};
    }
    static FixedStageHost.StageVerification Validate(Hashtable receipt,Pin[] pins){
        return FixedStageHost.ValidateVerificationReceipt(receipt,pins,Run,Root,Hash,Broker,Client,Denied);
    }
    static void Reject(Action f){try{f();}catch(InvalidOperationException){return;}catch(ArgumentException){return;}throw new Exception("bad receipt accepted");}
    static void BadTop(string key,object value){
        Pin[] pins=Original();Hashtable receipt=Receipt(pins);receipt[key]=value;
        Reject(()=>Validate(receipt,pins));
    }
    static void BadRow(int index,string key,object value){
        Pin[] pins=Original();Hashtable receipt=Receipt(pins);
        ((Hashtable)((object[])receipt["owned_objects"])[index])[key]=value;
        Reject(()=>Validate(receipt,pins));
    }

    sealed class FakeDurable : FixtureW3BStageEvidence.Boundary {
        internal readonly FixtureW3BStageEvidence.Binding Expected;
        internal readonly System.Collections.Generic.List<FixtureW3BStageEvidence.FileObservation> Files=
            new System.Collections.Generic.List<FixtureW3BStageEvidence.FileObservation>();
        internal string RootId="12345678:0000000000000010", Acl=FixtureW3BStageEvidence.RootAcl;
        internal string ArchiveHash=new string('d',64);
        internal string JournalPin="12345678:0000000000000080:"+new string('e',64);
        internal int JournalReads,ChangeAtJournalRead; internal bool FaultJournal;
        internal uint AccountStatus=2221;
        internal int ServiceError=1060,PipeError=2,PathError=2;
        internal bool NoProcesses=true,Fresh=true,FaultWrite=false,Corrupt=false,Direct=true;
        internal int Writes,Reads,Absences,Archives,Creates,StageReads,ChangeAtStageRead;
        internal bool ExistingRoot,UnknownCreate,WrongCreatedId,ChangedStage;
        public string CreateNewProtectedRoot(FixtureW3BStageEvidence.Binding b){
            Check(b==Expected);Creates++;
            if(ExistingRoot)throw new InvalidOperationException("collision");
            return UnknownCreate?null:WrongCreatedId?"12345678:0000000000000090":RootId;
        }
        public FixedStageHost.StageVerification ObserveVerifiedStage(FixtureW3BStageEvidence.Binding b){
            Check(b==Expected);StageReads++;var pins=Original();
            if(ChangedStage||(ChangeAtStageRead>0&&StageReads>=ChangeAtStageRead))pins[1]=new Pin(pins[1].Path,false,"12345678:0000000000000070:0102030405060708",pins[1].Acl);
            return Validate(Receipt(pins),pins);
        }
        internal FakeDurable(FixtureW3BStageEvidence.Binding expected){Expected=expected;}
        public void RequireFreshAuthenticatedBinding(FixtureW3BStageEvidence.Binding b){Check(b==Expected&&Fresh);}
        public FixtureW3BStageEvidence.Snapshot ReadProtected(FixtureW3BStageEvidence.Binding b){
            Check(b==Expected);Reads++;
            return new FixtureW3BStageEvidence.Snapshot(b.ArchiveRoot,RootId,Acl,Direct,Files.ToArray());
        }
        public void WriteNewAndFlush(FixtureW3BStageEvidence.Binding b,string name,byte[] content){
            Check(b==Expected);Writes++;if(Corrupt)content[0]^=1;
            Files.Add(new FixtureW3BStageEvidence.FileObservation(name,"12345678:"+((ulong)Writes+32).ToString("x16"),FixtureW3BStageEvidence.FileAcl,true,1,content));
            if(FaultWrite)throw new InvalidOperationException("partial durable write");
        }
        public FixtureW3BStageEvidence.Absence ObserveFinalAbsence(FixtureW3BStageEvidence.Binding b){
            Check(b==Expected);Absences++;
            return new FixtureW3BStageEvidence.Absence(AccountStatus,ServiceError,PipeError,new uint[]{uint.MaxValue,uint.MaxValue,uint.MaxValue},new[]{2,2,PathError},NoProcesses);
        }
        public string VerifyAccountOnlyArchive(FixtureW3BStageEvidence.Binding b){Check(b==Expected);Archives++;return ArchiveHash;}
        public string VerifyStageJournalFinal(FixtureW3BStageEvidence.Binding b){
            Check(b==Expected);JournalReads++;
            if(FaultJournal)throw new InvalidOperationException("synthetic journal read failure");
            if(ChangeAtJournalRead>0&&JournalReads>=ChangeAtJournalRead)
                return "12345678:0000000000000080:"+new string('f',64);
            return JournalPin;
        }
    }
    static FixtureW3BStageEvidence.Binding EvidenceBinding(){
        return new FixtureW3BStageEvidence.Binding(Run,@"C:\ProgramData","12345678:0000000000000011",Client,Denied,Broker,101,102,new string('c',64),Hash);
    }
    static FixtureW3BStageEvidence Evidence(FakeDurable fake){return FixtureW3BStageEvidence.Prepare(fake.Expected,fake);}
    static void EvidenceTests(){
        var binding=EvidenceBinding();var fake=new FakeDurable(binding);var evidence=Evidence(fake);
        Reject(()=>evidence.FinalizeAfterCleanup());Reject(()=>evidence.VerifyFinalEvidence());
        evidence.RecordBeforeCleanup();Check(fake.Writes==1&&fake.Reads==3&&fake.Creates==1&&fake.StageReads==3);
        Reject(()=>evidence.FinalizeAfterCleanup());evidence.VerifyReadyForCleanup();Check(fake.StageReads==4);
        Reject(()=>evidence.RecordBeforeCleanup());evidence.FinalizeAfterCleanup();evidence.VerifyFinalEvidence();
        Check(fake.Writes==2&&fake.Absences>=3&&fake.Archives>=3&&fake.JournalReads==3);
        var obs=System.Text.Encoding.UTF8.GetString(fake.Files[0].Content);
        var final=System.Text.Encoding.UTF8.GetString(fake.Files[1].Content);
        Check(obs.Contains("denied_sid "+Denied+"\n")&&obs.Contains("journal_identity "+binding.JournalId+"\n")&&
            obs.Contains("fixture_sha256 "+Hash+"\n")&&
            final.Contains("stage_journal_identity 12345678:0000000000000080\n")&&
            final.Contains("stage_journal_sha256 "+new string('e',64)+"\n")&&
            final.Contains("decision HOLD\nauthorizes_dispatch false\ninventory_verified false\nmodel_invoked false\n"));
        fake.ArchiveHash=new string('e',64);Reject(()=>evidence.VerifyFinalEvidence());
        // Missing/malformed, zero identity, and aliases of an independently
        // retained source/account-journal/archive-root ID cannot be finalized.
        foreach(string badPin in new string[]{null,"","bad",
            "12345678:0000000000000080:"+new string('E',64),
            "12345678:0000000000000000:"+new string('e',64),
            binding.JournalId+":"+new string('e',64),
            "12345678:0000000000000001:"+new string('e',64),
            "12345678:0000000000000010:"+new string('e',64)}){
            fake=new FakeDurable(binding);evidence=Evidence(fake);evidence.RecordBeforeCleanup();evidence.VerifyReadyForCleanup();
            fake.JournalPin=badPin;Reject(()=>evidence.FinalizeAfterCleanup());
            Check(fake.JournalReads==1&&fake.Writes==1);Reject(()=>evidence.FinalizeAfterCleanup());Reject(()=>evidence.VerifyFinalEvidence());
        }
        // An exception from the independent journal cannot become a final receipt.
        fake=new FakeDurable(binding);evidence=Evidence(fake);evidence.RecordBeforeCleanup();evidence.VerifyReadyForCleanup();
        fake.FaultJournal=true;Reject(()=>evidence.FinalizeAfterCleanup());Check(fake.Writes==1&&fake.JournalReads==1);
        Reject(()=>evidence.FinalizeAfterCleanup());Reject(()=>evidence.VerifyFinalEvidence());
        // A changed but syntactically valid hash after the first read means the
        // final file may remain, but the operation is not finalized or retried.
        fake=new FakeDurable(binding);evidence=Evidence(fake);evidence.RecordBeforeCleanup();evidence.VerifyReadyForCleanup();
        fake.ChangeAtJournalRead=2;Reject(()=>evidence.FinalizeAfterCleanup());Check(fake.Writes==2&&fake.JournalReads==2);
        Reject(()=>evidence.FinalizeAfterCleanup());Reject(()=>evidence.VerifyFinalEvidence());
        // Independently replacing root or hash after initial successful finalization
        // does not change the pinned expectation for a later verification.
        foreach(string replacement in new[]{"12345678:0000000000000081:"+new string('e',64),
            "12345678:0000000000000080:"+new string('f',64)}){
            fake=new FakeDurable(binding);evidence=Evidence(fake);evidence.RecordBeforeCleanup();evidence.VerifyReadyForCleanup();evidence.FinalizeAfterCleanup();
            Check(fake.Writes==2&&fake.JournalReads==2);fake.JournalPin=replacement;
            Reject(()=>evidence.VerifyFinalEvidence());Check(fake.Writes==2&&fake.JournalReads==3);
        }

        fake=new FakeDurable(binding);evidence=Evidence(fake);fake.FaultWrite=true;Reject(()=>evidence.RecordBeforeCleanup());
        Check(fake.Writes==1&&fake.Files.Count==1);Reject(()=>evidence.RecordBeforeCleanup());Reject(()=>evidence.FinalizeAfterCleanup());
        fake=new FakeDurable(binding);evidence=Evidence(fake);fake.Corrupt=true;Reject(()=>evidence.RecordBeforeCleanup());Reject(()=>evidence.FinalizeAfterCleanup());
        fake=new FakeDurable(binding);evidence=Evidence(fake);fake.Acl+="(A;;FA;;;WD)";Reject(()=>evidence.RecordBeforeCleanup());Check(fake.Writes==0);
        fake=new FakeDurable(binding);evidence=Evidence(fake);fake.Direct=false;Reject(()=>evidence.RecordBeforeCleanup());Check(fake.Writes==0);
        fake=new FakeDurable(binding);evidence=Evidence(fake);evidence.RecordBeforeCleanup();evidence.VerifyReadyForCleanup();fake.RootId="12345678:0000000000000020";
        Reject(()=>evidence.FinalizeAfterCleanup());Check(fake.Writes==1);
        fake=new FakeDurable(binding);evidence=Evidence(fake);evidence.RecordBeforeCleanup();
        evidence.VerifyReadyForCleanup();var original=fake.Files[0];fake.Files[0]=new FixtureW3BStageEvidence.FileObservation(original.Name,"12345678:0000000000000041",original.Acl,true,1,original.Content);
        Reject(()=>evidence.FinalizeAfterCleanup());Check(fake.Writes==1);
        Reject(()=>new FixtureW3BStageEvidence.Binding(Run,@"C:\ProgramData",binding.JournalId,Client,Denied,"S-1-5-80-11-22-33-44-55",101,102,binding.ManifestHash,Hash));
        foreach(Action<FakeDurable> badCreate in new Action<FakeDurable>[]{x=>x.ExistingRoot=true,x=>x.UnknownCreate=true,x=>x.WrongCreatedId=true}){
            fake=new FakeDurable(binding);evidence=Evidence(fake);badCreate(fake);Reject(()=>evidence.RecordBeforeCleanup());
            Check(fake.Creates==1&&fake.Writes==0);Reject(()=>evidence.RecordBeforeCleanup());
        }
        fake=new FakeDurable(binding);evidence=Evidence(fake);evidence.RecordBeforeCleanup();fake.ChangedStage=true;
        Reject(()=>evidence.VerifyReadyForCleanup());fake.ChangedStage=false;Reject(()=>evidence.VerifyReadyForCleanup());Reject(()=>evidence.FinalizeAfterCleanup());Check(fake.Writes==1);
        foreach(int changeAt in new[]{2,3}){fake=new FakeDurable(binding);evidence=Evidence(fake);fake.ChangeAtStageRead=changeAt;Reject(()=>evidence.RecordBeforeCleanup());Check(fake.Writes==changeAt-2);Reject(()=>evidence.RecordBeforeCleanup());}
        foreach(Action<FakeDurable> breakAbsence in new Action<FakeDurable>[]{
            x=>x.AccountStatus=5,x=>x.ServiceError=5,x=>x.PipeError=121,x=>x.PathError=3,x=>x.NoProcesses=false,x=>x.ArchiveHash="bad"}){
            fake=new FakeDurable(binding);evidence=Evidence(fake);evidence.RecordBeforeCleanup();evidence.VerifyReadyForCleanup();breakAbsence(fake);
            Reject(()=>evidence.FinalizeAfterCleanup());Check(fake.Writes==1);Reject(()=>evidence.FinalizeAfterCleanup());
        }
    }

    static int Main(){
        EvidenceTests();
        TestExactAbsence();
        Pin[] original=Original();Hashtable valid=Receipt(original);
        var observed=Validate(valid,original);
        Check(observed.Run==Run&&observed.Root==Root&&observed.BinarySha256==Hash&&
            observed.ProtectedAbsent&&observed.ServiceAbsent&&observed.ControlEmpty&&observed.ObservationEmpty&&
            !observed.AuthorizesDispatch&&!observed.ModelInvoked&&observed.Pins.Length==4);
        var copy=observed.Pins;copy[0]=null;Check(observed.Pins[0]!=null);
        // Missing, extra, case-altered, wrong-type or false fields fail closed.
        foreach(string key in new[]{"protected_absent","service_absent","control_empty","observation_empty"}){
            BadTop(key,false);BadTop(key,"true");BadTop(key,1);
        }
        foreach(string key in new[]{"authorizes_dispatch","model_invoked"}){BadTop(key,true);BadTop(key,"false");}
        BadTop("scope","staging_only");BadTop("decision","ALLOW");
        BadTop("run",new string('c',32));BadTop("binary_sha256",new string('c',64));
        BadTop("extra",false);BadTop("owned_objects",null);BadTop("owned_objects",new object[3]);BadTop("owned_objects",new object[5]);
        original=Original();valid=Receipt(original);valid.Remove("control_empty");Reject(()=>Validate(valid,original));
        original=Original();valid=Receipt(original);valid["Run"]=valid["run"];valid.Remove("run");Reject(()=>Validate(valid,original));
        for(int i=0;i<4;i++){
            BadRow(i,"path",Paths[(i+1)%4]);BadRow(i,"directory",i==1);BadRow(i,"identity","bad");
            BadRow(i,"acl",Acls[i]+"(A;;FA;;;WD)");BadRow(i,"extra",true);
        }
        original=Original();valid=Receipt(original);((Hashtable)((object[])valid["owned_objects"])[2]).Remove("acl");Reject(()=>Validate(valid,original));
        original=Original();valid=Receipt(original);var rows=(object[])valid["owned_objects"];object tmp=rows[0];rows[0]=rows[1];rows[1]=tmp;Reject(()=>Validate(valid,original));
        original=Original();valid=Receipt(original);((object[])valid["owned_objects"])[2]=null;Reject(()=>Validate(valid,original));
        // Even a self-consistent forged receipt cannot override original
        // independently expected ACLs/paths or a malformed identity.
        original=Original();original[1]=new Pin(Paths[1],false,original[1].Identity,Acls[1]+"(A;;FA;;;WD)");valid=Receipt(original);Reject(()=>Validate(valid,original));
        original=Original();original[1]=new Pin(Paths[1],false,original[0].Identity,Acls[1]);valid=Receipt(original);Reject(()=>Validate(valid,original));
        original=Original();original[1]=new Pin(Paths[1],false,"12345678:0000000000000000:0102030405060708",Acls[1]);valid=Receipt(original);Reject(()=>Validate(valid,original));
        original=Original();original[1]=new Pin(Paths[1],false,"12345678:0000000000000002:0000000000000000",Acls[1]);valid=Receipt(original);Reject(()=>Validate(valid,original));
        original=Original();valid=Receipt(original);Reject(()=>Validate(valid,null));
        Reject(()=>FixedStageHost.ValidateVerificationReceipt(valid,original,Run,Root,Hash,Broker,Client,Client));
        return 0;
    }
}
"""
    with tempfile.TemporaryDirectory(prefix="aios-w3b-stage-pure-") as temp:
        path = Path(temp)
        probe = path / "StageReceiptProbe.cs"
        probe.write_text(source, encoding="utf-8")
        native = path / "StageNative.cs"
        native.write_text(stage.read_text(encoding="utf-8").split('Add-Type -TypeDefinition @"', 1)[1].split('"@ -ErrorAction Stop', 1)[0], encoding="utf-8")
        output = path / "StageReceiptProbe.exe"
        # Link the reviewed native boundary without running any privileged code.
        # The only entry point is the pure regression harness above.
        adapter_sources = [host.with_name(f"windows_service_{name}.cs") for name in (
            "host_guard", "host_watchdog", "token_groups", "elevated_telemetry",
            "account", "recovery_root", "w3b_contract", "w3b_evidence",
            "w3b_native_boundary", "w3b_stage_journal", "w3b_outer",
        )]
        built = subprocess.run(
            [str(compiler), "/nologo", "/target:exe", "/platform:x64",
             "/warnaserror+", "/main:StageReceiptProbe", f"/out:{output}",
             f"/resource:{stage},Aios.Governor.Stage.ps1",
             *[f"/reference:{p}" for p in assemblies], str(host), str(native),
             str(probe), *map(str, adapter_sources)],
            cwd=temp, capture_output=True, text=True, timeout=30, check=False)
        if built.returncode != 0:
            raise AssertionError(built.stdout + built.stderr)
        tested = subprocess.run([str(output)], cwd=temp, capture_output=True,
                                text=True, timeout=5, check=False)
        if tested.returncode != 0:
            raise AssertionError(tested.stdout + tested.stderr)


@unittest.skipUnless(os.name == "nt", "Windows Framework compiler required")
class W3BStageReceiptTests(unittest.TestCase):
    def test_exact_verified_receipt_and_original_stage_pins(self):
        system = Path(os.environ["SystemRoot"])
        compiler = system / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
        gac = system / "Microsoft.NET" / "assembly" / "GAC_MSIL"
        names = ("System.Management.Automation", "Microsoft.PowerShell.Commands.Management",
                 "Microsoft.PowerShell.Security", "Microsoft.PowerShell.Commands.Utility")
        assemblies = [gac / n / "v4.0_3.0.0.0__31bf3856ad364e35" / (n+".dll") for n in names]
        if not compiler.is_file() or not all(p.is_file() for p in assemblies):
            self.skipTest("Inbox Windows PowerShell Framework compiler/dependencies unavailable")
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        run_probe(fixtures / "windows_service_stage_host.cs",
                  fixtures / "windows_service_staging.ps1", compiler, assemblies)


if __name__ == "__main__":
    unittest.main()
