"""Pure W3-C durable ownership journal; no native SCM or fixture mutation."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name == "nt", "Windows Framework compiler required")
class W3CNeverStartedJournalTests(unittest.TestCase):
    def test_pure_durable_ownership_journal(self):
        compiler = (Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" /
                    "v4.0.30319" / "csc.exe")
        if not compiler.is_file():
            self.skipTest("Windows Framework x64 compiler unavailable")
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        gac = Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "assembly" / "GAC_MSIL"
        assembly_names = ("System.Management.Automation", "Microsoft.PowerShell.Commands.Management",
                          "Microsoft.PowerShell.Security", "Microsoft.PowerShell.Commands.Utility")
        assemblies = [gac / n / "v4.0_3.0.0.0__31bf3856ad364e35" / (n + ".dll")
                      for n in assembly_names]
        if not all(p.is_file() for p in assemblies):
            self.skipTest("Inbox Windows PowerShell Framework dependencies unavailable")
        sources = [fixtures / f"windows_service_{name}.cs" for name in (
            "stage_host", "host_guard", "host_watchdog", "token_groups", "elevated_telemetry",
            "account", "recovery_root", "w3b_contract", "w3b_evidence", "w3b_native_boundary",
            "w3b_stage_journal", "w3b_outer", "w3c_contract", "w3c_journal",
            "w3c_native_journal_boundary", "w3c_scm",
        )]
        stage = fixtures / "windows_service_staging.ps1"
        harness = r'''using System;
using C=FixtureW3CNeverStartedService;
class W3CPure {
    static readonly string Run=new string('a',32),Store=new string('b',32),Hash=new string('c',64);
    static readonly string Broker="S-1-5-80-278864509-716417496-437406818-2088614628-1978329724";
    static readonly string Client="S-1-5-21-1-2-3-1001",Denied="S-1-5-21-1-2-3-1002",Identity="01234567:0000000000000001:0000000000000002";
    static void Check(bool yes,string reason){if(!yes)throw new Exception(reason);}
    static C.Census Census(C.Pins p){return new C.Census{Complete=true,Image=p.Image,ImageIdentity=p.ImageIdentity,Candidates=2,Inspected=2,MatchingProcesses=0};}
    static C.Absence Absent(C.Pins p,int i){return new C.Absence{Sequence=i,Run=p.Run,Name=p.Name,ManagerAccess=C.ManagerQueryAccess,QueryAccess=C.AbsenceQueryAccess,OpenError=1060,HandleReturned=false,ImageLeaseHeld=true,Images=Census(p)};}
    static C.Snapshot Snapshot(C.Pins p,int i){
        return new C.Snapshot{Sequence=i,Run=p.Run,Name=p.Name,Display=p.Name,Command=p.Command,Account=p.Account,ResolvedSid=p.BrokerSid,
            Group="",Dependencies="",ImageHash=p.ImageHash,ImageIdentity=p.ImageIdentity,Handle=p.OwnedHandle,Type=16,Start=3,ErrorControl=1,Tag=0,
            StatusType=16,State=1,Pid=0,Flags=0,Controls=0,ServiceError=0,Checkpoint=0,WaitHint=0,NeverStartedStatusCode=1077,
            ConfigQuerySucceeded=true,StatusQuerySucceeded=true,NeverStartedQuerySucceeded=true,RetainedOwnedHandle=true,
            ImageLeaseHeld=true,DirectSingleLinkImage=true,Images=Census(p)};
    }
    static C.Scenario Scenario(C.Pins p){
        return new C.Scenario{Before=Absent(p,0),Registered=Snapshot(p,1),BeforeDelete=Snapshot(p,2),After=Absent(p,3),
            ManagerAccess=3,ServiceAccess=0x10005,CreateAttempts=1,DeleteAttempts=1,StartAttempts=0,StopAttempts=0,ChangeConfigAttempts=0,
            ProcessLaunches=0,ModelCalls=0,CreatedHandle=p.OwnedHandle,DeletedHandle=p.OwnedHandle,CreatedNew=true,
            NullVirtualAccountPassword=true,DeleteSucceeded=true,ServiceHandleClosedBeforeAbsence=true,LeaseReleasedAfterAbsence=true};
    }
    sealed class FakeJournal : W3CNeverStartedJournalDraft.Boundary {
        internal readonly W3CNeverStartedJournalDraft.Binding Binding;
        internal readonly System.Collections.Generic.List<W3CNeverStartedJournalDraft.FileObservation> Files=
            new System.Collections.Generic.List<W3CNeverStartedJournalDraft.FileObservation>();
        internal string RootId="01234567:0000000000000010";
        internal bool Auth=true,Collision,WrongRoot,Corrupt,Partial;
        internal int Writes,Creates,Reads;
        internal FakeJournal(W3CNeverStartedJournalDraft.Binding b){Binding=b;}
        public void RequireAuthenticatedController(W3CNeverStartedJournalDraft.Binding b,bool creation){
            if(!Auth||b!=Binding)throw new InvalidOperationException("unauthenticated");
        }
        public string CreateNewRoot(W3CNeverStartedJournalDraft.Binding b){
            Creates++;if(Collision)throw new InvalidOperationException("collision");
            return WrongRoot?"01234567:0000000000000090":RootId;
        }
        public W3CNeverStartedJournalDraft.RootObservation ReadProtected(W3CNeverStartedJournalDraft.Binding b){
            Reads++;return new W3CNeverStartedJournalDraft.RootObservation(b.JournalPath,RootId,W3CNeverStartedJournalDraft.DirAcl,true,Files.ToArray());
        }
        public string WriteNewAndFlush(W3CNeverStartedJournalDraft.Binding b,string name,byte[] content){
            Writes++;string id="01234567:"+((ulong)Writes+32).ToString("x16");
            if(Corrupt)content[0]^=1;
            Files.Add(new W3CNeverStartedJournalDraft.FileObservation(name,id,W3CNeverStartedJournalDraft.FileAcl,true,1,content));
            if(Partial)throw new InvalidOperationException("partial write");
            return id;
        }
    }
    static void RejectJournal(Action f){try{f();}catch(InvalidOperationException){return;}throw new Exception("invalid journal transition accepted");}
    static W3CNeverStartedJournalDraft.Binding Binding(string broker=null,string stageJournal=null){
        return new W3CNeverStartedJournalDraft.Binding(Run,Store,@"C:\ProgramData",new string('d',64),new string('e',64),101,102,
            Client,Denied,broker??Broker,"01234567:0000000000000002:0000000000000002",Identity,Hash,
            "01234567:0000000000000003",stageJournal??"01234567:0000000000000004",new string('f',64));
    }
    static void JournalTests(){
        var b=Binding();var fake=new FakeJournal(b);var j=W3CNeverStartedJournalDraft.Prepare(b,fake);
        var p=b.Pins(73);var s=Scenario(p);
        RejectJournal(()=>j.RecordReturnedOwnedHandle(73));
        j.RecordCreateIntent(s.Before);Check(fake.Writes==1&&fake.Creates==1,"create intent not durably recorded");
        RejectJournal(()=>j.RecordCreateIntent(s.Before));j.VerifyReadyForCreate(()=>s.Before);j.RecordReturnedOwnedHandle(73);j.RecordRegistered(s.Registered);
        j.RecordDeleteIntent(s.BeforeDelete);j.VerifyReadyForDelete(()=>s.BeforeDelete);j.RecordDeleteReturned(73,true);j.RecordClosedAndAbsent(true,s.After);
        string digest=j.Finalize(s);Check(j.VerifyFinal()==digest&&fake.Writes==7&&fake.Reads>=21,"complete journal mismatch");
        string[] names={"create-intent.txt","created-handle.txt","registered.txt","delete-intent.txt","delete-returned.txt","closed-absent.txt","final.txt"};
        string previous=new string('0',64);int i=0;
        foreach(var f in fake.Files){
            Check(f.Name==names[i++],"record sequence differs");
            string content=System.Text.Encoding.UTF8.GetString(f.Content);
            Check(content.Contains("_V2\n")&&content.Contains("controller_birth 102\n")&&content.Contains("previous_sha256 "+previous+"\n")&&content.Contains("decision HOLD\nauthorizes_dispatch false\ninventory_verified false\nnative_evidence false\n"),"authority or pins missing");
            using(var h=System.Security.Cryptography.SHA256.Create())previous=BitConverter.ToString(h.ComputeHash(f.Content)).Replace("-","").ToLowerInvariant();
        }
        Check(i==7&&previous==digest,"final digest chain differs");RejectJournal(()=>j.Finalize(s));
        var original=fake.Files[0];fake.Files[0]=new W3CNeverStartedJournalDraft.FileObservation(original.Name,"01234567:0000000000000081",original.Acl,true,1,original.Content);
        RejectJournal(()=>j.VerifyFinal());fake.Files[0]=original;RejectJournal(()=>j.VerifyFinal());
        RejectJournal(()=>Binding(broker:"S-1-5-80-1-2-3-4-5"));
        RejectJournal(()=>Binding(stageJournal:"01234567:0000000000000003"));
        fake=new FakeJournal(b);j=W3CNeverStartedJournalDraft.Prepare(b,fake);fake.Auth=false;
        RejectJournal(()=>j.RecordCreateIntent(s.Before));Check(fake.Creates==0,"unauthenticated root create");fake.Auth=true;RejectJournal(()=>j.RecordCreateIntent(s.Before));
        foreach(Action<FakeJournal> bad in new Action<FakeJournal>[] {x=>x.Collision=true,x=>x.WrongRoot=true,x=>x.Corrupt=true,x=>x.Partial=true}){
            fake=new FakeJournal(b);j=W3CNeverStartedJournalDraft.Prepare(b,fake);bad(fake);
            RejectJournal(()=>j.RecordCreateIntent(s.Before));RejectJournal(()=>j.RecordCreateIntent(s.Before));RejectJournal(()=>j.RecordReturnedOwnedHandle(73));
            Check(fake.Creates==1&&fake.Writes<=1,"failed creation retried");
        }
        fake=new FakeJournal(b);j=W3CNeverStartedJournalDraft.Prepare(b,fake);s=Scenario(p);
        j.RecordCreateIntent(s.Before);var fresh=Absent(p,0);fresh.OpenError=5;
        RejectJournal(()=>j.VerifyReadyForCreate(()=>fresh));RejectJournal(()=>j.VerifyReadyForCreate(()=>s.Before));Check(fake.Writes==1,"stale create observation accepted");
        fake=new FakeJournal(b);j=W3CNeverStartedJournalDraft.Prepare(b,fake);s=Scenario(p);
        j.RecordCreateIntent(s.Before);RejectJournal(()=>j.RecordReturnedOwnedHandle(73));Check(fake.Writes==1,"missing fresh creation check accepted");
        fake=new FakeJournal(b);j=W3CNeverStartedJournalDraft.Prepare(b,fake);s=Scenario(p);
        j.RecordCreateIntent(s.Before);j.VerifyReadyForCreate(()=>s.Before);j.RecordReturnedOwnedHandle(73);j.RecordRegistered(s.Registered);j.RecordDeleteIntent(s.BeforeDelete);
        var badDelete=Snapshot(p,2);badDelete.Pid=99;RejectJournal(()=>j.VerifyReadyForDelete(()=>badDelete));RejectJournal(()=>j.VerifyReadyForDelete(()=>s.BeforeDelete));Check(fake.Writes==4,"stale delete observation accepted");
        fake=new FakeJournal(b);j=W3CNeverStartedJournalDraft.Prepare(b,fake);s=Scenario(p);s.Before.ManagerAccess=3;
        RejectJournal(()=>j.RecordCreateIntent(s.Before));Check(fake.Creates==0,"create-capable absence manager accepted");
        fake=new FakeJournal(b);j=W3CNeverStartedJournalDraft.Prepare(b,fake);s=Scenario(p);s.Before.OpenError=5;
        RejectJournal(()=>j.RecordCreateIntent(s.Before));Check(fake.Creates==0,"unknown absence accepted");
        fake=new FakeJournal(b);j=W3CNeverStartedJournalDraft.Prepare(b,fake);s=Scenario(p);
        j.RecordCreateIntent(s.Before);j.VerifyReadyForCreate(()=>s.Before);j.RecordReturnedOwnedHandle(73);s.Registered.NeverStartedStatusCode=0;
        RejectJournal(()=>j.RecordRegistered(s.Registered));Check(fake.Writes==2,"bad registered status accepted");
        fake=new FakeJournal(b);j=W3CNeverStartedJournalDraft.Prepare(b,fake);s=Scenario(p);
        j.RecordCreateIntent(s.Before);j.VerifyReadyForCreate(()=>s.Before);j.RecordReturnedOwnedHandle(73);j.RecordRegistered(s.Registered);s.BeforeDelete.Handle=74;
        RejectJournal(()=>j.RecordDeleteIntent(s.BeforeDelete));Check(fake.Writes==3,"substituted service handle accepted");
        fake=new FakeJournal(b);j=W3CNeverStartedJournalDraft.Prepare(b,fake);s=Scenario(p);
        j.RecordCreateIntent(s.Before);j.VerifyReadyForCreate(()=>s.Before);j.RecordReturnedOwnedHandle(73);j.RecordRegistered(s.Registered);j.RecordDeleteIntent(s.BeforeDelete);j.VerifyReadyForDelete(()=>s.BeforeDelete);
        RejectJournal(()=>j.RecordDeleteReturned(73,false));Check(fake.Writes==4,"failed deletion recorded");
        fake=new FakeJournal(b);j=W3CNeverStartedJournalDraft.Prepare(b,fake);s=Scenario(p);
        j.RecordCreateIntent(s.Before);j.VerifyReadyForCreate(()=>s.Before);j.RecordReturnedOwnedHandle(73);j.RecordRegistered(s.Registered);j.RecordDeleteIntent(s.BeforeDelete);j.VerifyReadyForDelete(()=>s.BeforeDelete);j.RecordDeleteReturned(73,true);
        RejectJournal(()=>j.RecordClosedAndAbsent(false,s.After));Check(fake.Writes==5,"unverified handle closure recorded");
        fake=new FakeJournal(b);j=W3CNeverStartedJournalDraft.Prepare(b,fake);s=Scenario(p);
        j.RecordCreateIntent(s.Before);j.VerifyReadyForCreate(()=>s.Before);j.RecordReturnedOwnedHandle(73);j.RecordRegistered(s.Registered);j.RecordDeleteIntent(s.BeforeDelete);j.VerifyReadyForDelete(()=>s.BeforeDelete);j.RecordDeleteReturned(73,true);j.RecordClosedAndAbsent(true,s.After);
        s.Registered.Images.Candidates=3;s.Registered.Images.Inspected=3;RejectJournal(()=>j.Finalize(s));Check(fake.Writes==6,"substituted past census accepted");
    }

    static void NativeActivationAndDirectPathPure(){
        Check(!W3CStoppedServiceDraft.NativeActivationEnabled,"native activation must remain disabled");
        var b=Binding();var fake=new FakeJournal(b);var j=W3CNeverStartedJournalDraft.Prepare(b,fake);int called=0;
        RejectJournal(()=>W3CStoppedServiceDraft.Prepare(b,j,()=>called++));Check(called==0&&fake.Creates==0&&fake.Writes==0,"activation reached fake native prerequisites");
        Check(W3CStoppedServiceDraft.ExactDirectPath(@"C:\",@"\\?\C:\")&&
            W3CStoppedServiceDraft.ExactDirectPath(@"C:\ProgramData\exact\fixture.exe",@"\\?\c:\programdata\EXACT\fixture.exe"),"exact direct path rejected");
        foreach(var bad in new[]{@"C:\ProgramData\exact\fixture.exe",@"\\?\D:\ProgramData\exact\fixture.exe",@"\\?\C:\ProgramData\other\fixture.exe",
            @"\\?\C:\ProgramData\exact\fixture.exe:other",@"\\?\UNC\server\share\fixture.exe",null})
            Check(!W3CStoppedServiceDraft.ExactDirectPath(@"C:\ProgramData\exact\fixture.exe",bad),"wrong named path accepted");
        foreach(var bad in new[]{@"C:\ProgramData\..\fixture.exe",@"C:\ProgramData\x.\fixture.exe",@"C:\ProgramData\x \\fixture.exe",@"\\server\share\fixture.exe",@"C:\x:ads",null})
            Check(!W3CStoppedServiceDraft.ExactDirectPath(bad,@"\\?\"+bad),"noncanonical expected path accepted");
    }
    static void NativeBoundaryLatchPure(){
        var b=Binding(); var flags=System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic;
        var t=typeof(W3BProtectedBoundaryDraft).GetNestedType("W3CJournalBoundary",System.Reflection.BindingFlags.NonPublic);
        var ctor=t.GetConstructor(flags,null,new[]{typeof(W3CNeverStartedJournalDraft.Binding),typeof(Action<W3CNeverStartedJournalDraft.Binding,bool>)},null);
        Action<W3CNeverStartedJournalDraft.Binding,bool> never=(binding,create)=>{throw new Exception("must not reach callback");};
        foreach(bool root in new[]{true,false}){
            object o=ctor.Invoke(new object[]{b,never});var io=(W3CNeverStartedJournalDraft.Boundary)o;
            // Even valid binding + callback must hit activation latch before
            // any host/native check or callback, not just malformed arguments.
            if(root)RejectJournal(()=>io.CreateNewRoot(b));else RejectJournal(()=>io.WriteNewAndFlush(b,"invalid",new byte[]{1}));
            Check((bool)t.GetField("failed",flags).GetValue(o),"failure not latched");
            if(root)Check((bool)t.GetField("rootAttempted",flags).GetValue(o),"root attempt not latched");
            RejectJournal(()=>io.CreateNewRoot(null));
            ((IDisposable)o).Dispose();
        }
    }
    static int Main(){JournalTests();NativeActivationAndDirectPathPure();NativeBoundaryLatchPure();return 0;}
}'''
        with tempfile.TemporaryDirectory(prefix="aios-w3c-pure-") as directory:
            test = Path(directory) / "W3CPure.cs"
            test.write_text(harness, encoding="utf-8")
            exe = Path(directory) / "pure.exe"
            built = subprocess.run([str(compiler), "/nologo", "/target:exe", "/platform:x64",
                                    "/warnaserror+", "/main:W3CPure", f"/out:{exe}",
                                    f"/resource:{stage},Aios.Governor.Stage.ps1",
                                    *[f"/reference:{p}" for p in assemblies],
                                    str(test), *map(str, sources)],
                                   cwd=directory, capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            # The only entry point is the pure regression harness. The
            # private boundary receives valid binding and the hard-disabled
            # guard short-circuits before any native/host operation. SCM
            # adapter and stage/account methods are linked, never invoked.
            checked = subprocess.run([str(exe)], cwd=directory, capture_output=True,
                                     text=True, timeout=5)
            self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)

if __name__ == '__main__':
    unittest.main()
