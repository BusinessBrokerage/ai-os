"""Pure W3-C stopped-service contract; no native SCM or fixture mutation."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name == "nt", "Windows Framework compiler required")
class W3CNeverStartedContractTests(unittest.TestCase):
    def test_pure_never_started_rights_identity_and_absence(self):
        compiler = (Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" /
                    "v4.0.30319" / "csc.exe")
        if not compiler.is_file():
            self.skipTest("Windows Framework x64 compiler unavailable")
        source = (Path(__file__).resolve().parents[1] / "fixtures" /
                  "windows_service_w3c_contract.cs")
        harness = r'''using System;
using C=FixtureW3CNeverStartedService;
class W3CPure {
    static readonly string Run=new string('a',32),Store=new string('b',32),Hash=new string('c',64);
    static readonly string Broker="S-1-5-80-278864509-716417496-437406818-2088614628-1978329724";
    static readonly string Client="S-1-5-21-1-2-3-1001",Denied="S-1-5-21-1-2-3-1002",Identity="01234567:0000000000000001:0000000000000002";
    static C.Pins Pins(string run=null,string store=null,string root=null,string hash=null,string identity=null,string broker=null,string client=null,string denied=null,ulong handle=73){
        return new C.Pins(run??Run,store??Store,root??"C:\\ProgramData",hash??Hash,identity??Identity,broker??Broker,client??Client,denied??Denied,handle);
    }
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
    static void Safe(C.Result r){
        Check(r.Decision=="HOLD"&&!r.AuthorizesDispatch&&!r.NativeServiceVerified&&!r.InventoryVerified&&!r.ReleaseEvidence,"synthetic result must never authorize");
    }
    static void Reject(Action<C.Scenario> alter,string stage){
        var p=Pins();var s=Scenario(p);alter(s);var r=C.Evaluate(p,s);Safe(r);
        Check(!r.MatchesPureContract&&Array.IndexOf(r.Failures,stage)>=0,"accepted or misclassified "+stage);
    }
    static void BadPins(C.Pins p){
        var r=C.Evaluate(p,Scenario(p));Safe(r);Check(!r.MatchesPureContract&&Array.IndexOf(r.Failures,"independent_pins")>=0,"accepted invalid independent pin");
    }
    static int Main(){
        Check(C.EmptyCandidatePair(0,0)&&!C.EmptyCandidatePair(1,1)&&!C.EmptyCandidatePair(0,null)&&!C.EmptyCandidatePair(null,0)&&!C.EmptyCandidatePair(-1,0),"empty-only native comparison differs");
        Check(C.CandidateName("fixture.exe")&&C.CandidateName("FIXTURE.EXE")&&!C.CandidateName("fixture.exe.old")&&!C.CandidateName(null),"candidate basename scope differs");
        Check(C.WithinCandidateCaptureDeadline(0)&&C.WithinCandidateCaptureDeadline(1999)&&!C.WithinCandidateCaptureDeadline(2000)&&!C.WithinCandidateCaptureDeadline(-1)&&!C.WithinCandidateCaptureDeadline(Int64.MaxValue),"capture deadline changed");
        var p=Pins();Check(C.ServiceSid(Run)==Broker,"service SID derivation differs");
        Check(C.ServiceSid(new string('0',32))==null&&C.ServiceSid("bad")==null,"invalid namespace");
        Check(p.Name=="AIOSGovernorFixture-"+Run&&p.Image=="C:\\ProgramData\\AIOSGovernorFixture-"+Run+"\\fixture.exe"&&
            p.Account=="NT SERVICE\\AIOSGovernorFixture-"+Run&&p.Command=="\""+p.Image+"\" service "+Run+" "+Store+" "+Broker+" "+Client+" "+Denied,"fixed image/account/command differs");
        var good=C.Evaluate(p,Scenario(p));Safe(good);Check(good.MatchesPureContract&&good.Failures.Length==0,"valid synthetic scenario rejected");
        Check(C.ManagerCreateAccess==3&&C.ServiceCreateAccess==0x10005&&C.ManagerQueryAccess==1&&C.AbsenceQueryAccess==1,"rights constants changed");
        Check(C.ExactAbsence(1,1,false,1060),"exact query-only absence rejected");
        foreach(int error in new[]{0,5,1072,1077})Check(!C.ExactAbsence(1,1,false,error),"nonabsence accepted");
        Check(!C.ExactAbsence(3,1,false,1060)&&!C.ExactAbsence(null,1,false,1060)&&!C.ExactAbsence(1,5,false,1060)&&
            !C.ExactAbsence(1,1,true,1060)&&!C.ExactAbsence(1,1,null,1060)&&!C.ExactAbsence(1,1,false,null),"ambiguous absence accepted");
        Check(C.WithinAbsenceDeadline(0)&&C.WithinAbsenceDeadline(4999)&&!C.WithinAbsenceDeadline(5000)&&
            !C.WithinAbsenceDeadline(5001)&&!C.WithinAbsenceDeadline(-1)&&!C.WithinAbsenceDeadline(Int64.MaxValue),"absence deadline boundary differs");
        Check(C.ExactOwnedHandle(73,73)&&!C.ExactOwnedHandle(73,74)&&!C.ExactOwnedHandle(0,0)&&!C.ExactOwnedHandle(UInt64.MaxValue,UInt64.MaxValue),"owned handle comparator differs");
        BadPins(Pins(run:new string('0',32)));BadPins(Pins(store:Run));BadPins(Pins(root:"C:\\ProgramData\\..\\Other"));
        BadPins(Pins(root:"\\\\server\\share"));BadPins(Pins(root:"C:\\ProgramData:alt"));BadPins(Pins(hash:new string('C',64)));
        BadPins(Pins(root:"C:\\ProgramData\tbad"));
        BadPins(Pins(identity:"01234567:0000000000000000:0000000000000002"));
        BadPins(Pins(identity:"01234567:0000000000000001:0000000000000000"));
        BadPins(Pins(handle:UInt64.MaxValue));
        BadPins(Pins(identity:"unknown"));BadPins(Pins(broker:"S-1-5-80-1-2-3-4-5"));BadPins(Pins(denied:Client));BadPins(Pins(handle:0));
        BadPins(Pins(client:"S-1-5-21-1-2-3-4294967296"));
        Safe(C.Evaluate(null,null));Check(!C.Evaluate(null,null).MatchesPureContract&&!C.Evaluate(p,null).MatchesPureContract,"null scenario accepted");
        // Positive absence, not merely a missing PID, a generic error, or
        // a service marked for deletion.
        Reject(s=>s.Before=null,"initial_absence");Reject(s=>s.Before.OpenError=null,"initial_absence");
        Reject(s=>s.Before.OpenError=5,"initial_absence");Reject(s=>s.Before.OpenError=1072,"initial_absence");
        Reject(s=>s.Before.HandleReturned=true,"initial_absence");Reject(s=>s.Before.HandleReturned=null,"initial_absence");
        Reject(s=>s.Before.ManagerAccess=3,"initial_absence");Reject(s=>s.Before.ManagerAccess=null,"initial_absence");
        Reject(s=>s.After.ManagerAccess=3,"final_absence");Reject(s=>s.Before.QueryAccess=0x5,"initial_absence");Reject(s=>s.Before.Run=Store,"initial_absence");
        Reject(s=>s.Before.Images.Complete=false,"initial_absence");Reject(s=>s.Before.Images.Candidates=null,"initial_absence");
        Reject(s=>{s.Before.Images.Candidates=65537;s.Before.Images.Inspected=65537;},"initial_absence");
        Reject(s=>s.Before.Images.Inspected=1,"initial_absence");Reject(s=>s.Before.Images.MatchingProcesses=1,"initial_absence");
        Reject(s=>s.Before.Images.ImageIdentity="replaced","initial_absence");Reject(s=>s.Before.ImageLeaseHeld=false,"initial_absence");
        // No broadened service or manager handle permissions.
        foreach(uint extra in new uint[]{2,0x10,0x20,0x80,0x40000,0x80000,0x2000000})
            Reject(s=>s.ServiceAccess=C.ServiceCreateAccess|extra,"create_rights_ownership");
        Reject(s=>s.ManagerAccess=7,"create_rights_ownership");Reject(s=>s.ServiceAccess=5,"create_rights_ownership");
        Reject(s=>s.CreatedNew=false,"create_rights_ownership");Reject(s=>s.CreatedHandle=74,"create_rights_ownership");
        Reject(s=>s.CreateAttempts=2,"create_rights_ownership");Reject(s=>s.NullVirtualAccountPassword=false,"create_rights_ownership");
        Reject(s=>s.StartAttempts=1,"forbidden_lifecycle");Reject(s=>s.StopAttempts=1,"forbidden_lifecycle");
        Reject(s=>s.ChangeConfigAttempts=1,"forbidden_lifecycle");Reject(s=>s.ProcessLaunches=1,"forbidden_lifecycle");
        Reject(s=>s.ModelCalls=1,"forbidden_lifecycle");Reject(s=>s.StartAttempts=null,"forbidden_lifecycle");
        // Exact registered identity and independently observed STOPPED/PID0.
        Reject(s=>s.Registered.ConfigQuerySucceeded=false,"registered_identity");Reject(s=>s.Registered.StatusQuerySucceeded=false,"registered_identity");
        Reject(s=>s.Registered.ResolvedSid="S-1-5-19","registered_identity");Reject(s=>s.Registered.Account="LocalSystem","registered_identity");
        Reject(s=>s.Registered.Command+=" --extra","registered_identity");Reject(s=>s.Registered.Display="other","registered_identity");
        Reject(s=>s.Registered.Type=0x20,"registered_identity");Reject(s=>s.Registered.Start=2,"registered_identity");
        Reject(s=>s.Registered.ErrorControl=0,"registered_identity");Reject(s=>s.Registered.Tag=1,"registered_identity");
        Reject(s=>s.Registered.Group=null,"registered_identity");Reject(s=>s.Registered.Dependencies="other","registered_identity");
        Reject(s=>s.Registered.ImageHash=new string('d',64),"registered_identity");Reject(s=>s.Registered.ImageIdentity="replaced","registered_identity");
        Reject(s=>s.Registered.DirectSingleLinkImage=false,"registered_identity");Reject(s=>s.Registered.ImageLeaseHeld=false,"registered_identity");
        Reject(s=>s.Registered.State=4,"registered_identity");Reject(s=>s.Registered.State=null,"registered_identity");
        Reject(s=>s.Registered.Pid=99,"registered_identity");Reject(s=>s.Registered.Pid=null,"registered_identity");
        Reject(s=>s.Registered.StatusType=0x20,"registered_identity");Reject(s=>s.Registered.Flags=1,"registered_identity");
        Reject(s=>s.Registered.Controls=1,"registered_identity");Reject(s=>s.Registered.ServiceError=1,"registered_identity");
        Reject(s=>s.Registered.Checkpoint=1,"registered_identity");Reject(s=>s.Registered.WaitHint=1,"registered_identity");
        Reject(s=>s.Registered.NeverStartedStatusCode=0,"registered_identity");Reject(s=>s.Registered.NeverStartedStatusCode=null,"registered_identity");
        Reject(s=>s.Registered.NeverStartedQuerySucceeded=false,"registered_identity");Reject(s=>s.Registered.Handle=74,"registered_identity");
        Reject(s=>s.Registered.RetainedOwnedHandle=false,"registered_identity");Reject(s=>s.Registered.Images.Complete=false,"registered_identity");
        Reject(s=>s.BeforeDelete=s.Registered,"pre_delete_identity");Reject(s=>s.BeforeDelete.NeverStartedStatusCode=1053,"pre_delete_identity");
        Reject(s=>s.BeforeDelete.Images.MatchingProcesses=1,"pre_delete_identity");Reject(s=>s.BeforeDelete.Handle=74,"pre_delete_identity");
        // One exact delete on retained ownership, then fresh absence and
        // only afterward release the staged image lease.
        Reject(s=>s.DeleteAttempts=2,"owned_delete");Reject(s=>s.DeleteAttempts=0,"owned_delete");
        Reject(s=>s.DeleteSucceeded=false,"owned_delete");Reject(s=>s.DeletedHandle=74,"owned_delete");
        Reject(s=>s.ServiceHandleClosedBeforeAbsence=false,"owned_delete");
        Reject(s=>s.After=s.Before,"final_absence");Reject(s=>s.After.OpenError=1072,"final_absence");
        Reject(s=>s.After.Images.MatchingProcesses=null,"final_absence");Reject(s=>s.After.Images.Inspected=null,"final_absence");
        Reject(s=>s.After.ImageLeaseHeld=false,"final_absence");Reject(s=>s.LeaseReleasedAfterAbsence=false,"lease_release");
        var multiple=Scenario(p);multiple.Before.OpenError=5;multiple.Registered.Pid=1;multiple.After.Images.Complete=false;
        var bad=C.Evaluate(p,multiple);Safe(bad);Check(bad.Failures.Length==3,"independent failures hidden");
        return 0;
    }
}'''
        with tempfile.TemporaryDirectory(prefix="aios-w3c-pure-") as directory:
            test = Path(directory) / "W3CPure.cs"
            test.write_text(harness, encoding="utf-8")
            exe = Path(directory) / "pure.exe"
            built = subprocess.run([str(compiler), "/nologo", "/target:exe", "/platform:x64",
                                    "/warnaserror+", f"/out:{exe}", str(test), str(source)],
                                   cwd=directory, capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            # This assembly links only the pure comparator and synthetic
            # harness: no P/Invoke, account/SCM, launcher, or native fixture.
            checked = subprocess.run([str(exe)], cwd=directory, capture_output=True,
                                     text=True, timeout=5)
            self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
