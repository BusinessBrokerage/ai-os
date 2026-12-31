"""Pure W3-B stage-only sequencing; no native fixture or protected mutation."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name == "nt", "Windows Framework compiler required")
class W3BStageContractTests(unittest.TestCase):
    def test_stage_only_sequence_and_all_failure_boundaries(self):
        compiler = (Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64"
                    / "v4.0.30319" / "csc.exe")
        if not compiler.is_file():
            self.skipTest("Windows Framework x64 C# compiler unavailable")
        contract = (Path(__file__).resolve().parents[1] / "fixtures"
                    / "windows_service_w3b_contract.cs")
        source = r"""
using System;
using System.Collections.Generic;
using Control=FixtureW3BStageControl;
using Stage=FixtureW3BStageControl.Stage;
using PreflightFor=FixtureW3BStageControl.PreflightFor;
internal static class W3BStageProbe {
    static void Check(bool good){if(!good)throw new Exception("W3-B pure sequence regression");}
    sealed class FakeOps : Control.Operations {
        internal int Calls,FailAt,FailAgain;
        internal readonly List<string> Trace=new List<string>();
        void Step(string name){Trace.Add(name);Calls++;if(Calls==FailAt||Calls==FailAgain)throw new InvalidOperationException("synthetic");}
        public void RequireFreshPreflight(PreflightFor next){Step("preflight-"+next);}
        public void CreateRecoveryRoot(){Step("root");}
        public void CreateAccount(){Step("account-create");}
        public void VerifyAccount(){Step("account-verify");}
        public void CreateStage(){Step("stage-create");}
        public void VerifyStage(){Step("stage-verify");}
        public void RecordVerifiedStageEvidence(){Step("stage-evidence");}
        public void VerifyNoLaunchAndRecordAccountCleanup(){Step("account-cleanup");}
        public void RemoveOwnedAccount(){Step("account-remove");}
        public void VerifyAccountAndServiceAbsent(){Step("account-absence");}
        public void RemoveOwnedStage(){Step("stage-remove");}
        public void VerifyStageAndServiceAbsent(){Step("stage-absence");}
        public void ArchiveAccountOnly(){Step("account-archive");}
        public void FinalizeStageEvidence(){Step("stage-finalize");}
        public void VerifyFinalEvidence(){Step("final");}
        internal int Count(string name){return Trace.FindAll(x=>x==name).Count;}
        internal string Joined(){return String.Join(",",Trace.ToArray());}
    }
    sealed class FakeObservations : Control.PhaseObservations {
        internal int Begun,Checks,FailBegin,FailCheck,Rejected;
        internal bool Failed;
        internal readonly List<int> Phases=new List<int>();
        public void Begin(Control.ObservationPhase phase){
            Check(!Failed&&(int)phase==Begun+1);Begun++;Phases.Add((int)phase);
            if(Begun==FailBegin){Failed=true;throw new InvalidOperationException("synthetic stale phase");}
        }
        public void RequireCurrent(){
            Check(!Failed&&Begun>0);Checks++;
            if(Checks==FailCheck){Failed=true;throw new InvalidOperationException("synthetic expiry");}
        }
        public void Reject(){Failed=true;Rejected++;}
    }
    static void NoAuthority(Control.Result r){Check(!r.AuthorizesDispatch&&!r.InventoryVerified&&!r.NativeEvidence);}
    static int Main(){
        try{Control.Run(null);return 1;}catch(ArgumentNullException){}
        var good=new FakeOps();var pass=Control.Run(good);NoAuthority(pass);
        Check(pass.Complete&&pass.AccountAbsenceVerified&&pass.StageAbsenceVerified&&!pass.AccountMayExist&&!pass.StageMayExist);
        Check(pass.PrimaryFailure==Stage.None&&pass.AccountCleanupFailure==Stage.None);
        Check(good.Joined()=="preflight-RecoveryRoot,root,preflight-AccountCreate,account-create,account-verify,preflight-StageCreate,stage-create,stage-verify,preflight-StageEvidence,stage-evidence,account-cleanup,account-remove,account-absence,stage-remove,stage-absence,preflight-AccountArchive,account-archive,preflight-StageEvidenceFinalize,stage-finalize,final");
        Stage[] stages={Stage.Preflight,Stage.RecoveryRoot,Stage.Preflight,Stage.AccountCreate,
            Stage.AccountVerify,Stage.Preflight,Stage.StageCreate,Stage.StageVerify,
            Stage.Preflight,Stage.StageEvidence,Stage.NoLaunchCleanup,Stage.AccountRemove,
            Stage.AccountAbsence,Stage.StageRemove,Stage.StageAbsence,Stage.Preflight,
            Stage.AccountArchive,Stage.Preflight,Stage.StageEvidenceFinalize,Stage.FinalVerify};
        for(int i=1;i<=stages.Length;i++){
            var fake=new FakeOps{FailAt=i};var held=Control.Run(fake);NoAuthority(held);
            Check(!held.Complete&&held.PrimaryFailure==stages[i-1]&&held.AccountCleanupFailure==Stage.None);
            Check(fake.Count("account-create")<=1&&fake.Count("stage-create")<=1);
            Check(fake.Count("account-cleanup")<=1&&fake.Count("account-remove")<=1&&fake.Count("stage-remove")<=1);
            Check(fake.Count("account-archive")==(i>=17?1:0)&&fake.Count("stage-finalize")==(i>=19?1:0));
            Check(fake.Count("stage-remove")==(i>=14?1:0));
            Check(fake.Count("account-remove")==((i>=5&&i<=10)||i>=12?1:0));
            bool aAbsent=(i>=5&&i<=10)||i>=14, sAbsent=i>=16;
            Check(held.AccountAbsenceVerified==aAbsent&&held.StageAbsenceVerified==sAbsent);
            Check(held.AccountMayExist==(i>=4&&!aAbsent)&&held.StageMayExist==(i>=7&&!sAbsent));
            // Every failure leaves a possibly created but not verified-removed
            // stage unresolved, even if exact owned account cleanup succeeds.
            if(i>=7&&i<=10){Check(held.StageMayExist&&held.AccountAbsenceVerified&&fake.Count("stage-remove")==0);}
        }
        // The schedule adds exactly one phase request and one current check
        // per operation, plus seven transition checks and the non-renewing final check. No native calls.
        var guardedOps=new FakeOps();var guard=new FakeObservations();
        var guarded=Control.RunWithObservationSchedule(guardedOps,guard);NoAuthority(guarded);
        Check(guarded.Complete&&guardedOps.Joined()==good.Joined()&&guard.Begun==8&&guard.Checks==28&&guard.Rejected==0);
        for(int p=1;p<=8;p++){
            var ops=new FakeOps();var stale=new FakeObservations{FailBegin=p};
            var hold=Control.RunWithObservationSchedule(ops,stale);NoAuthority(hold);
            Check(!hold.Complete&&stale.Failed&&stale.Rejected==1&&stale.Begun==p);
            Check(ops.Count("stage-remove")<=(p>5?1:0)&&ops.Count("stage-finalize")<=(p>7?1:0));
        }
        for(int c=1;c<=28;c++){
            var ops=new FakeOps();var stale=new FakeObservations{FailCheck=c};
            var hold=Control.RunWithObservationSchedule(ops,stale);NoAuthority(hold);
            Check(!hold.Complete&&stale.Failed&&stale.Rejected==1&&stale.Checks==c);
            Check(ops.Count("account-remove")<=1&&ops.Count("stage-remove")<=1);
            Check(ops.Count("stage-finalize")<=(c>=26?1:0));
        }
        // Expiry after an operation and before the next phase cannot be
        // hidden by a fresh observation. No unguarded cleanup on scheduled failure.
        var rootOps=new FakeOps();var rootExpiry=new FakeObservations{FailCheck=3};
        var rootHold=Control.RunWithObservationSchedule(rootOps,rootExpiry);NoAuthority(rootHold);
        Check(!rootHold.Complete&&rootExpiry.Begun==1&&rootOps.Joined()=="preflight-RecoveryRoot,root");
        var acctOps=new FakeOps();var acctExpiry=new FakeObservations{FailCheck=7};
        var acctHold=Control.RunWithObservationSchedule(acctOps,acctExpiry);NoAuthority(acctHold);
        Check(!acctHold.Complete&&acctHold.AccountMayExist&&acctExpiry.Begun==2);
        Check(acctOps.Count("account-create")==1&&acctOps.Count("account-cleanup")==0&&acctOps.Count("account-remove")==0&&acctOps.Count("stage-create")==0);
        var opFailure=new FakeOps{FailAt=8};var opGuard=new FakeObservations();
        var opHold=Control.RunWithObservationSchedule(opFailure,opGuard);NoAuthority(opHold);
        Check(!opHold.Complete&&opHold.AccountMayExist&&opHold.StageMayExist&&opGuard.Rejected==1);
        Check(opFailure.Count("account-cleanup")==0&&opFailure.Count("account-remove")==0&&opFailure.Count("stage-remove")==0);
        // Account cleanup on an early failure must preserve the primary error;
        // no stage removal or archive, even after a later cleanup fault.
        for(int failAgain=9;failAgain<=11;failAgain++){
            var fake=new FakeOps{FailAt=8,FailAgain=failAgain};var held=Control.Run(fake);NoAuthority(held);
            Stage cleanup=failAgain==9?Stage.NoLaunchCleanup:failAgain==10?Stage.AccountRemove:Stage.AccountAbsence;
            Check(held.PrimaryFailure==Stage.StageVerify&&held.AccountCleanupFailure==cleanup);
            Check(!held.Complete&&held.AccountMayExist&&held.StageMayExist&&!held.AccountAbsenceVerified&&!held.StageAbsenceVerified);
            Check(fake.Count("account-remove")<=1&&fake.Count("stage-remove")==0&&fake.Count("account-archive")==0&&fake.Count("stage-finalize")==0);
        }
        // A failed stage-removal call is never retried, even when the account
        // is independently absent. Later archive/finalization is prohibited.
        var removal=new FakeOps{FailAt=14};var failed=Control.Run(removal);NoAuthority(failed);
        Check(failed.PrimaryFailure==Stage.StageRemove&&failed.AccountAbsenceVerified&&failed.StageMayExist&&removal.Count("stage-remove")==1&&removal.Count("stage-absence")==0);
        Check(removal.Count("account-archive")==0&&removal.Count("stage-finalize")==0);
        // Stage creation/pinning completed, but removal or absence verification
        // failed: both still require manual inspection, never inferred absence.
        Check(Control.RequiresManualStageInspection(failed,true));
        var absence=new FakeOps{FailAt=15};var unresolved=Control.Run(absence);
        Check(unresolved.PrimaryFailure==Stage.StageAbsence&&absence.Count("stage-verify")==1&&absence.Count("stage-remove")==1);
        Check(unresolved.StageMayExist&&!unresolved.StageAbsenceVerified&&Control.RequiresManualStageInspection(unresolved,true));
        Check(!Control.RequiresManualStageInspection(pass,true));
        Check(!Control.RequiresManualStageInspection(failed,false));
        Check(Control.RequiresManualStageInspection(null,true)&&!Control.RequiresManualStageInspection(null,false));
        return 0;
    }
}
"""
        with tempfile.TemporaryDirectory(prefix="aios-w3b-stage-pure-") as temp:
            probe = Path(temp) / "W3BStageProbe.cs"
            probe.write_text(source, encoding="utf-8")
            output = Path(temp) / "W3BStageProbe.exe"
            built = subprocess.run(
                [str(compiler), "/nologo", "/target:exe", "/platform:x64",
                 "/warnaserror+", f"/out:{output}", str(probe), str(contract)],
                cwd=temp, capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            # The only compiled dependencies are the pure contract and fake
            # operations. No native service/account/PS or telemetry code exists.
            result = subprocess.run(
                [str(output)], cwd=temp, capture_output=True, text=True,
                timeout=5, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
