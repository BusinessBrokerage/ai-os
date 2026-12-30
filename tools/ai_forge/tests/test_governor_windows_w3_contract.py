"""Pure W3-A component contract tests; never provision or launch native fixtures."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name == "nt", "Windows Framework compiler required")
class W3AccountOnlyContractTests(unittest.TestCase):
    def test_exact_no_launch_account_receipts_never_satisfy_w4(self):
        compiler = (
            Path(os.environ["SystemRoot"])
            / "Microsoft.NET"
            / "Framework64"
            / "v4.0.30319"
            / "csc.exe"
        )
        if not compiler.is_file():
            self.skipTest("Windows Framework x64 C# compiler unavailable")
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        source = r"""
using System;
using Row=FixtureW3Contract.AccountRow;
internal static class W3AccountContractProbe {
    const string Sid="S-1-5-21-1-2-3-1001", Other="S-1-5-21-1-2-3-1002";
    static void Check(bool good){if(!good)throw new Exception("W3-A contract regression");}
    static Row[] Complete(string sid){
        return new[]{
            new Row("account-intent",null,0,0),
            new Row("account-added",null,0,0),
            new Row("account-pinned",sid,0,0),
            new Row("process-cleaned",sid,0,0),
            new Row("account-remove-intent",sid,0,0),
            new Row("account-removed",sid,0,0)
        };
    }
    static void Reject(Row[] rows){Check(!FixtureW3Contract.MatchesAccountOnly(Sid,rows));}
    static void Replace(int index,Row row){Row[] rows=Complete(Sid);rows[index]=row;Reject(rows);}
    sealed class FakeOps : FixtureW3AccountControl.Operations {
        internal int Calls, Removes, Archives, AbsenceChecks;
        internal readonly System.Collections.Generic.List<string> Trace=new System.Collections.Generic.List<string>();
        internal int FailAt, FailAgain;
        void Step(string name){Trace.Add(name);Calls++;if(Calls==FailAt||Calls==FailAgain)throw new InvalidOperationException("synthetic");}
        public void RequireFreshPreflight(){Step("preflight");}
        public void CreateRecoveryRoot(){Step("root");}
        public void CreateAccount(){Step("create");}
        public void VerifyAccount(){Step("verify");}
        public void VerifyNoLaunchAndRecordCleanup(){Step("cleanup");}
        public void RemoveOwnedAccount(){Removes++;Step("remove");}
        public void VerifyAccountAndFixtureAbsent(){AbsenceChecks++;Step("absence");}
        public void ArchiveExactAccountOnly(){Archives++;Step("archive");}
        public void VerifyArchiveAndSourceAbsent(){Step("final");}
    }
    static void CheckControl(){
        var good=new FakeOps();var passed=FixtureW3AccountControl.Run(good);
        Check(passed.Complete&&passed.AccountAbsenceVerified&&!passed.AuthorizesDispatch&&good.Removes==1&&good.Archives==1);
        Check(String.Join(",",good.Trace.ToArray())=="preflight,root,preflight,create,verify,cleanup,remove,absence,preflight,archive,final");
        var stages=new[]{FixtureW3AccountControl.Stage.Preflight,FixtureW3AccountControl.Stage.RecoveryRoot,
            FixtureW3AccountControl.Stage.Preflight,FixtureW3AccountControl.Stage.AccountCreate,
            FixtureW3AccountControl.Stage.AccountVerify,FixtureW3AccountControl.Stage.NoLaunchCleanup,
            FixtureW3AccountControl.Stage.AccountRemove,FixtureW3AccountControl.Stage.AbsenceVerify,
            FixtureW3AccountControl.Stage.Preflight,FixtureW3AccountControl.Stage.Archive,FixtureW3AccountControl.Stage.FinalVerify};
        for(int i=1;i<=stages.Length;i++){
            var fake=new FakeOps{FailAt=i};var result=FixtureW3AccountControl.Run(fake);
            Check(!result.Complete&&!result.AuthorizesDispatch&&result.PrimaryFailure==stages[i-1]);
            Check(fake.Removes<=1&&fake.Archives<=(i>=10?1:0));
            if(i<=4||i==6)Check(fake.Removes==0&&!result.AccountAbsenceVerified);
            if(i==5)Check(fake.Removes==1&&result.AccountAbsenceVerified&&fake.Archives==0);
            if(i==7||i==8)Check(fake.Removes==1&&!result.AccountAbsenceVerified);
            if(i>=9)Check(result.AccountAbsenceVerified&&fake.Removes==1);
        }
        var doubleFailure=new FakeOps{FailAt=5,FailAgain=6};
        var held=FixtureW3AccountControl.Run(doubleFailure);
        Check(held.PrimaryFailure==FixtureW3AccountControl.Stage.AccountVerify&&held.CleanupFailure==FixtureW3AccountControl.Stage.NoLaunchCleanup&&doubleFailure.Removes==0&&!held.Complete);
        doubleFailure=new FakeOps{FailAt=5,FailAgain=7};held=FixtureW3AccountControl.Run(doubleFailure);
        Check(held.PrimaryFailure==FixtureW3AccountControl.Stage.AccountVerify&&held.CleanupFailure==FixtureW3AccountControl.Stage.AccountRemove&&doubleFailure.Removes==1&&doubleFailure.Archives==0);
    }
    static int Main(){
        CheckControl();
        Row[] good=Complete(Sid);
        Check(FixtureW3Contract.MatchesAccountOnly(Sid,good));
        Check(!FixtureW3Contract.MatchesAccountOnly(null,good));
        Check(!FixtureW3Contract.MatchesAccountOnly(Other,good));
        foreach(string invalid in new[]{"","S-1-5-21-01-2-3-1001","S-1-5-21-4294967296-2-3-1001","S-1-5-80-1-2-3-4-5"})
            Check(!FixtureW3Contract.MatchesAccountOnly(invalid,Complete(invalid)));
        Reject(null);
        Reject(new Row[0]);
        for(int missing=0;missing<good.Length;missing++){
            var rows=new System.Collections.Generic.List<Row>(good);
            rows.RemoveAt(missing);Reject(rows.ToArray());
        }
        Replace(0,new Row("account-intent",Sid,0,0));
        Replace(1,new Row("account-added",Sid,0,0));
        Replace(2,new Row("account-pinned",null,0,0));
        Replace(3,new Row("process-cleaned",Other,0,0));
        Replace(4,new Row("account-remove-intent",null,0,0));
        Replace(5,new Row("account-removed",Other,0,0));
        Replace(3,null);
        Replace(3,new Row("process-cleaned",Sid,1,0));
        Replace(3,new Row("process-cleaned",Sid,0,1));
        Replace(3,new Row("process-cleaned",Sid,123,456));
        Replace(3,new Row("launch-intent",Sid,0,0));
        Replace(3,new Row("launch-pinned",Sid,123,456));
        Replace(4,new Row("process-cleaned",Sid,0,0));
        Row[] reversed=Complete(Sid);Array.Reverse(reversed);Reject(reversed);
        // General journal must permit a failed launch with no pinned process,
        // but W3-A component evidence must specifically reject that sequence.
        Check(DisposableDeniedAccount.ValidReceiptTransition("launch-intent",Sid,0,0,"process-cleaned",Sid,0,0));
        var attempted=new System.Collections.Generic.List<Row>(good);
        attempted.Insert(3,new Row("launch-intent",Sid,0,0));Reject(attempted.ToArray());
        attempted.Insert(4,new Row("launch-pinned",Sid,123,456));Reject(attempted.ToArray());
        // Test actual W4 cross-archive matcher, not a local imitation.
        string run=new string('a',32);
        Check(!RecoveryRootDraft.VerifiedAccountArchive.MatchesPins(run,Sid,11,101,0,0,run,Sid,11,101,0,0));
        Check(!RecoveryRootDraft.VerifiedAccountArchive.MatchesPins(run,Sid,11,101,0,102,run,Sid,11,101,0,102));
        Check(!RecoveryRootDraft.VerifiedAccountArchive.MatchesPins(run,Sid,11,101,12,0,run,Sid,11,101,12,0));
        Check(RecoveryRootDraft.VerifiedAccountArchive.MatchesPins(run,Sid,11,101,12,102,run,Sid,11,101,12,102));
        return 0;
    }
}
"""
        with tempfile.TemporaryDirectory(prefix="aios-w3-account-pure-") as temp:
            path = Path(temp)
            probe = path / "W3AccountContractProbe.cs"
            probe.write_text(source, encoding="utf-8")
            output = path / "W3AccountContractProbe.exe"
            # Link existing fixture libraries for their pure validators only.
            # Explicit Main: no service/controller, token probe or native entry.
            sources = [
                fixtures / name
                for name in (
                    "windows_service_w3_contract.cs",
                    "windows_service_account.cs",
                    "windows_service_token_groups.cs",
                    "windows_service_recovery_root.cs",
                )
            ]
            built = subprocess.run(
                [
                    str(compiler),
                    "/nologo",
                    "/target:exe",
                    "/platform:x64",
                    "/main:W3AccountContractProbe",
                    "/warnaserror+",
                    f"/out:{output}",
                    str(probe),
                    *map(str, sources),
                ],
                cwd=temp,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            tested = subprocess.run(
                [str(output)],
                cwd=temp,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(tested.returncode, 0, tested.stdout + tested.stderr)


if __name__ == "__main__":
    unittest.main()
