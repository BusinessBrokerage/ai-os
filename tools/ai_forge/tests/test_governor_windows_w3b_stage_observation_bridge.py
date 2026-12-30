"""Pure W3-B observation bridge and fake stage cleanup sequencing; never native."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name == "nt", "Windows Framework x64 compiler required")
class W3BStageObservationBridgeTests(unittest.TestCase):
    def test_pure_bridge_phase_mapping_and_cleanup_independence(self):
        compiler = (Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" /
                    "v4.0.30319" / "csc.exe")
        if not compiler.is_file():
            self.skipTest("Windows Framework x64 compiler unavailable")
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        sources = [str(fixtures / ("windows_service_" + name + ".cs")) for name in (
            "w3b_stage_observation_bridge", "w3b_stage_observation_gate", "w3b_contract",
        )]
        harness = r'''using System;
using C=FixtureW3BStageControl;
using G=FixtureW3BStageObservationGate;
using B=FixtureW3BStageObservationBridge;
class W3BObservationBridgePure {
    static readonly string sid="S-1-5-21-1-2-3-1001";
    static readonly G.Binding binding=new G.Binding(new string('a',32),new string('b',64),
        new G.Pin(10,100,2,sid,new string('c',64),false),new G.Pin(11,101,2,sid,new string('d',64),false),new G.Pin(12,102,2,sid,new string('e',64),true));
    static void Check(bool yes){if(!yes)throw new Exception("synthetic stage bridge assertion failed");}
    static void Reject(Action a){try{a();}catch(InvalidOperationException){return;}throw new Exception("accepted invalid synthetic stage bridge operation");}
    sealed class Provider : B.SyntheticProvider {
        internal int Calls,Nonces,RamCalls,FailPhase,FailRamPhase;internal long Clock=1000;
        internal bool FailNonce,FailClock,MissingReceipt,WrongPhase,WrongNonce,MissingRam,StaleReceipt;
        public string NextNonce(){if(FailNonce)throw new InvalidOperationException("nonce unavailable");return new string("0123456789abcdef"[++Nonces],64);}
        public long MonotonicNowMs(){if(FailClock)throw new InvalidOperationException("clock unavailable");return Clock;}
        public G.Receipt ObservePhase(G.Phase phase,string nonce){Calls++;Clock+=100;if((int)phase==FailPhase)throw new InvalidOperationException("synthetic transport failed");if(MissingReceipt)return null;
            long started=Calls*1000L;return new G.Receipt(binding,WrongPhase?G.Phase.FinalVerify:phase,WrongNonce?new string('f',64):nonce,Calls,started,started,started+100,StaleReceipt?101:100,12000,1000,1000,1000,false,false,false);}
        public G.DirectRam ObserveDirectRam(){RamCalls++;if(Calls==FailRamPhase)throw new InvalidOperationException("direct RAM unavailable");return MissingRam?null:new G.DirectRam(Clock,12000,1000,1000);}
    }
    // Fake operations only. Account-only cleanup deliberately does NOT consult
    // admission freshness, mirroring exact existing contract error cleanup.
    sealed class FakeOps : C.Operations {
        internal readonly Provider Provider;internal readonly B Bridge;
        internal int Recovery,Account,Stage,StageEvidence,NoLaunch,RemoveAccount,AccountAbsent,RemoveStage,StageAbsent,Archive,Finalize,Final;
        internal bool AccountOwned,StageOwned;
        internal FakeOps(Provider p){Provider=p;Bridge=new B(binding,p);}
        public void RequireFreshPreflight(C.PreflightFor next){Bridge.BeginPreflight(next);Bridge.RequireCurrent();}
        public void CreateRecoveryRoot(){Bridge.RequireCurrent();Recovery++;}
        public void CreateAccount(){Bridge.RequireCurrent();Account++;AccountOwned=true;}
        public void VerifyAccount(){Check(AccountOwned);}
        public void CreateStage(){Bridge.RequireCurrent();Stage++;StageOwned=true;}
        public void VerifyStage(){Bridge.RequireCurrent();Check(StageOwned);}
        public void RecordVerifiedStageEvidence(){Bridge.RequireCurrent();StageEvidence++;}
        public void VerifyNoLaunchAndRecordAccountCleanup(){Check(AccountOwned);NoLaunch++;}
        public void RemoveOwnedAccount(){Check(AccountOwned&&NoLaunch==1);RemoveAccount++;AccountOwned=false;}
        public void VerifyAccountAndServiceAbsent(){Check(!AccountOwned);AccountAbsent++;}
        public void RemoveOwnedStage(){Bridge.BeginStageRemove();Bridge.RequireCurrent();Check(StageOwned&&!AccountOwned);RemoveStage++;StageOwned=false;}
        public void VerifyStageAndServiceAbsent(){Bridge.RequireCurrent();Check(!StageOwned);StageAbsent++;}
        public void ArchiveAccountOnly(){Bridge.RequireCurrent();Archive++;}
        public void FinalizeStageEvidence(){Bridge.RequireCurrent();Finalize++;}
        public void VerifyFinalEvidence(){Bridge.BeginFinalVerify();Bridge.RequireCurrent();Final++;}
    }
    static void Poison(B b,Action action){Reject(action);Check(b.Failed&&!b.ShapeComplete&&!b.AuthenticatedTransport&&!b.NativeEvidence&&!b.AuthorizesDispatch&&!b.InventoryVerified&&b.Decision=="HOLD");Reject(()=>b.BeginPreflight(C.PreflightFor.RecoveryRoot));}
    static void Main(){
        Check(B.MapPreflight(C.PreflightFor.RecoveryRoot)==G.Phase.RecoveryRoot&&B.MapPreflight(C.PreflightFor.AccountCreate)==G.Phase.AccountCreate&&B.MapPreflight(C.PreflightFor.StageCreate)==G.Phase.StageCreate&&B.MapPreflight(C.PreflightFor.StageEvidence)==G.Phase.StageEvidence&&B.MapPreflight(C.PreflightFor.AccountArchive)==G.Phase.AccountArchive&&B.MapPreflight(C.PreflightFor.StageEvidenceFinalize)==G.Phase.StageEvidenceFinalize);
        Reject(()=>B.MapPreflight((C.PreflightFor)999));Reject(()=>new B(binding,null));
        var happy=new FakeOps(new Provider());var result=C.Run(happy);
        Check(result.Complete&&result.AccountAbsenceVerified&&result.StageAbsenceVerified&&happy.Bridge.ShapeComplete&&happy.Provider.Calls==8&&happy.Provider.Nonces==8&&happy.Provider.RamCalls>8&&happy.RemoveAccount==1&&happy.RemoveStage==1&&!result.NativeEvidence&&!result.AuthorizesDispatch&&!result.InventoryVerified&&!happy.Bridge.AuthenticatedTransport);
        // Fail each exact phase provider. Account cleanup remains independent
        // of a poisoned bridge; no unknown stage removal or retry.
        for(int i=1;i<=8;i++){
            var p=new Provider{FailPhase=i};var fake=new FakeOps(p);var failed=C.Run(fake);
            Check(!failed.Complete&&fake.Bridge.Failed&&p.Calls==i&&!fake.Bridge.ShapeComplete&&!failed.AuthorizesDispatch&&!failed.NativeEvidence);
            Check(fake.Recovery==(i>1?1:0)&&fake.Account==(i>2?1:0)&&fake.Stage==(i>3?1:0)&&fake.StageEvidence==(i>4?1:0));
            Check(fake.NoLaunch==(i>2?1:0)&&fake.RemoveAccount==(i>2?1:0)&&fake.AccountAbsent==(i>2?1:0)&&!fake.AccountOwned);
            Check(fake.RemoveStage==(i>5?1:0)&&fake.StageAbsent==(i>5?1:0)&&fake.StageOwned==(i==4||i==5));
            Check(fake.Archive==(i>6?1:0)&&fake.Finalize==(i>7?1:0)&&fake.Final==0);
            Check(C.RequiresManualStageInspection(failed,fake.Stage>0)==(i==4||i==5));
        }
        var badRam=new FakeOps(new Provider{FailRamPhase=3});var r=C.Run(badRam);Check(!r.Complete&&badRam.Bridge.Failed&&badRam.RemoveAccount==1&&badRam.RemoveStage==0&&badRam.Stage==0);
        foreach(var p in new[]{new Provider{FailNonce=true},new Provider{FailClock=true},new Provider{MissingReceipt=true},new Provider{WrongPhase=true},new Provider{WrongNonce=true},new Provider{StaleReceipt=true}}){var b=new B(binding,p);Poison(b,()=>b.BeginPreflight(C.PreflightFor.RecoveryRoot));}
        var source=new Provider();var bridge=new B(binding,source);bridge.BeginPreflight(C.PreflightFor.RecoveryRoot);bridge.RequireCurrent();bridge.RequireCurrent();Check(source.Calls==1&&source.Nonces==1&&source.RamCalls==2);
        source.Clock+=4800;Poison(bridge,()=>bridge.RequireCurrent());Check(source.Calls==1&&source.Nonces==1);
        source=new Provider();bridge=new B(binding,source);bridge.BeginPreflight(C.PreflightFor.RecoveryRoot);source.MissingRam=true;Poison(bridge,()=>bridge.RequireCurrent());
        bridge=new B(binding,new Provider());Poison(bridge,()=>bridge.RequireCurrent());bridge=new B(binding,new Provider());Poison(bridge,()=>bridge.BeginStageRemove());bridge=new B(binding,new Provider());Poison(bridge,()=>bridge.BeginFinalVerify());
        bridge=new B(binding,new Provider());Poison(bridge,()=>bridge.BeginPreflight((C.PreflightFor)999));bridge=new B(binding,new Provider());Poison(bridge,()=>bridge.RejectNativeActivation());
        bridge=new B(binding,new Provider());bridge.BeginPreflight(C.PreflightFor.RecoveryRoot);bridge.RejectTransport();Poison(bridge,()=>bridge.RequireCurrent());
    }
}'''
        with tempfile.TemporaryDirectory(prefix="aios-w3b-stage-bridge-pure-") as temp:
            test = Path(temp) / "W3BObservationBridgePure.cs"
            test.write_text(harness, encoding="utf-8")
            pure = Path(temp) / "pure.exe"
            built = subprocess.run([str(compiler), "/nologo", "/target:exe", "/platform:x64",
                                    "/warnaserror+", f"/out:{pure}", str(test), *sources], cwd=temp,
                                   capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            check = subprocess.run([str(pure)], cwd=temp, capture_output=True, text=True, timeout=5)
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)


if __name__ == "__main__":
    unittest.main()
