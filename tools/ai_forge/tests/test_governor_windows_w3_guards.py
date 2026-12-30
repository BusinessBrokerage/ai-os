"""Pure W3-A adapter guard regression; no native provisioning or elevation."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name == "nt", "Windows Framework compiler required")
class W3AccountAdapterGuardTests(unittest.TestCase):
    def test_controller_identity_and_exact_absence_are_fail_closed(self):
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
internal static class W3GuardProbe {
    const string Sid="S-1-5-21-1-2-3-1001", Other="S-1-5-21-1-2-3-1002";
    static void Check(bool good){if(!good)throw new Exception("W3-A adapter guard regression");}
    static bool Identity(uint ep,ulong eb,string es,uint p,ulong b,string s,bool high){
        return FixtureW3AccountAdapterGuards.ControllerMatches(ep,eb,es,p,b,s,high);
    }
    static bool Absent(uint account,int service,uint[] attrs,int[] errors){
        return FixtureW3AccountAdapterGuards.AbsenceMatches(account,service,attrs,errors);
    }
    static uint[] Attributes(){return new[]{UInt32.MaxValue,UInt32.MaxValue,UInt32.MaxValue,UInt32.MaxValue};}
    static int[] Errors(){return new[]{2,2,2,2};}
    static void CheckMembership(){
        string[] empty=new string[0], users=new[]{"Users"};
        Check(DisposableDeniedAccount.AccountMembershipMatches(0,empty,"Users",true));
        Check(!DisposableDeniedAccount.AccountMembershipMatches(0,empty,"Users",false));
        foreach(bool provisioning in new[]{false,true}){
            Check(DisposableDeniedAccount.AccountMembershipMatches(1,users,"Users",provisioning));
            Check(DisposableDeniedAccount.AccountMembershipMatches(1,new[]{"uSeRs"},"Users",provisioning));
            Check(!DisposableDeniedAccount.AccountMembershipMatches(1,empty,"Users",provisioning));
            Check(!DisposableDeniedAccount.AccountMembershipMatches(0,users,"Users",provisioning));
            foreach(uint privilege in new uint[]{0,1,2,UInt32.MaxValue}){
                foreach(string[] groups in new[]{null,new[]{"Administrators"},new[]{"Users","Administrators"},new[]{"Users","Users"},new[]{"Guests"},new string[]{null}})
                    Check(!DisposableDeniedAccount.AccountMembershipMatches(privilege,groups,"Users",provisioning));
            }
            foreach(uint privilege in new uint[]{2,UInt32.MaxValue}){
                Check(!DisposableDeniedAccount.AccountMembershipMatches(privilege,empty,"Users",provisioning));
                Check(!DisposableDeniedAccount.AccountMembershipMatches(privilege,users,"Users",provisioning));
            }
            Check(!DisposableDeniedAccount.AccountMembershipMatches(1,users,null,provisioning));
        }
    }
    static int Main(){
        CheckMembership();
        Check(Identity(101,10001,Sid,101,10001,Sid,true));
        Check(!Identity(101,10001,Sid,101,10001,Sid,false));
        Check(!Identity(101,10001,Sid,102,10001,Sid,true));
        Check(!Identity(101,10001,Sid,101,10002,Sid,true));
        Check(!Identity(101,10001,Sid,101,10001,Other,true));
        Check(!Identity(0,10001,Sid,0,10001,Sid,true));
        Check(!Identity(101,0,Sid,101,0,Sid,true));
        Check(!Identity(0,0,Sid,0,0,Sid,true));
        foreach(string bad in new[]{null,"","S-1-5-21-01-2-3-1001","S-1-5-21-4294967296-2-3-1001",
            "S-1-5-80-1-2-3-4-5","S-1-5-32-544","S-1-5-21-1-2-3-1001\n"})
            Check(!Identity(101,10001,bad,101,10001,bad,true));
        Check(FixtureW3AccountAdapterGuards.PathAbsenceMatches(UInt32.MaxValue,2));
        Check(!FixtureW3AccountAdapterGuards.PathAbsenceMatches(UInt32.MaxValue,3));
        Check(!FixtureW3AccountAdapterGuards.PathAbsenceMatches(UInt32.MaxValue,5));
        Check(!FixtureW3AccountAdapterGuards.PathAbsenceMatches(0x10,2));
        Check(Absent(2221,1060,Attributes(),Errors()));
        foreach(uint bad in new uint[]{0,5,2220,2222,UInt32.MaxValue})
            Check(!Absent(bad,1060,Attributes(),Errors()));
        foreach(int bad in new[]{0,2,5,1061,1062,1072,-1})
            Check(!Absent(2221,bad,Attributes(),Errors()));
        Check(!Absent(2221,1060,null,Errors()));
        Check(!Absent(2221,1060,Attributes(),null));
        Check(!Absent(2221,1060,new uint[0],new int[0]));
        Check(!Absent(2221,1060,new[]{UInt32.MaxValue,UInt32.MaxValue,UInt32.MaxValue},Errors()));
        Check(!Absent(2221,1060,Attributes(),new[]{2,2,2}));
        Check(!Absent(2221,1060,new[]{UInt32.MaxValue,UInt32.MaxValue,UInt32.MaxValue,UInt32.MaxValue,UInt32.MaxValue},new[]{2,2,2,2,2}));
        for(int i=0;i<4;i++){
            foreach(uint present in new uint[]{0,0x10,0x400}){
                uint[] attrs=Attributes();attrs[i]=present;
                Check(!Absent(2221,1060,attrs,Errors()));
            }
            foreach(int uncertain in new[]{0,3,5,32,123,-1}){
                int[] errors=Errors();errors[i]=uncertain;
                Check(!Absent(2221,1060,Attributes(),errors));
            }
        }
        return 0;
    }
}
"""
        with tempfile.TemporaryDirectory(prefix="aios-w3-guards-pure-") as temp:
            path = Path(temp)
            probe = path / "W3GuardProbe.cs"
            probe.write_text(source, encoding="utf-8")
            output = path / "W3GuardProbe.exe"
            # Link the actual source adapter; only explicit pure probe Main is
            # called, never the native adapter, account or telemetry methods.
            sources = [
                fixtures / f"windows_service_{name}.cs"
                for name in (
                    "w3_adapter", "w3_contract", "account", "token_groups",
                    "recovery_root", "host_guard", "host_watchdog",
                    "elevated_telemetry",
                )
            ]
            built = subprocess.run(
                [
                    str(compiler), "/nologo", "/target:exe", "/platform:x64",
                    "/main:W3GuardProbe", "/warnaserror+", f"/out:{output}",
                    str(probe), *map(str, sources),
                ],
                cwd=temp, capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            tested = subprocess.run(
                [str(output)], cwd=temp, capture_output=True, text=True,
                timeout=5, check=False,
            )
            self.assertEqual(tested.returncode, 0, tested.stdout + tested.stderr)


if __name__ == "__main__":
    unittest.main()
