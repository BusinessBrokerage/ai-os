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
    const string Broker="S-1-5-80-11-22-33-44-55", Client="S-1-5-21-1-2-3-1001", Denied="S-1-5-21-1-2-3-1002";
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
    static int Main(){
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
        built = subprocess.run(
            [str(compiler), "/nologo", "/target:exe", "/platform:x64",
             "/warnaserror+", "/main:StageReceiptProbe", f"/out:{output}",
             f"/resource:{stage},Aios.Governor.Stage.ps1",
             *[f"/reference:{p}" for p in assemblies], str(host), str(native), str(probe)],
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
