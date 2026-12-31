// Compile independent observer source but execute pure shape checks only.
// Select /main:Obs8AbsencePure; never invoke Obs8AbsenceCensus.Main here.
using System;
using System.Collections.Generic;
using C=Obs8AbsenceCensus;
internal static class Obs8AbsencePure {
    static void Check(bool yes){if(!yes)throw new Exception("census shape regression");}
    static void Reject(Action action){try{action();}catch(InvalidOperationException){return;}throw new Exception("accepted invalid shape");}
    static int Main(){
        string run=new string('a',32),other=new string('b',32),id="00112233:0000000000000001";
        Check(C.ValidRun(run)&&!C.ValidRun(null)&&!C.ValidRun(new string('0',32))&&!C.ValidRun(new string('A',32))&&!C.ValidRun(run+"/"));
        Check(C.Mode(new[]{C.Prestage,run})&&C.Mode(new[]{C.Postrun,run})&&!C.Mode(new[]{C.Prestage,run,"extra"})&&!C.Mode(new[]{"obs8-parent",run})&&!C.Mode(new[]{C.Postrun,"../x"}));
        Check(C.ExactAbsence(uint.MaxValue,2)&&!C.ExactAbsence(uint.MaxValue,3)&&!C.ExactAbsence(uint.MaxValue,5)&&!C.ExactAbsence(0,2));
        Check(C.ExactAbsentFacts(2221,1060,new[]{2,2,2})&&!C.ExactAbsentFacts(0,1060,new[]{2,2,2})&&!C.ExactAbsentFacts(2221,5,new[]{2,2,2})&&!C.ExactAbsentFacts(2221,1060,new[]{2,231,2})&&!C.ExactAbsentFacts(2221,1060,new[]{2,2}));
        Check(C.CandidateName("STARTUP-BOOTSTRAP.EXE")&&C.CandidateName("fixture.exe")&&!C.CandidateName("startup-bootstrap.exe.bak")&&!C.CandidateName("python.exe"));
        var scope=new C.Scope(run,@"C:\Program Files",@"C:\ProgramData");
        Check(scope.Pipes.Length==3&&scope.Pipes[0]==@"\\.\pipe\aios-w3b-obs8-actor-"+run&&scope.Pipes[1]==@"\\.\pipe\aios-w3b-obs8-high-"+run&&scope.Pipes[2]==@"\\.\pipe\aios-governor-service-"+run);
        Check(scope.IsRunImage(scope.Launch+@"\startup-bootstrap.exe","startup-bootstrap.exe")&&scope.IsRunImage(scope.Temp+@"\nested\fixture.exe","fixture.exe")&&scope.IsRunImage(@"C:\ProgramData\AIOSGovernorFixture-"+run+@"\fixture.exe","fixture.exe"));
        Check(!scope.IsRunImage(@"C:\Program Files\AIOSGovernorW3BOBS8-"+other+@"\startup-bootstrap.exe","startup-bootstrap.exe")&&!scope.IsRunImage(scope.Launch+@"-not-this-run\stage-control.exe","stage-control.exe"));
        Check(!C.CanonicalImage(@"C:\a\..\fixture.exe","fixture.exe")&&!C.CanonicalImage(@"\\server\share\fixture.exe","fixture.exe")&&!C.CanonicalImage(@"C:\fixture.exe:stream","fixture.exe")&&!C.CanonicalImage(@"C:\fixture.exe","stage-control.exe"));
        Reject(()=>new C.Scope(run,@"C:\Program Files",@"D:\ProgramData"));Reject(()=>scope.IsRunImage(@"relative\fixture.exe","fixture.exe"));
        var first=new Dictionary<uint,C.Identity>{{10,new C.Identity(10,100,@"C:\other\fixture.exe","fixture.exe",id)}};
        var same=new Dictionary<uint,C.Identity>{{10,new C.Identity(10,100,@"c:\OTHER\fixture.exe","FIXTURE.EXE",id)}};
        Check(C.SameCensus(first,same));same[10]=new C.Identity(10,101,@"C:\other\fixture.exe","fixture.exe",id);Check(!C.SameCensus(first,same));
        same[10]=new C.Identity(10,100,@"C:\different\fixture.exe","fixture.exe",id);Check(!C.SameCensus(first,same));
        same[10]=new C.Identity(10,100,@"C:\other\fixture.exe","fixture.exe","00112233:0000000000000002");Check(!C.SameCensus(first,same));
        same[10]=first[10];same.Add(11,new C.Identity(11,102,@"D:\other\fixture.exe","fixture.exe",id));Check(!C.SameCensus(first,same));same.Clear();Check(!C.SameCensus(first,same));
        return 0;
    }
}
