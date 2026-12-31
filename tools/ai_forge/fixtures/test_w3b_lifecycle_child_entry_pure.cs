using System;
using D=FixtureW3BLifecycleChildEntryDraft;
internal static class W3BLifecycleChildEntryPure {
    static void Check(bool yes){if(!yes)throw new Exception("child pure assertion failed");}
    static void Reject(Action a){try{a();}catch(InvalidOperationException){return;}throw new Exception("child accepted bad shape");}
    static string[] Changed(string[] input,int i,string value){string[] other=(string[])input.Clone();other[i]=value;return other;}
    public static int Main(){
        string[] good={"--lifecycle-child",new string('1',32),new string('2',64),new string('3',64),new string('4',64),new string('5',64),new string('6',64),"10","100","11","101","12","102","2","S-1-5-21-1-2-3-1001","1000","1100"};
        var a=D.Parse(good);Check(a.ParentPid==10&&a.ActorPid==11&&a.HighPid==12&&a.OverallFloor==1000&&a.HandoffFloor==1100&&a.ChildSha==good[4]);
        Reject(()=>D.Parse(null));Reject(()=>D.Parse(new string[18]));Reject(()=>D.Parse(Changed(good,0,"--lifecycle-actor")));Reject(()=>D.Parse(Changed(good,4,good[3])));Reject(()=>D.Parse(Changed(good,4,new string('0',64))));Reject(()=>D.Parse(Changed(good,9,"10")));Reject(()=>D.Parse(Changed(good,11,"4294967296")));Reject(()=>D.Parse(Changed(good,12,"99")));Reject(()=>D.Parse(Changed(good,12,"100")));Reject(()=>D.Parse(Changed(good,13,"0")));Reject(()=>D.Parse(Changed(good,14,"S-1-5-21-1-2-3-01001")));Reject(()=>D.Parse(Changed(good,15,"01000")));Reject(()=>D.Parse(Changed(good,16,"241000")));Reject(()=>D.Parse(Changed(good,16,"999")));Reject(()=>D.Parse(Changed(good,16,"9223372036854775808")));
        var edge=(string[])good.Clone();edge[15]="9223372036854775806";edge[16]="9223372036854775807";Check(D.Parse(edge).HandoffFloor==(ulong)Int64.MaxValue);
        edge[15]="9223372036854775807";edge[16]="9223372036854775808";Reject(()=>D.Parse(edge));
        Reject(D.RequireDisabledBoundary);Check(!D.NativeActivationEnabled&&!D.TerminalVerifierIntegrated);
        return 0;
    }
}
