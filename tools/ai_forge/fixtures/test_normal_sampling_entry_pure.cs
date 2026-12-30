using System;
using E=NormalSamplingActorEntryDraft;
class NormalSamplingEntryPure {
    static void Check(bool yes){if(!yes)throw new Exception("pure argument check failed");}
    static void Reject(string[] args){try{E.Parse(args);}catch(InvalidOperationException){return;}throw new Exception("accepted invalid actor arguments");}
    static string[] Set(string[] original,int index,string value){string[] copy=(string[])original.Clone();copy[index]=value;return copy;}
    static int Main(){
        var args=new[]{"--normal-sampling",new string('a',32),new string('b',64),new string('c',64),new string('d',64),"123","18446744073709551615","2","S-1-5-21-1-2-3-1001"};
        var parsed=E.Parse(args);Check(parsed.Run==args[1]&&parsed.ManifestSha==args[2]&&parsed.ActorSha==args[3]&&parsed.BootstrapSha==args[4]&&parsed.ParentPid==123&&parsed.ParentBirth==UInt64.MaxValue&&parsed.Session==2&&parsed.Sid==args[8]);
        Reject(null);Reject(new string[0]);Reject(new string[10]);Reject(new[]{"--normal-sampling"});Reject(Set(args,0,"--stage"));Reject(Set(args,0,"normal-sampling"));
        for(int i=1;i<=4;i++){Reject(Set(args,i,null));Reject(Set(args,i,""));Reject(Set(args,i,new string('0',args[i].Length)));Reject(Set(args,i,new string('A',args[i].Length)));Reject(Set(args,i,args[i]+"x"));}
        foreach(string value in new[]{null,"0","01","-1","+1","1 ","4294967296"}){Reject(Set(args,5,value));Reject(Set(args,7,value));}
        foreach(string value in new[]{null,"0","01","-1","+1","18446744073709551616"})Reject(Set(args,6,value));
        foreach(string value in new[]{null,"","S-1-5-18","S-1-5-32-544","S-1-5-21-01-2-3-1001","S-1-5-21-4294967296-2-3-1001",args[8]+" "})Reject(Set(args,8,value));
        Check(E.IntentionalObservationHold==46&&E.FailureHold==47);return 0;
    }
}
