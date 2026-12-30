using System;
class NormalSamplingLivePure {
    static void Check(bool yes){if(!yes)throw new Exception("pure live gate failure");}
    static void Reject(Action a){try{a();}catch(InvalidOperationException){return;}throw new Exception("accepted invalid live evidence");}
    static NormalSamplingLiveSnapshot S(int seq=2,long start=2000,long elapsed=2100,long age=100,ulong ram=12000,ulong vram=1000,ulong avail=1000,ulong commit=1000,bool fail=false){return new NormalSamplingLiveSnapshot(seq,start,elapsed,age,ram,vram,avail,commit,fail);}
    static int Main(){
        var good=S();NormalSamplingLiveSnapshot.RequireFresh(good,1,1000,100);Check(good.Decision=="HOLD"&&!good.AuthorizesDispatch&&!good.InventoryVerified);
        NormalSamplingLiveSnapshot.RequireFresh(good,0,-1,0);
        foreach(var bad in new[]{null,S(fail:true),S(seq:1),S(seq:242),S(start:1000,elapsed:1100),S(start:-1),S(elapsed:240000),S(elapsed:1999),S(age:-1),S(age:101),S(elapsed:7000,age:5000),S(ram:12733),S(vram:4801),S(avail:767),S(commit:767)})Reject(()=>NormalSamplingLiveSnapshot.RequireFresh(bad,1,1000,0));
        Reject(()=>NormalSamplingLiveSnapshot.RequireFresh(good,-1,-1,0));Reject(()=>NormalSamplingLiveSnapshot.RequireFresh(good,0,0,0));Reject(()=>NormalSamplingLiveSnapshot.RequireFresh(good,1,-1,0));Reject(()=>NormalSamplingLiveSnapshot.RequireFresh(good,1,1000,-1));Reject(()=>NormalSamplingLiveSnapshot.RequireFresh(good,1,1000,4900));Reject(()=>NormalSamplingLiveSnapshot.RequireFresh(good,1,1000,5000));
        NormalSamplingLiveSnapshot.RequireRequestFresh(good,1,1000,100,2000);
        Reject(()=>NormalSamplingLiveSnapshot.RequireRequestFresh(good,1,1000,100,2001));
        Reject(()=>NormalSamplingLiveSnapshot.RequireRequestFresh(good,1,1000,100,-1));
        Reject(()=>NormalSamplingLiveSnapshot.RequireRequestFresh(good,1,1000,100,2101));
        Reject(()=>NormalSamplingLiveSnapshot.RequireRequestFresh(good,2,2000,0,2000));
        // Keep the genuine captured cutoff separate from sample start/age.
        // This pure constructor proves shape only, never actor provenance.
        var bound=new NormalSamplingActorDraft.RequestSnapshot(good,1,1000,100,1900);
        Check(Object.ReferenceEquals(bound.Snapshot,good)&&bound.RequestCutoffMs==1900&&bound.Snapshot.StartedMs==2000&&bound.Snapshot.AgeMs==100&&bound.Decision=="HOLD"&&!bound.AuthorizesDispatch&&!bound.InventoryVerified&&!bound.NativeEvidence);
        Check(new NormalSamplingActorDraft.RequestSnapshot(good,1,1000,4899,2000).RequestCutoffMs==2000);
        foreach(var bad in new[]{null,S(fail:true),S(seq:1),S(age:101),S(vram:4801)})Reject(()=>new NormalSamplingActorDraft.RequestSnapshot(bad,1,1000,100,1900));
        foreach(long badCutoff in new[]{-1L,2001L,2101L,Int64.MaxValue})Reject(()=>new NormalSamplingActorDraft.RequestSnapshot(good,1,1000,100,badCutoff));
        Reject(()=>new NormalSamplingActorDraft.RequestSnapshot(good,1,1000,4900,2000));
        Reject(()=>new NormalSamplingActorDraft.RequestSnapshot(good,2,2000,0,2000));
        return 0;
    }
}
