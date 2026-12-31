// Pure managed fourth-child wire/deadline mirror. No native IPC, launch,
// protected mutation or authority. Real child entry must establish independent
// retained native roles, exact purpose/manifest and authenticated channel.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using G=FixtureW3BStageObservationGate;
internal sealed class FixtureW3BLifecycleMirror {
    readonly G.Binding binding;readonly G.Pin child;readonly string prefix;
    readonly long born,handoff;long last,expiry,requestAt;
    readonly HashSet<string> nonces=new HashSet<string>(StringComparer.Ordinal);
    string handshake,pendingVerb,pendingNonce;int state,phase,checks,nested,pendingPhase;
    bool failed;
    static readonly int[] Counts={3,4,4,3,6,3,3,2},NestedCaps={4,4,16,32,16,4,80,48};
    internal readonly bool AuthorizesDispatch=false,NativeEvidence=false,AuthenticatedTransport=false,InventoryVerified=false;
    internal bool Failed{get{return failed;}}
    internal bool ShapeComplete{get{return !failed&&state==4;}}
    static string N(ulong n){return n.ToString(CultureInfo.InvariantCulture);}
    static bool Nonce(string n){return n!=null&&Regex.IsMatch(n,@"\A[0-9a-f]{64}\z")&&n!=new String('0',64);}
    static void Check(bool yes){if(!yes)throw new InvalidOperationException("synthetic lifecycle child HOLD");}
    internal FixtureW3BLifecycleMirror(G.Binding pins,G.Pin highChild,uint actorParent,uint childParent,long overallStart,long handoffStart){
        Check(pins!=null&&pins.Valid()&&highChild!=null&&highChild.Valid(true)&&actorParent==pins.Parent.Pid&&childParent==pins.Controller.Pid&&
            highChild.Pid!=pins.Parent.Pid&&highChild.Pid!=pins.Actor.Pid&&highChild.Pid!=pins.Controller.Pid&&highChild.Birth>=pins.Controller.Birth&&
            highChild.Session==pins.Controller.Session&&highChild.Sid==pins.Controller.Sid&&highChild.ImageSha256!=pins.Parent.ImageSha256&&highChild.ImageSha256!=pins.Actor.ImageSha256&&
            overallStart>=0&&handoffStart>=overallStart&&handoffStart-overallStart<240000);
        binding=pins;child=highChild;born=overallStart;handoff=handoffStart;last=handoffStart;
        prefix=" "+pins.Run+" "+pins.ManifestSha256+" "+N(pins.Parent.Pid)+" "+N(pins.Parent.Birth)+" "+N(pins.Actor.Pid)+" "+N(pins.Actor.Birth)+" "+N(pins.Controller.Pid)+" "+N(pins.Controller.Birth)+" "+N(child.Pid)+" "+N(child.Birth);
    }
    void Observe(long now,G.Binding observed,G.Pin observedChild){Check(!failed&&state!=4&&now>=last&&now>=born&&now-born<240000&&binding.Same(observed)&&child.Same(observedChild));last=now;}
    void Fresh(long now){Check(expiry>now);}
    void HandshakeWindow(long now){Check(now>=handoff&&now-handoff<15000);}
    string Frame(string verb,int p,string nonce){return "W3B-LIFECYCLE-"+verb+prefix+" "+p.ToString(CultureInfo.InvariantCulture)+" "+nonce+"\n";}
    static byte[] Raw(string s){byte[] b=Encoding.ASCII.GetBytes(s);Check(b.Length>=2&&b.Length<=512);return b;}
    static string Exact(byte[] b){Check(b!=null&&b.Length>=2&&b.Length<=512&&b[b.Length-1]==10);for(int i=0;i<b.Length-1;i++)Check(b[i]>=32&&b[i]<=126);return Encoding.ASCII.GetString(b);}
    internal byte[] Ready(string nonce,long now,G.Binding observed,G.Pin observedChild){try{Observe(now,observed,observedChild);HandshakeWindow(now);Check(state==0&&Nonce(nonce)&&nonces.Add(nonce));handshake=nonce;state=1;return Raw(Frame("READY",0,nonce));}catch{Reject();throw;}}
    internal byte[] AcceptGo(byte[] wire,long now,G.Binding observed,G.Pin observedChild){try{Observe(now,observed,observedChild);HandshakeWindow(now);Check(state==1&&Exact(wire)==Frame("GO",0,handshake));state=2;return Raw(Frame("ACK",0,handshake));}catch{Reject();throw;}}
    // Real client calls only after actual ACK write and reauthenticated peer.
    internal void AckSent(long now,G.Binding observed,G.Pin observedChild){try{Observe(now,observed,observedChild);HandshakeWindow(now);Check(state==2);state=3;}catch{Reject();throw;}}
    // Fixed typed verbs only; no arbitrary command/payload/path. A response
    // is never authorization and may not renew the current phase window.
    internal byte[] Request(string verb,int p,string nonce,long now,G.Binding observed,G.Pin observedChild){try{
        Observe(now,observed,observedChild);Check(state==3&&pendingVerb==null&&Nonce(nonce)&&nonces.Add(nonce)&&p>=1&&p<=8);
        if(verb=="BEGIN"){Check(p==phase+1);if(phase>0){Fresh(now);Check(checks==Counts[phase-1]);}}
        else{Check(p==phase&&phase>0);Fresh(now);
            if(verb=="CURRENT")Check(checks<Counts[phase-1]);
            else if(verb=="VERIFY")Check(checks>0&&checks<Counts[phase-1]&&nested<NestedCaps[phase-1]);
            else Check(verb=="FINISH"&&phase==8&&checks==Counts[7]);}
        pendingVerb=verb;pendingPhase=p;pendingNonce=nonce;requestAt=now;return Raw(Frame(verb,p,nonce));
    }catch{Reject();throw;}}
    internal void Accept(byte[] wire,long now,G.Binding observed,G.Pin observedChild){try{
        Observe(now,observed,observedChild);Check(state==3&&pendingVerb!=null&&now>=requestAt&&now-requestAt<5000);
        string expected=Frame(pendingVerb,pendingPhase,pendingNonce).TrimEnd('\n').Replace("W3B-LIFECYCLE-","W3B-LIFECYCLE-RESULT-")+" ";
        string actual=Exact(wire);Check(actual.StartsWith(expected,StringComparison.Ordinal)&&actual.EndsWith(" HOLD 0 0\n",StringComparison.Ordinal));
        string amount=actual.Substring(expected.Length,actual.Length-expected.Length-10);long remote;
        Check(Int64.TryParse(amount,NumberStyles.None,CultureInfo.InvariantCulture,out remote)&&remote>0&&remote<=5000&&remote.ToString(CultureInfo.InvariantCulture)==amount);
        // Subtract the entire child request/response transit from independently
        // authenticated high receiver remaining; no cross-clock timestamp trust.
        long transfer=now-requestAt;Check(remote>transfer&&now<=Int64.MaxValue-(remote-transfer));long proposed=now+remote-transfer;
        if(pendingVerb=="BEGIN"){phase=pendingPhase;expiry=proposed;checks=0;nested=0;}
        else{Fresh(now);expiry=Math.Min(expiry,proposed);
            if(pendingVerb=="CURRENT")checks++;else if(pendingVerb=="VERIFY")nested++;else state=4;}
        pendingVerb=null;pendingNonce=null;Check(expiry>now);
    }catch{Reject();throw;}}
    internal long Remaining(long now){Check(!failed&&state==3&&pendingVerb==null&&now>=last&&now>=born&&now-born<240000&&phase>0&&expiry>now);return Math.Min(expiry-now,240000-(now-born));}
    internal void Reject(){failed=true;}
}
