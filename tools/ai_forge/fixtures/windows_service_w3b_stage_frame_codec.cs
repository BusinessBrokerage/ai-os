// Pure C# stage-frame conformance candidate against Python V2 reference.
// No native/transport/telemetry, permission or identity authority.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

internal sealed class StageFrameCodecV2 {
    // Export only the fields of the just-accepted canonical GET/LIVE frame.
    // These are synthetic wire values, never identity or telemetry authority.
    internal sealed class PhaseRequest {
        internal readonly int Phase;internal readonly string Nonce;
        internal PhaseRequest(int phase,string nonce){Phase=phase;Nonce=nonce;}
    }
    internal sealed class LiveReceipt {
        internal readonly int Phase,Sequence;internal readonly string Nonce;
        internal readonly ulong Cutoff,Started,Elapsed,Age,Ram,Vram,Available,Commit;
        internal LiveReceipt(int phase,string nonce,int sequence,ulong cut,ulong start,ulong elapsed,ulong age,ulong ram,ulong vram,ulong available,ulong commit){
            Phase=phase;Nonce=nonce;Sequence=sequence;Cutoff=cut;Started=start;Elapsed=elapsed;Age=age;Ram=ram;Vram=vram;Available=available;Commit=commit;
        }
    }
    internal sealed class FinalReceipt {
        internal readonly string Nonce;internal readonly int Samples;
        internal readonly ulong Elapsed,Age,Ram,Vram,Available,Commit;
        internal FinalReceipt(string nonce,int samples,ulong elapsed,ulong age,ulong ram,ulong vram,ulong available,ulong commit){Nonce=nonce;Samples=samples;Elapsed=elapsed;Age=age;Ram=ram;Vram=vram;Available=available;Commit=commit;}
    }
    internal PhaseRequest LastRequest{get;private set;}
    internal LiveReceipt LastLive{get;private set;}
    static readonly string[] Phases={"RECOVERY-ROOT","ACCOUNT-CREATE","STAGE-CREATE","STAGE-EVIDENCE","STAGE-REMOVE","ACCOUNT-ARCHIVE","STAGE-EVIDENCE-FINALIZE","FINAL-VERIFY"};
    readonly string[] expected;readonly HashSet<string> nonces=new HashSet<string>(StringComparer.Ordinal);
    string state="CHALLENGE",nonce;int phase;ulong request,accepted,remaining,first,last,checkedAt;bool hasClock,hasReceipt,checkedCurrent,syntheticFinal;
    ulong[] previous;
    internal bool Failed{get;private set;}
    internal bool ShapeComplete{get{return !Failed&&state=="COMPLETE"&&checkedCurrent;}}
    internal readonly bool AuthenticatedTransport=false,NativeEvidence=false,AuthorizesDispatch=false,CompleteInventory=false;
    internal readonly string Decision="HOLD";
    static void Check(bool yes){if(!yes)throw new InvalidOperationException("stage frame rejected; HOLD");}
    static bool Eq(string a,string b){return String.Equals(a,b,StringComparison.Ordinal);}
    static bool Hex(string value,int width){if(value==null||value.Length!=width)return false;bool nonzero=false;foreach(char c in value){if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;nonzero|=c!='0';}return nonzero;}
    static ulong Num(string value){return Num(value,UInt64.MaxValue);}
    static ulong Num(string value,ulong max){
        Check(value!=null&&value.Length>0&&value.Length<=20&&(value.Length==1||value[0]!='0'));ulong n=0;
        foreach(char c in value){Check(c>='0'&&c<='9');ulong d=(ulong)(c-'0');Check(n<=(UInt64.MaxValue-d)/10);n=n*10+d;}
        Check(n<=max);return n;
    }
    static string N(ulong n){return n.ToString(CultureInfo.InvariantCulture);}
    static string[] Binding(string[] fields){
        Check(fields!=null&&fields.Length==8&&Hex(fields[0],32)&&Hex(fields[1],64));
        ulong p=Num(fields[2],UInt32.MaxValue),pb=Num(fields[3]),a=Num(fields[4],UInt32.MaxValue),ab=Num(fields[5]),c=Num(fields[6],UInt32.MaxValue),cb=Num(fields[7]);
        Check(p>0&&a>0&&c>0&&p!=a&&p!=c&&a!=c&&pb>0&&ab>0&&cb>0&&pb<=ab&&pb<=cb);return (string[])fields.Clone();
    }
    static bool Same(string[] a,string[] b){if(a.Length!=b.Length)return false;for(int i=0;i<a.Length;i++)if(!Eq(a[i],b[i]))return false;return true;}
    static string[] Slice(string[] t,int start,int count){string[] a=new string[count];Array.Copy(t,start,a,0,count);return a;}
    static string[] Tokens(byte[] frame){
        Check(frame!=null&&frame.Length>=2&&frame.Length<=512&&frame[frame.Length-1]==10);
        for(int i=0;i<frame.Length-1;i++)Check(frame[i]>=32&&frame[i]<=126);
        string[] t=Encoding.ASCII.GetString(frame,0,frame.Length-1).Split(' ');foreach(string v in t)Check(v.Length>0);return t;
    }
    static byte[] Canonical(string[] t){return Encoding.ASCII.GetBytes(String.Join(" ",t)+"\n");}
    static bool SameBytes(byte[] a,byte[] b){if(a.Length!=b.Length)return false;for(int i=0;i<a.Length;i++)if(a[i]!=b[i])return false;return true;}
    static PhaseRequest ParseGetFields(string[] a,int expectedPhase,int previousSequence){
        Check(expectedPhase>=1&&expectedPhase<=Phases.Length&&previousSequence>=0&&previousSequence<=241&&((expectedPhase==1)==(previousSequence==0))&&a.Length==4&&
            Eq(a[0],Phases[expectedPhase-1])&&Eq(a[1],N((ulong)expectedPhase))&&Hex(a[2],64)&&Num(a[3],241)==(ulong)previousSequence);
        return new PhaseRequest(expectedPhase,a[2]);
    }
    // Narrow pure actor-side decoder. Challenge authenticity and lifecycle
    // remain external; the actor retains sequence, phase and nonce history.
    internal static PhaseRequest ParseGet(byte[] frame,string[] independentlyExpectedBinding,int expectedPhase,int previousSequence){
        string[] t=Tokens(frame);Check(t.Length==13&&Eq(t[0],"STAGE-SAMPLE-GET")&&Same(Binding(Slice(t,1,8)),Binding(independentlyExpectedBinding))&&SameBytes(Canonical(t),frame));
        return ParseGetFields(Slice(t,9,4),expectedPhase,previousSequence);
    }
    internal static bool ValidNonce(string value){return Hex(value,64);}
    static string ParseStopFields(string[] a,int previousSequence){
        Check(previousSequence>=8&&previousSequence<=241&&a.Length==3&&Eq(a[0],"9")&&Hex(a[1],64)&&Num(a[2],241)==(ulong)previousSequence);return a[1];
    }
    internal static string ParseStop(byte[] frame,string[] independentlyExpectedBinding,int previousSequence){
        string[] t=Tokens(frame);Check(t.Length==12&&Eq(t[0],"STAGE-SAMPLE-STOP")&&Same(Binding(Slice(t,1,8)),Binding(independentlyExpectedBinding))&&SameBytes(Canonical(t),frame));
        return ParseStopFields(Slice(t,9,3),previousSequence);
    }
    // Typed canonical shapes only. The caller must validate observation
    // provenance, timing and report flags; neither encoder grants authority.
    internal static byte[] EncodeLive(string[] independentlyExpectedBinding,LiveReceipt sample){
        Check(sample!=null&&sample.Phase>=1&&sample.Phase<=Phases.Length&&sample.Sequence>=1&&sample.Sequence<=241&&Hex(sample.Nonce,64)&&
            sample.Cutoff<=sample.Started&&sample.Started<=sample.Elapsed&&sample.Elapsed<240000&&sample.Age==sample.Elapsed-sample.Started&&sample.Age<5000&&
            sample.Ram<=12732&&sample.Vram<=4800&&sample.Available>=768&&sample.Commit>=768);
        string[] binding=Binding(independentlyExpectedBinding);var fields=new List<string>();fields.Add("STAGE-SAMPLE-LIVE");fields.AddRange(binding);
        fields.AddRange(new[]{Phases[sample.Phase-1],N((ulong)sample.Phase),sample.Nonce,N((ulong)sample.Sequence),N(sample.Cutoff),N(sample.Started),N(sample.Elapsed),N(sample.Age),N(sample.Ram),N(sample.Vram),N(sample.Available),N(sample.Commit),"HOLD","0","0"});
        byte[] frame=Canonical(fields.ToArray());Check(frame.Length<=512);return frame;
    }
    internal static byte[] EncodeFinal(string[] independentlyExpectedBinding,FinalReceipt sample){
        Check(sample!=null&&sample.Samples>=8&&sample.Samples<=241&&Hex(sample.Nonce,64)&&sample.Elapsed<240000&&sample.Age<=sample.Elapsed&&sample.Age<5000&&
            sample.Ram<=12732&&sample.Vram<=4800&&sample.Available>=768&&sample.Commit>=768);
        var fields=new List<string>();fields.Add("STAGE-SAMPLE-FINAL");fields.AddRange(Binding(independentlyExpectedBinding));
        // 1/1/0 are observation OK, sampler watchdog thread stopped, no
        // failure. They are NOT process exit, cleanup or identity evidence.
        fields.AddRange(new[]{"9",sample.Nonce,N((ulong)sample.Samples),N((ulong)sample.Samples),N(sample.Elapsed),N(sample.Age),N(sample.Ram),N(sample.Vram),N(sample.Available),N(sample.Commit),"1","1","0","HOLD","0","0"});
        byte[] frame=Canonical(fields.ToArray());Check(frame.Length<=512);return frame;
    }
    internal StageFrameCodecV2(string[] independentlyExpectedBinding){expected=Binding(independentlyExpectedBinding);}
    void Clock(ulong now){if(!hasClock){first=now;last=now;hasClock=true;}Check(now>=last&&now-first<240000);last=now;}
    void FreshAt(ulong now){Check(hasReceipt&&now>=accepted&&now-accepted<remaining);}
    void NewNonce(string value){Check(Hex(value,64)&&nonces.Add(value));nonce=value;}
    void FreshReply(ulong age,ulong now){Check(now>=request&&now-request<5000&&age<5000-(now-request));accepted=now;remaining=5000-age-(now-request);hasReceipt=true;}
    void Metrics(ulong ram,ulong vram,ulong available,ulong commit){
        Check(ram<=12732&&vram<=4800&&available>=768&&commit>=768);
        if(previous!=null)Check(ram>=previous[3]&&vram>=previous[4]&&available<=previous[5]&&commit<=previous[6]);
    }
    internal void RequireCurrent(ulong now,ulong tick,ulong used,ulong available,ulong commit){
        try{Check(!Failed);Clock(now);Check(state=="GET"||state=="STOP"||state=="COMPLETE");FreshAt(now);Check(tick==now&&used<=12732&&available>=768&&commit>=768);checkedCurrent=true;checkedAt=now;}
        catch(Exception){Failed=true;LastRequest=null;LastLive=null;throw new InvalidOperationException("stage receipt expired or invalid; HOLD");}
    }
    internal void AssertSyntheticHighFinalVerified(ulong now,bool assertion){
        try{Check(!Failed&&state=="STOP"&&phase==8&&checkedCurrent&&assertion);Clock(now);Check(checkedAt==now);FreshAt(now);syntheticFinal=true;}
        catch(Exception){Failed=true;LastRequest=null;LastLive=null;throw new InvalidOperationException("missing synthetic high final verification; HOLD");}
    }
    internal byte[] Accept(byte[] frame,ulong now){
        LastRequest=null;LastLive=null;
        try{
            PhaseRequest parsedRequest=null;LiveReceipt parsedLive=null;
            Check(!Failed);Clock(now);string[] t=Tokens(frame);Check(t.Length>=10&&Eq(t[0],"STAGE-SAMPLE-"+state)&&Same(Binding(Slice(t,1,8)),expected));string[] a=Slice(t,9,t.Length-9);
            switch(state){
                case "CHALLENGE":Check(a.Length==1);NewNonce(a[0]);request=now;state="READY";break;
                case "READY":Check(a.Length==1&&Eq(a[0],nonce)&&now>=request&&now-request<5000);state="GET";break;
                case "GET":
                    Check(a.Length==4&&phase<8);if(phase!=0){Check(checkedCurrent);FreshAt(now);}checkedCurrent=false;phase++;
                    parsedRequest=ParseGetFields(a,phase,previous==null?0:(int)previous[0]);NewNonce(parsedRequest.Nonce);request=now;state="LIVE";break;
                case "LIVE":{
                    Check(a.Length==15&&Eq(a[0],Phases[phase-1])&&Eq(a[1],N((ulong)phase))&&Eq(a[2],nonce)&&Same(Slice(a,12,3),new[]{"HOLD","0","0"}));
                    ulong seq=Num(a[3]),cut=Num(a[4]),start=Num(a[5]),elapsed=Num(a[6]),age=Num(a[7]),ram=Num(a[8]),vram=Num(a[9]),available=Num(a[10]),commit=Num(a[11]);
                    Check(seq>=1&&seq<=241&&cut<=start&&start<=elapsed&&elapsed<240000&&age==elapsed-start);
                    if(previous!=null)Check(seq>previous[0]&&cut>=previous[2]&&start>previous[1]&&elapsed>=previous[2]);
                    Metrics(ram,vram,available,commit);FreshReply(age,now);previous=new[]{seq,start,elapsed,ram,vram,available,commit};parsedLive=new LiveReceipt(phase,nonce,(int)seq,cut,start,elapsed,age,ram,vram,available,commit);state=phase<8?"GET":"STOP";break;}
                case "STOP":
                    Check(checkedCurrent&&syntheticFinal);FreshAt(now);NewNonce(ParseStopFields(a,(int)previous[0]));request=now;checkedCurrent=false;state="FINAL";break;
                case "FINAL":{
                    Check(a.Length==16&&Eq(a[0],"9")&&Eq(a[1],nonce)&&Same(Slice(a,10,6),new[]{"1","1","0","HOLD","0","0"}));
                    ulong samples=Num(a[2]),seq=Num(a[3]),elapsed=Num(a[4]),age=Num(a[5]),ram=Num(a[6]),vram=Num(a[7]),available=Num(a[8]),commit=Num(a[9]);
                    Check(samples==seq&&seq>=8&&seq<=241&&seq>=previous[0]&&elapsed>=previous[2]&&elapsed<240000&&age<=elapsed&&elapsed-age>=previous[1]);
                    Metrics(ram,vram,available,commit);FreshReply(age,now);state="COMPLETE";break;}
                default:Check(false);break;
            }
            byte[] canonical=Canonical(t);Check(SameBytes(canonical,frame));LastRequest=parsedRequest;LastLive=parsedLive;return canonical;
        }catch(Exception){Failed=true;throw new InvalidOperationException("stage frame rejected; HOLD");}
    }
}
