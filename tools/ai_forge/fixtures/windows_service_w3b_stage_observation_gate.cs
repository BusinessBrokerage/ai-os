// Pure W3-B stage-only observation SHAPE gate. No authenticated IPC, native
// telemetry, launch, service/account mutation, resource reservation or dispatch.
// A future transport must independently establish every retained identity and
// sample provenance; accepted synthetic fields are never native evidence.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;

internal sealed class FixtureW3BStageObservationGate {
    internal enum Phase { RecoveryRoot=1,AccountCreate,StageCreate,StageEvidence,StageRemove,AccountArchive,StageEvidenceFinalize,FinalVerify }
    internal sealed class Pin {
        internal readonly uint Pid,Session;internal readonly ulong Birth;internal readonly string Sid,ImageSha256;internal readonly bool High;
        internal Pin(uint pid,ulong birth,uint session,string sid,string imageSha256,bool high){Pid=pid;Birth=birth;Session=session;Sid=sid;ImageSha256=imageSha256;High=high;}
        internal bool Valid(bool expectedHigh){return Pid>0&&Birth>0&&Session>0&&LocalSid(Sid)&&Hex(ImageSha256,64)&&High==expectedHigh;}
        internal bool Same(Pin p){return p!=null&&Pid==p.Pid&&Birth==p.Birth&&Session==p.Session&&Sid==p.Sid&&ImageSha256==p.ImageSha256&&High==p.High;}
    }
    internal sealed class Binding {
        internal readonly string Run,ManifestSha256;internal readonly Pin Parent,Actor,Controller;
        internal Binding(string run,string manifest,Pin parent,Pin actor,Pin controller){Run=run;ManifestSha256=manifest;Parent=parent;Actor=actor;Controller=controller;}
        internal bool Valid(){return Hex(Run,32)&&Hex(ManifestSha256,64)&&Parent!=null&&Actor!=null&&Controller!=null&&Parent.Valid(false)&&Actor.Valid(false)&&Controller.Valid(true)&&
            Parent.Pid!=Actor.Pid&&Parent.Pid!=Controller.Pid&&Actor.Pid!=Controller.Pid&&Parent.Birth<=Actor.Birth&&Parent.Birth<=Controller.Birth&&
            Parent.Session==Actor.Session&&Parent.Session==Controller.Session&&Parent.Sid==Actor.Sid&&Parent.Sid==Controller.Sid;}
        internal bool Same(Binding b){return b!=null&&b.Valid()&&Run==b.Run&&ManifestSha256==b.ManifestSha256&&Parent.Same(b.Parent)&&Actor.Same(b.Actor)&&Controller.Same(b.Controller);}
    }
    internal sealed class Receipt {
        internal readonly Binding Bound;internal readonly Phase Stage;internal readonly string Nonce;
        internal readonly int Sequence;internal readonly long RequestCutoffMs,StartedMs,ElapsedMs,AgeMs;
        internal readonly ulong PeakRamMiB,PeakVramMiB,MinimumAvailableMiB,MinimumCommitMiB;
        internal readonly bool FailureLatched,ReportedDispatch,ReportedInventory;
        internal Receipt(Binding bound,Phase stage,string nonce,int sequence,long cutoff,long started,long elapsed,long age,ulong ram,ulong vram,ulong available,ulong commit,bool failed,bool dispatch,bool inventory){
            Bound=bound;Stage=stage;Nonce=nonce;Sequence=sequence;RequestCutoffMs=cutoff;StartedMs=started;ElapsedMs=elapsed;AgeMs=age;PeakRamMiB=ram;PeakVramMiB=vram;MinimumAvailableMiB=available;MinimumCommitMiB=commit;FailureLatched=failed;ReportedDispatch=dispatch;ReportedInventory=inventory;
        }
    }
    internal sealed class DirectRam {
        internal readonly long ObservedAtMs;internal readonly ulong UsedMiB,AvailableMiB,CommitMiB;
        internal DirectRam(long observedAt,ulong used,ulong available,ulong commit){ObservedAtMs=observedAt;UsedMiB=used;AvailableMiB=available;CommitMiB=commit;}
    }
    readonly Binding expected;readonly HashSet<string> nonces=new HashSet<string>(StringComparer.Ordinal);
    bool failed,pending,checkedCurrent;int phaseNumber;long requestAt=-1,receivedAt=-1,lastNow=-1;
    string nonce;Receipt current,previous;long remaining;
    internal const long MaxAgeMs=5000,MaxSamplingElapsedMs=240000;
    internal readonly bool AuthorizesDispatch=false,InventoryVerified=false,NativeEvidence=false,AuthenticatedTransport=false;
    internal readonly string Decision="HOLD";
    internal FixtureW3BStageObservationGate(Binding expectedBinding){if(expectedBinding==null||!expectedBinding.Valid())throw new InvalidOperationException("invalid synthetic stage observation binding");expected=expectedBinding;}
    static bool Hex(string value,int length){return value!=null&&value.Length==length&&Regex.IsMatch(value,@"\A[0-9a-f]+\z")&&value!=new string('0',length);}
    static bool LocalSid(string sid){
        if(sid==null||sid.Length>80||!Regex.IsMatch(sid,@"\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z"))return false;
        string[] fields=sid.Substring(9).Split('-');foreach(string field in fields){uint v;if(!UInt32.TryParse(field,NumberStyles.None,CultureInfo.InvariantCulture,out v)||v==0||v.ToString(CultureInfo.InvariantCulture)!=field)return false;}return fields.Length==4;
    }
    static bool RamFits(ulong used,ulong available,ulong commit){return used<=12732&&available>=768&&commit>=768;}
    void Check(bool yes){if(!yes){failed=true;throw new InvalidOperationException("stage observation shape HOLD");}}
    void Clock(long now){Check(now>=0&&now>=lastNow);lastNow=now;}
    internal bool Failed{get{return failed;}}
    internal bool ShapeComplete{get{return !failed&&!pending&&checkedCurrent&&phaseNumber==(int)Phase.FinalVerify;}}
    // One fixed phase request. Nonce is caller's independently generated
    // challenge; the pure gate checks uniqueness, not cryptographic origin.
    internal void BeginPhase(Phase phase,string requestNonce,long monotonicRequestMs){
        Check(!failed&&!pending&&(phaseNumber==0||checkedCurrent)&&phaseNumber<(int)Phase.FinalVerify&&(int)phase==phaseNumber+1&&Hex(requestNonce,64)&&nonces.Add(requestNonce));
        Clock(monotonicRequestMs);phaseNumber=(int)phase;nonce=requestNonce;requestAt=monotonicRequestMs;pending=true;checkedCurrent=false;remaining=0;
    }
    // Receive one synthetic shape with full identity binding and measured
    // request/receive interval from one receiver monotonic clock. Actor cutoff
    // is in actor's monotonic clock, not assumed equal to receiver clock.
    internal void AcceptPhase(Receipt receipt,long monotonicReceivedMs){
        Check(!failed&&pending&&receipt!=null&&expected.Same(receipt.Bound)&&(int)receipt.Stage==phaseNumber&&receipt.Nonce==nonce&&!receipt.FailureLatched&&!receipt.ReportedDispatch&&!receipt.ReportedInventory);
        Clock(monotonicReceivedMs);Check(monotonicReceivedMs>=requestAt);long transfer=monotonicReceivedMs-requestAt;
        Check(transfer<MaxAgeMs&&receipt.Sequence>0&&receipt.Sequence<=241&&receipt.RequestCutoffMs>=0&&receipt.StartedMs>=receipt.RequestCutoffMs&&receipt.ElapsedMs>=receipt.StartedMs&&receipt.ElapsedMs<MaxSamplingElapsedMs&&
            receipt.AgeMs==receipt.ElapsedMs-receipt.StartedMs&&receipt.AgeMs<MaxAgeMs-transfer&&RamFits(receipt.PeakRamMiB,receipt.MinimumAvailableMiB,receipt.MinimumCommitMiB)&&receipt.PeakVramMiB<=4800);
        if(previous!=null)Check(receipt.Sequence>previous.Sequence&&receipt.RequestCutoffMs>=previous.ElapsedMs&&receipt.StartedMs>previous.StartedMs&&receipt.ElapsedMs>=previous.ElapsedMs&&
            receipt.PeakRamMiB>=previous.PeakRamMiB&&receipt.PeakVramMiB>=previous.PeakVramMiB&&receipt.MinimumAvailableMiB<=previous.MinimumAvailableMiB&&receipt.MinimumCommitMiB<=previous.MinimumCommitMiB);
        current=receipt;previous=receipt;receivedAt=monotonicReceivedMs;remaining=MaxAgeMs-receipt.AgeMs-transfer;pending=false;
    }
    // Repeated same-phase shape checks are permitted within the SAME window;
    // no age reset or sample relabel. Caller provides fresh direct elevated RAM
    // facts on this same observation tick; actual native provenance is external.
    // A non-renewing pre-frame check advances only the receiver clock, never
    // marks direct RAM checked or grants a new sampling window.
    internal void RequireWindow(Phase phase,long monotonicNowMs){
        Check(!failed&&!pending&&current!=null&&(int)phase==phaseNumber);
        Clock(monotonicNowMs);Check(monotonicNowMs>=receivedAt&&monotonicNowMs-receivedAt<remaining);
    }
    internal void RequireCurrent(Phase phase,long monotonicNowMs,DirectRam directRam){
        Check(directRam!=null);RequireWindow(phase,monotonicNowMs);
        Check(directRam.ObservedAtMs==monotonicNowMs&&RamFits(directRam.UsedMiB,directRam.AvailableMiB,directRam.CommitMiB));
        checkedCurrent=true;
    }
    // Transport loss, stale watchdog, cancellation or other independent reject
    // poisons this pure instance. No automatic revival, rollback or cleanup.
    internal void RejectTransport(){failed=true;}
}
