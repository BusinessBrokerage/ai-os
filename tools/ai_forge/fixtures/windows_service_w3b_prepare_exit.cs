// Source-only W3-B prepare-only exit observer. No launch, process open,
// elevation, termination, service/account action or child acknowledgement.
// Caller must supply the original ShellExecuteEx NOCLOSEPROCESS handle and
// independently pinned live PID/FILETIME after the authenticated consent.
// A process exit receipt alone cannot establish consent, cleanup or authority.
using System;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

internal sealed class FixtureW3BPrepareOnlyExit {
    internal const uint IntentionalHoldCode=46,WaitBoundMs=30000,WaitSignalled=0;
    internal sealed class ProcessFacts {
        internal readonly uint Pid;
        internal readonly ulong Birth,Exit;
        internal ProcessFacts(uint pid,ulong birth,ulong exit){Pid=pid;Birth=birth;Exit=exit;}
    }
    internal interface Observation {
        ProcessFacts ReadFacts();
        uint Wait(uint boundedMilliseconds);
        uint ReadExitCode();
    }
    internal sealed class Receipt {
        internal readonly uint Pid,ExitCode;
        internal readonly ulong Birth,Exit;
        internal readonly string Decision="HOLD";
        internal readonly bool AuthorizesDispatch=false,ConsentVerified=false,CleanupVerified=false,
            ChildVerified=false,NativeEvidence=false;
        internal Receipt(uint pid,ulong birth,ulong exit,uint code){Pid=pid;Birth=birth;Exit=exit;ExitCode=code;}
    }
    readonly uint expectedPid;readonly ulong expectedBirth;int attempted;
    internal FixtureW3BPrepareOnlyExit(uint pid,ulong birth){
        Check(pid>0&&birth>0);expectedPid=pid;expectedBirth=birth;
    }
    static void Check(bool ok){if(!ok)throw new InvalidOperationException("W3B prepare-only exit HOLD");}
    bool Matches(ProcessFacts f){
        return f!=null&&f.Pid==expectedPid&&f.Birth==expectedBirth&&(f.Exit==0||f.Exit>=f.Birth);
    }
    // Pure observation contract, single attempt even when input is missing,
    // a wait times out, a handle query fails or unexpected exit is observed.
    void Begin(){Check(Interlocked.CompareExchange(ref attempted,1,0)==0);}
    internal Receipt ObserveOnce(Observation handle){Begin();return ObserveCore(handle);}
    Receipt ObserveCore(Observation handle){
        Check(handle!=null);
        ProcessFacts before=handle.ReadFacts();Check(Matches(before));
        Check(handle.Wait(WaitBoundMs)==WaitSignalled);
        ProcessFacts after=handle.ReadFacts();Check(Matches(after)&&after.Exit>0&&
            (before.Exit==0||before.Exit==after.Exit));
        uint code=handle.ReadExitCode();
        Check(code==IntentionalHoldCode&&handle.Wait(0)==WaitSignalled);
        ProcessFacts final=handle.ReadFacts();Check(Matches(final)&&final.Exit==after.Exit);
        return new Receipt(expectedPid,expectedBirth,after.Exit,code);
    }
    [StructLayout(LayoutKind.Sequential)]struct FT {
        public uint low,high;public ulong Value{get{return((ulong)high<<32)|low;}}
    }
    [DllImport("kernel32.dll",SetLastError=true)]static extern uint GetProcessId(IntPtr handle);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetProcessTimes(IntPtr handle,out FT create,out FT exit,out FT kernel,out FT user);
    [DllImport("kernel32.dll",SetLastError=true)]static extern uint WaitForSingleObject(IntPtr handle,uint milliseconds);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetExitCodeProcess(IntPtr handle,out uint code);
    sealed class RetainedObservation : Observation {
        readonly IntPtr native;
        internal RetainedObservation(IntPtr handle){Check(handle!=IntPtr.Zero&&handle!=new IntPtr(-1));native=handle;}
        public ProcessFacts ReadFacts(){
            uint pid=GetProcessId(native);FT c=new FT(),e=new FT(),k=new FT(),u=new FT();
            Check(pid>0&&GetProcessTimes(native,out c,out e,out k,out u)&&c.Value>0);
            return new ProcessFacts(pid,c.Value,e.Value);
        }
        public uint Wait(uint boundedMilliseconds){
            Check(boundedMilliseconds==0||boundedMilliseconds==WaitBoundMs);
            return WaitForSingleObject(native,boundedMilliseconds);
        }
        public uint ReadExitCode(){uint code;Check(GetExitCodeProcess(native,out code));return code;}
    }
    // Original caller-owned handle retained through DangerousAddRef; no
    // OpenProcess, handle duplication, re-open by PID, ownership transfer or
    // caller handle close. The parent keeps consent channel and artifact leases
    // live and verifies post-exit absence independently.
    internal Receipt ObserveRetainedOnce(SafeWaitHandle originalHandle){
        Begin();bool retained=false;
        try{
            Check(originalHandle!=null&&!originalHandle.IsInvalid&&!originalHandle.IsClosed);
            originalHandle.DangerousAddRef(ref retained);
            Check(retained);
            return ObserveCore(new RetainedObservation(originalHandle.DangerousGetHandle()));
        }finally{if(retained)originalHandle.DangerousRelease();}
    }
}
