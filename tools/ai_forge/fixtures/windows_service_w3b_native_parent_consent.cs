// Fixed source-only W3-B normal-parent consent counterpart. No Main, UAC,
// process creation, dispatch, or native test entrypoint. Retains caller's
// independently verified shim handle and exact artifact/receipt callbacks.
using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
internal static class FixtureW3BParentConsent {
    const uint QuerySync=0x101000,ClientAccess=0x00100183,WaitTimeout=258;
    static readonly IntPtr Invalid=new IntPtr(-1);
    [StructLayout(LayoutKind.Sequential)] struct FT{
        public uint low,high;public ulong Value{get{return((ulong)high<<32)|low;}}
    }
    [DllImport("kernel32.dll")]static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")]static extern IntPtr GetCurrentThread();
    [DllImport("kernel32.dll",SetLastError=true)]static extern uint GetProcessId(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool ProcessIdToSessionId(uint pid,out uint session);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetProcessTimes(IntPtr h,out FT c,out FT e,out FT k,out FT u);
    [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr OpenProcess(uint a,bool inherit,uint pid);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)]static extern uint WaitForSingleObject(IntPtr h,uint ms);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetExitCodeProcess(IntPtr h,out uint code);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool QueryFullProcessImageNameW(IntPtr h,uint flags,StringBuilder name,ref uint length);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenThreadToken(IntPtr h,uint access,bool self,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenProcessToken(IntPtr h,uint access,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool GetTokenInformation(IntPtr token,uint kind,IntPtr data,uint size,out uint used);
    [DllImport("kernel32.dll",EntryPoint="CreateFileW",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern IntPtr OpenPipe(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetNamedPipeServerProcessId(IntPtr pipe,out uint pid);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool SetNamedPipeHandleState(IntPtr pipe,ref uint mode,IntPtr max,IntPtr timeout);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool GetNamedPipeHandleStateW(IntPtr pipe,out uint mode,IntPtr instances,IntPtr max,IntPtr timeout,IntPtr user,uint size);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool ReadFile(IntPtr h,byte[] buf,uint size,out uint read,IntPtr overlap);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool WriteFile(IntPtr h,byte[] buf,uint size,out uint written,IntPtr overlap);
    static void Check(bool ok){if(!ok)throw new InvalidOperationException("W3B HOLD");}
    static bool Run(string s){return s!=null&&Regex.IsMatch(s,@"\A[0-9a-f]{32}\z")&&s!=new string('0',32);}
    static bool Digest(string s){return s!=null&&Regex.IsMatch(s,@"\A[0-9a-f]{64}\z");}
    static string N(ulong n){return n.ToString(CultureInfo.InvariantCulture);}
    static bool Sid(string s){
        if(s==null||s.Length>80||!Regex.IsMatch(s,@"\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z"))return false;
        try{return new SecurityIdentifier(s).Value==s;}catch(ArgumentException){return false;}
    }
    static bool Number(string s,out ulong n){return UInt64.TryParse(s,NumberStyles.None,CultureInfo.InvariantCulture,out n)&&n>0&&N(n)==s;}
    internal sealed class Pin{
        internal readonly uint Pid,Session;internal readonly ulong Birth;
        internal readonly string Sid,Image;internal readonly bool High;
        internal Pin(uint pid,ulong birth,uint session,string sid,string image,bool high){
            Check(pid>0&&birth>0&&session>0&&FixtureW3BParentConsent.Sid(sid)&&!String.IsNullOrEmpty(image));
            Pid=pid;Birth=birth;Session=session;Sid=sid;Image=image;High=high;
        }
    }
    internal static bool Same(Pin a,Pin b){
        return a!=null&&b!=null&&a.Pid==b.Pid&&a.Birth==b.Birth&&a.Session==b.Session&&a.Sid==b.Sid&&
            String.Equals(a.Image,b.Image,StringComparison.OrdinalIgnoreCase)&&a.High==b.High;
    }
    static void NoThread(){
        IntPtr token;
        if(OpenThreadToken(GetCurrentThread(),8,true,out token)){CloseHandle(token);Check(false);}
        Check(Marshal.GetLastWin32Error()==1008);
    }
    static uint Scalar(IntPtr token,uint kind){
        IntPtr p=Marshal.AllocHGlobal(4);
        try{uint used;Check(GetTokenInformation(token,kind,p,4,out used)&&used==4);return unchecked((uint)Marshal.ReadInt32(p));}
        finally{Marshal.FreeHGlobal(p);}
    }
    static uint Integrity(IntPtr token){
        uint length;Check(!GetTokenInformation(token,25,IntPtr.Zero,0,out length)&&
            Marshal.GetLastWin32Error()==122&&length>=IntPtr.Size+12&&length<=4096);
        IntPtr p=Marshal.AllocHGlobal((int)length);
        try{uint used;Check(GetTokenInformation(token,25,p,length,out used)&&used<=length);return FixtureElevatedTelemetry.ParseIntegrity(p,used);}
        finally{Marshal.FreeHGlobal(p);}
    }
    static ulong Birth(IntPtr h,uint pid,bool live){
        FT c=new FT(),e=new FT(),k=new FT(),u=new FT();
        Check(pid>0&&GetProcessId(h)==pid&&GetProcessTimes(h,out c,out e,out k,out u)&&
            c.Value>0&&WaitForSingleObject(h,0)==(live?WaitTimeout:0u));
        return c.Value;
    }
    internal static Pin Observe(IntPtr h,string image,bool high,string expectedSid){
        Check(IntPtr.Size==8);NoThread();uint pid=GetProcessId(h);ulong birth=Birth(h,pid,true);
        uint session;Check(ProcessIdToSessionId(pid,out session)&&session>0);
        uint length=4096;StringBuilder path=new StringBuilder((int)length);
        Check(QueryFullProcessImageNameW(h,0,path,ref length)&&length>0&&length<4096&&
            String.Equals(image,path.ToString(),StringComparison.OrdinalIgnoreCase));
        IntPtr token;Check(OpenProcessToken(h,8,out token));string sid;
        try{
            Check(Scalar(token,20)==(high?1u:0u)&&Scalar(token,18)==(high?2u:3u)&&
                Integrity(token)==(high?12288u:8192u)&&Scalar(token,12)==session);
            using(WindowsIdentity id=new WindowsIdentity(token)){
                Check(id.User!=null&&FixtureTokenGroups.HasEnabledAdministrator(token)==high);
                sid=id.User.Value;Check(Sid(sid)&&(expectedSid==null||sid==expectedSid));
            }
        }finally{Check(CloseHandle(token));}
        Check(Birth(h,pid,true)==birth);
        return new Pin(pid,birth,session,sid,image,high);
    }

    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct NativeParentProcessEntry {
        public uint Size,Usage,Pid;public UIntPtr Heap;public uint Module,Threads,ParentPid;public int Priority;public uint Flags;
        [MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)]public string Exe;
    }
    [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr CreateToolhelp32Snapshot(uint flags,uint pid);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]static extern bool Process32FirstW(IntPtr snapshot,ref NativeParentProcessEntry data);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]static extern bool Process32NextW(IntPtr snapshot,ref NativeParentProcessEntry data);
    internal sealed class NativeStartupParentConsent : IDisposable {
        readonly string run,manifest;readonly Pin self,shim;readonly IntPtr retainedShim;readonly Action requireV2Pins;
        IntPtr pipe=Invalid;string suffix;bool attempted,consented,offerAttempted,disposed;
        // Observe independent Toolhelp parent relation, retaining exact child
        // and shim handles before/after; never use a claimed parent PID alone.
        static void ParentOf(IntPtr childHandle,Pin child,IntPtr shimHandle,Pin shim){
            Check(Birth(childHandle,child.Pid,true)==child.Birth&&Birth(shimHandle,shim.Pid,true)==shim.Birth);
            IntPtr snapshot=CreateToolhelp32Snapshot(2,0);Check(snapshot!=IntPtr.Zero&&snapshot!=Invalid);
            try{var row=new NativeParentProcessEntry{Size=(uint)Marshal.SizeOf(typeof(NativeParentProcessEntry))};Check(Process32FirstW(snapshot,ref row));int count=0;bool found=false;
                do{Check(++count<=16384);if(row.Pid==child.Pid){Check(!found&&row.ParentPid==shim.Pid);found=true;}}while(Process32NextW(snapshot,ref row));
                Check(Marshal.GetLastWin32Error()==18&&found);
            }finally{Check(CloseHandle(snapshot));}
            Check(Birth(childHandle,child.Pid,true)==child.Birth&&Birth(shimHandle,shim.Pid,true)==shim.Birth);
        }
        NativeStartupParentConsent(string expectedRun,string expectedManifest,Pin parent,IntPtr shellResult,Pin independentShim,Action verifyManifestV2){
            Check(Run(expectedRun)&&Digest(expectedManifest)&&parent!=null&&independentShim!=null&&shellResult!=IntPtr.Zero&&shellResult!=Invalid&&verifyManifestV2!=null);
            Check(!parent.High&&independentShim.High&&parent.Pid!=independentShim.Pid&&parent.Session==independentShim.Session&&parent.Sid==independentShim.Sid&&parent.Birth<=independentShim.Birth&&
                String.Equals(independentShim.Image,Path.Combine(Path.GetDirectoryName(parent.Image),"startup-bootstrap.exe"),StringComparison.Ordinal));
            run=expectedRun;manifest=expectedManifest;self=parent;shim=independentShim;retainedShim=shellResult;requireV2Pins=verifyManifestV2;VerifyPins();
        }
        void VerifyPins(){Check(!disposed);requireV2Pins();
            Check(Same(self,Observe(GetCurrentProcess(),self.Image,false,self.Sid))&&Same(shim,Observe(retainedShim,shim.Image,true,self.Sid)));requireV2Pins();}
        void VerifyPeer(){VerifyPins();uint actual,mode;Check(GetNamedPipeHandleStateW(pipe,out mode,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,0)&&(mode&3)==3&&
            GetNamedPipeServerProcessId(pipe,out actual)&&actual==shim.Pid);VerifyPins();Check(GetNamedPipeServerProcessId(pipe,out actual)&&actual==shim.Pid);}
        string Read(Stopwatch clock){byte[] b=new byte[512];while(clock.ElapsedMilliseconds<15000){VerifyPeer();uint n;bool ok=ReadFile(pipe,b,(uint)b.Length,out n,IntPtr.Zero);
                if(ok){Check(n>0&&n<=512);for(int i=0;i<n;i++)Check(b[i]==10||(b[i]>=32&&b[i]<=126));VerifyPeer();Check(clock.ElapsedMilliseconds<15000);return Encoding.ASCII.GetString(b,0,(int)n);}
                Check(n==0&&Marshal.GetLastWin32Error()==232);Thread.Sleep(10);
            }Check(false);return null;}
        void Write(string frame,Stopwatch clock){VerifyPeer();byte[] b=Encoding.ASCII.GetBytes(frame);Check(b.Length>0&&b.Length<=512&&clock.ElapsedMilliseconds<15000);uint n;Check(WriteFile(pipe,b,(uint)b.Length,out n,IntPtr.Zero)&&n==b.Length);VerifyPeer();Check(clock.ElapsedMilliseconds<15000);}
        internal static string ParseChallenge(string frame,string run,string manifest,Pin shim,Pin parent){
            Check(Run(run)&&Digest(manifest)&&shim!=null&&parent!=null&&shim.High&&!parent.High&&shim.Pid!=parent.Pid&&shim.Session==parent.Session&&shim.Sid==parent.Sid);
            string expected="W3B-STARTUP-CHALLENGE "+run+" "+manifest+" "+N(shim.Pid)+" "+N(shim.Birth)+" "+N(parent.Pid)+" "+N(parent.Birth)+" ";
            Check(frame!=null&&frame.Length==expected.Length+65&&frame.StartsWith(expected,StringComparison.Ordinal)&&frame[frame.Length-1]=='\n');
            string nonce=frame.Substring(expected.Length,64);Check(Digest(nonce)&&nonce!=new string('0',64));return frame.Substring("W3B-STARTUP-CHALLENGE".Length,frame.Length-"W3B-STARTUP-CHALLENGE".Length-1);
        }
        void Exchange(){Check(!attempted&&!consented);attempted=true;Stopwatch clock=Stopwatch.StartNew();string name=@"\\.\pipe\aios-w3b-startup-"+run;
            while(clock.ElapsedMilliseconds<15000){VerifyPins();pipe=OpenPipe(name,ClientAccess,0,IntPtr.Zero,3,0x00110000,IntPtr.Zero);
                if(pipe!=Invalid&&pipe!=IntPtr.Zero)break;int error=Marshal.GetLastWin32Error();Check(error==2||error==231);Thread.Sleep(10);}
            Check(pipe!=Invalid&&pipe!=IntPtr.Zero);uint mode=3;Check(SetNamedPipeHandleState(pipe,ref mode,IntPtr.Zero,IntPtr.Zero));VerifyPeer();
            suffix=ParseChallenge(Read(clock),run,manifest,shim,self);
            Write("W3B-STARTUP-CONSENT"+suffix+"\n",clock);consented=true;
            // No authority from consent; keep pipe live until owner validates
            // shim HOLD exit or authenticated, durable child offer.
        }
        internal static NativeStartupParentConsent Open(string run,string manifest,Pin parent,IntPtr shellResult,Pin independentlyObservedShim,Action requireManifestV2){
            var exchange=new NativeStartupParentConsent(run,manifest,parent,shellResult,independentlyObservedShim,requireManifestV2);
            try{exchange.Exchange();return exchange;}catch{exchange.Dispose();throw;}
        }
        internal sealed class ChildPin : IDisposable {
            internal readonly Pin Identity;internal readonly string DurableHash;internal IntPtr Handle;
            internal ChildPin(Pin id,string hash,IntPtr handle){Identity=id;DurableHash=hash;Handle=handle;}
            public void Dispose(){if(Handle!=IntPtr.Zero){IntPtr h=Handle;Handle=IntPtr.Zero;Check(CloseHandle(h));}}
        }
        // Future path ONLY after native owner actually creates a suspended
        // child in its Job and flushes/pins the protected ownership journal.
        // Caller verifies the exact journal receipt and independently obtains
        // authoritative lifecycle evidence; never a mere pipe-claimed hash.
        internal static string ParseChildOffer(string text,string suffix,out ulong pid,out ulong birth){
            pid=0;birth=0;string prefix="W3B-STARTUP-CHILD"+suffix+" ";
            Check(text!=null&&suffix!=null&&suffix.Length>0&&text.Length>prefix.Length&&text.StartsWith(prefix,StringComparison.Ordinal)&&text.EndsWith("\n",StringComparison.Ordinal));
            string[] fields=text.Substring(prefix.Length,text.Length-prefix.Length-1).Split(' ');
            Check(fields.Length==3&&Number(fields[0],out pid)&&pid<=UInt32.MaxValue&&Number(fields[1],out birth)&&Digest(fields[2])&&fields[2]!=new string('0',64));return fields[2];
        }
        internal ChildPin ReceiveOwnedChild(Action<Pin,string> verifyDurablePin){
            Check(consented&&!offerAttempted&&verifyDurablePin!=null);offerAttempted=true;Stopwatch clock=Stopwatch.StartNew();ulong pid,birth;string hash=ParseChildOffer(Read(clock),suffix,out pid,out birth);
            IntPtr child=OpenProcess(QuerySync,false,(uint)pid);Check(child!=IntPtr.Zero);bool retained=false;
            try{Pin observed=Observe(child,self.Image,true,self.Sid);Check(observed.Pid==(uint)pid&&observed.Birth==birth&&observed.Session==self.Session&&observed.Pid!=self.Pid&&observed.Pid!=shim.Pid&&observed.Birth>=shim.Birth);
                ParentOf(child,observed,retainedShim,shim);verifyDurablePin(observed,hash);VerifyPeer();Check(Same(observed,Observe(child,self.Image,true,self.Sid)));
                Write("W3B-STARTUP-CHILD-ACK"+suffix+" "+N(pid)+" "+N(birth)+" "+hash+"\n",clock);
                ParentOf(child,observed,retainedShim,shim);verifyDurablePin(observed,hash);VerifyPeer();retained=true;return new ChildPin(observed,hash,child);
            }finally{if(!retained)Check(CloseHandle(child));}
        }
        public void Dispose(){if(disposed)return;disposed=true;if(pipe!=Invalid&&pipe!=IntPtr.Zero){IntPtr h=pipe;pipe=Invalid;Check(CloseHandle(h));}}
    }
}
