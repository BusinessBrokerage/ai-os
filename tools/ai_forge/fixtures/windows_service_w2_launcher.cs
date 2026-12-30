// Fixed W2-only dual-role telemetry candidate. Never deploy or launch elevated
// from a mutable checkout. Separate protected staging and human approval required.
// No service/account/staging operations, command input, model or dispatch code.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

internal static class FixtureW2Launcher {
    const uint QuerySync=0x101000, ClientAccess=0x00100183;
    const uint WaitTimeout=258;
    const int ConnectMs=15000, FrameMs=5000, ExitMs=45000;
    static readonly IntPtr Invalid=new IntPtr(-1);
    [StructLayout(LayoutKind.Sequential)] struct FT{
        public uint low,high;public ulong Value{get{return((ulong)high<<32)|low;}}
    }
    [StructLayout(LayoutKind.Sequential)] struct SA{public int length;public IntPtr descriptor;public int inherit;}
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct SEI{
        public int size;public uint mask;public IntPtr window;
        [MarshalAs(UnmanagedType.LPWStr)]public string verb;
        [MarshalAs(UnmanagedType.LPWStr)]public string file;
        [MarshalAs(UnmanagedType.LPWStr)]public string parameters;
        [MarshalAs(UnmanagedType.LPWStr)]public string directory;
        public int show;public IntPtr instance,idList;
        [MarshalAs(UnmanagedType.LPWStr)]public string cls;
        public IntPtr key;public uint hotKey;public IntPtr iconOrMonitor,process;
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
    [DllImport("shell32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]static extern bool ShellExecuteExW(ref SEI info);
    [DllImport("kernel32.dll")]static extern IntPtr LocalFree(IntPtr p);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string s,uint revision,out IntPtr descriptor,IntPtr size);
    [DllImport("advapi32.dll")]static extern uint GetSecurityInfo(IntPtr handle,uint type,uint flags,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl,out IntPtr descriptor);
    [DllImport("advapi32.dll")]static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern IntPtr CreateNamedPipeW(string name,uint open,uint mode,uint max,uint os,uint ins,uint timeout,ref SA attrs);
    [DllImport("kernel32.dll",EntryPoint="CreateFileW",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern IntPtr OpenPipe(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool ConnectNamedPipe(IntPtr pipe,IntPtr overlap);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetNamedPipeClientProcessId(IntPtr pipe,out uint pid);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetNamedPipeServerProcessId(IntPtr pipe,out uint pid);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool SetNamedPipeHandleState(IntPtr pipe,ref uint mode,IntPtr max,IntPtr timeout);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool GetNamedPipeHandleStateW(IntPtr pipe,out uint mode,IntPtr instances,IntPtr max,IntPtr timeout,IntPtr user,uint size);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool ReadFile(IntPtr h,byte[] buf,uint size,out uint read,IntPtr overlap);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool WriteFile(IntPtr h,byte[] buf,uint size,out uint written,IntPtr overlap);

    static void Check(bool ok){if(!ok)throw new InvalidOperationException("W2 HOLD");}
    static bool Run(string s){return s!=null&&Regex.IsMatch(s,@"\A[0-9a-f]{32}\z")&&s!=new string('0',32);}
    static bool Digest(string s){return s!=null&&Regex.IsMatch(s,@"\A[0-9a-f]{64}\z");}
    static string N(ulong n){return n.ToString(CultureInfo.InvariantCulture);}
    static bool Sid(string s){
        if(s==null||s.Length>80||!Regex.IsMatch(s,@"\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z"))return false;
        try{return new SecurityIdentifier(s).Value==s;}catch(ArgumentException){return false;}
    }
    static bool Number(string s,out ulong n){return UInt64.TryParse(s,NumberStyles.None,CultureInfo.InvariantCulture,out n)&&n>0&&N(n)==s;}
    internal static bool ValidArgs(string[] a){
        if(a==null)return false;
        if(a.Length==2&&a[0]=="w2-parent")return Digest(a[1]);
        ulong pid,birth;
        return a.Length==6&&a[0]=="w2-child"&&Run(a[1])&&Digest(a[2])&&
            Number(a[3],out pid)&&pid<=UInt32.MaxValue&&Number(a[4],out birth)&&Sid(a[5]);
    }
    internal sealed class Pin{
        internal readonly uint Pid,Session;internal readonly ulong Birth;
        internal readonly string Sid,Image;internal readonly bool High;
        internal Pin(uint pid,ulong birth,uint session,string sid,string image,bool high){
            Check(pid>0&&birth>0&&session>0&&FixtureW2Launcher.Sid(sid)&&!String.IsNullOrEmpty(image));
            Pid=pid;Birth=birth;Session=session;Sid=sid;Image=image;High=high;
        }
    }
    internal static bool Same(Pin a,Pin b){
        return a!=null&&b!=null&&a.Pid==b.Pid&&a.Birth==b.Birth&&a.Session==b.Session&&a.Sid==b.Sid&&
            String.Equals(a.Image,b.Image,StringComparison.OrdinalIgnoreCase)&&a.High==b.High;
    }
    internal static bool Pair(Pin parent,Pin child){
        return parent!=null&&child!=null&&!parent.High&&child.High&&parent.Pid!=child.Pid&&
            parent.Session==child.Session&&parent.Sid==child.Sid&&
            String.Equals(parent.Image,child.Image,StringComparison.OrdinalIgnoreCase);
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
    static Pin Observe(IntPtr h,string image,bool high,string expectedSid){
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

    // Only the three exact frames are admissible, in role-specific order.
    internal sealed class Handshake{
        readonly string run,digest;readonly bool high;int step;
        internal Handshake(string r,string d,bool h){Check(Run(r)&&Digest(d));run=r;digest=d;high=h;}
        internal byte[] Frame(int index){Check(index>=0&&index<=2);return Encoding.ASCII.GetBytes((index==0?"READY ":index==1?"GO ":"ACK ")+run+" "+digest+"\n");}
        internal void Accept(bool sending,byte[] bytes){
            Check(step<3&&sending==(high?(step!=1):(step==1)));
            byte[] expected=Frame(step);
            Check(bytes!=null&&bytes.Length==expected.Length);
            for(int i=0;i<bytes.Length;i++)Check(bytes[i]==expected[i]);
            step++;
        }
        internal bool Complete{get{return step==3;}}
    }

    static void RequirePipeAcl(IntPtr h,string sid){
        IntPtr sd;Check(GetSecurityInfo(h,6,5,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,out sd)==0&&sd!=IntPtr.Zero);
        try{
            uint length=GetSecurityDescriptorLength(sd);Check(length>=20&&length<=8192);
            byte[] data=new byte[(int)length];Marshal.Copy(sd,data,0,data.Length);
            RawSecurityDescriptor raw=new RawSecurityDescriptor(data,0);
            Check(raw.Owner!=null&&raw.Owner.Value=="S-1-5-32-544"&&
                (raw.ControlFlags&ControlFlags.DiscretionaryAclProtected)!=0&&raw.DiscretionaryAcl!=null&&raw.DiscretionaryAcl.Count==3);
            Dictionary<string,int> seen=new Dictionary<string,int>();
            foreach(GenericAce generic in raw.DiscretionaryAcl){
                CommonAce ace=generic as CommonAce;
                Check(ace!=null&&!ace.IsCallback&&ace.AceType==AceType.AccessAllowed&&ace.AceFlags==AceFlags.None&&
                    ace.SecurityIdentifier!=null&&!seen.ContainsKey(ace.SecurityIdentifier.Value));
                seen.Add(ace.SecurityIdentifier.Value,ace.AccessMask);
            }
            Check(seen.ContainsKey("S-1-5-32-544")&&seen["S-1-5-32-544"]==0x1f01ff&&
                seen.ContainsKey("S-1-5-18")&&seen["S-1-5-18"]==0x1f01ff&&seen.ContainsKey(sid)&&seen[sid]==ClientAccess);
        }finally{LocalFree(sd);}
    }
    static void Verify(IntPtr peerHandle,Pin self,Pin peer){
        Check(Same(self,Observe(GetCurrentProcess(),self.Image,self.High,self.Sid))&&
            Same(peer,Observe(peerHandle,peer.Image,peer.High,self.Sid))&&
            (self.High?Pair(peer,self):Pair(self,peer)));
    }
    static void VerifyPipe(IntPtr pipe,IntPtr peerHandle,Pin self,Pin peer){
        uint actual,mode;
        Check(GetNamedPipeHandleStateW(pipe,out mode,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,0)&&(mode&3)==3);
        Check((self.High?GetNamedPipeClientProcessId(pipe,out actual):GetNamedPipeServerProcessId(pipe,out actual))&&actual==peer.Pid);
        Verify(peerHandle,self,peer);
        Check((self.High?GetNamedPipeClientProcessId(pipe,out actual):GetNamedPipeServerProcessId(pipe,out actual))&&actual==peer.Pid);
    }
    static IntPtr OpenHandshake(FixtureW2Manifest m,IntPtr peerHandle,Pin self,Pin peer){
        string name=@"\\.\pipe\aios-w2-"+m.Run;IntPtr pipe=Invalid;
        Stopwatch clock=Stopwatch.StartNew();
        try{
            if(self.High){
                IntPtr sd;Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    "O:BAD:P(A;;0x1f01ff;;;SY)(A;;0x1f01ff;;;BA)(A;;0x00100183;;;"+peer.Sid+")",1,out sd,IntPtr.Zero));
                try{SA attrs=new SA{length=Marshal.SizeOf(typeof(SA)),descriptor=sd,inherit=0};
                    pipe=CreateNamedPipeW(name,0x00080003,15,1,4096,4096,0,ref attrs);Check(pipe!=Invalid&&pipe!=IntPtr.Zero);}
                finally{LocalFree(sd);}
                RequirePipeAcl(pipe,peer.Sid);
                bool connected=false;
                while(clock.ElapsedMilliseconds<ConnectMs){
                    Verify(peerHandle,self,peer);Check(clock.ElapsedMilliseconds<ConnectMs);
                    if(ConnectNamedPipe(pipe,IntPtr.Zero)){connected=true;break;}
                    int e=Marshal.GetLastWin32Error();if(e==535){connected=true;break;}Check(e==536);Thread.Sleep(10);
                }
                Check(connected);
            }else{
                while(clock.ElapsedMilliseconds<ConnectMs){
                    Verify(peerHandle,self,peer);Check(clock.ElapsedMilliseconds<ConnectMs);
                    pipe=OpenPipe(name,ClientAccess,0,IntPtr.Zero,3,0x00110000,IntPtr.Zero);
                    if(pipe!=Invalid&&pipe!=IntPtr.Zero)break;
                    int e=Marshal.GetLastWin32Error();Check(e==2||e==231);Thread.Sleep(10);
                }
                Check(pipe!=Invalid&&pipe!=IntPtr.Zero);
                uint mode=3;Check(SetNamedPipeHandleState(pipe,ref mode,IntPtr.Zero,IntPtr.Zero));
            }
            VerifyPipe(pipe,peerHandle,self,peer);Check(clock.ElapsedMilliseconds<ConnectMs);return pipe;
        }catch{if(pipe!=IntPtr.Zero&&pipe!=Invalid)CloseHandle(pipe);throw;}
    }
    static void Write(IntPtr pipe,IntPtr peerHandle,Pin self,Pin peer,byte[] bytes){
        Stopwatch clock=Stopwatch.StartNew();VerifyPipe(pipe,peerHandle,self,peer);
        while(clock.ElapsedMilliseconds<FrameMs){
            uint n;bool ok=WriteFile(pipe,bytes,(uint)bytes.Length,out n,IntPtr.Zero);
            if(ok&&n==bytes.Length){VerifyPipe(pipe,peerHandle,self,peer);Check(clock.ElapsedMilliseconds<FrameMs);return;}
            Check(n==0&&(ok||Marshal.GetLastWin32Error()==232));Thread.Sleep(10);
        }
        Check(false);
    }
    static byte[] Read(IntPtr pipe,IntPtr peerHandle,Pin self,Pin peer){
        Stopwatch clock=Stopwatch.StartNew();VerifyPipe(pipe,peerHandle,self,peer);byte[] b=new byte[256];
        while(clock.ElapsedMilliseconds<FrameMs){
            uint n;bool ok=ReadFile(pipe,b,(uint)b.Length,out n,IntPtr.Zero);
            if(ok&&n>0){VerifyPipe(pipe,peerHandle,self,peer);Check(clock.ElapsedMilliseconds<FrameMs);byte[] result=new byte[(int)n];Array.Copy(b,result,result.Length);return result;}
            Check(n==0&&!ok&&Marshal.GetLastWin32Error()==232);Thread.Sleep(10);
        }
        Check(false);return null;
    }
    static IntPtr Exchange(FixtureW2Manifest m,IntPtr peerHandle,Pin self,Pin peer){
        Stopwatch clock=Stopwatch.StartNew();IntPtr pipe=OpenHandshake(m,peerHandle,self,peer);
        try{
            Handshake flow=new Handshake(m.Run,m.ManifestSha256,self.High);
            if(self.High){
                byte[] ready=flow.Frame(0);Write(pipe,peerHandle,self,peer,ready);flow.Accept(true,ready);
                flow.Accept(false,Read(pipe,peerHandle,self,peer));
                byte[] ack=flow.Frame(2);Write(pipe,peerHandle,self,peer,ack);flow.Accept(true,ack);
            }else{
                flow.Accept(false,Read(pipe,peerHandle,self,peer));
                byte[] go=flow.Frame(1);Write(pipe,peerHandle,self,peer,go);flow.Accept(true,go);
                flow.Accept(false,Read(pipe,peerHandle,self,peer));
            }
            Check(flow.Complete);Verify(peerHandle,self,peer);Check(clock.ElapsedMilliseconds<ConnectMs+3*FrameMs);return pipe;
        }catch{CloseHandle(pipe);throw;}
    }
    enum Phase{manifest=10,identity=11,consent=12,child_pin=13,handshake=14,observation=15,exit=16}
    static Phase phase=Phase.manifest;
    static string childExit="not_observed";
    internal static string ExitDiagnostic(bool signaled,bool identityVerified,uint code){
        if(!signaled)return "unconfirmed";
        if(!identityVerified)return "exited_identity_unverified";
        return code==0?"zero":code>=10&&code<=16&&Enum.IsDefined(typeof(Phase),(int)code)?
            ((Phase)code).ToString():"other_nonzero";
    }
    static bool ObserveExit(IntPtr child,Pin peer){
        childExit="unconfirmed";
        if(WaitForSingleObject(child,ExitMs)!=0)return false;
        childExit="exited_identity_unverified";
        if(peer==null||Birth(child,peer.Pid,false)!=peer.Birth)return false;
        uint code;Check(GetExitCodeProcess(child,out code));
        childExit=ExitDiagnostic(true,true,code);
        return code==0;
    }
    static int Parent(string digest){
        using(FixtureW2Manifest m=FixtureW2Manifest.Open(digest)){
            phase=Phase.identity;Pin self=Observe(GetCurrentProcess(),m.Image,false,null);
            Check(Environment.GetEnvironmentVariable("AIOS_GOVERNOR_W2_TELEMETRY")==m.Run);
            ServiceHostGuard.RequireFreshSetup(); // normal preflight before UAC, still no authority
            phase=Phase.consent;
            SEI args=new SEI{size=Marshal.SizeOf(typeof(SEI)),mask=0x40|0x100,verb="runas",file=m.Image,
                directory=Path.GetDirectoryName(m.Image),parameters="w2-child "+m.Run+" "+m.ManifestSha256+" "+N(self.Pid)+" "+N(self.Birth)+" "+self.Sid,show=0};
            IntPtr child=IntPtr.Zero,pipe=IntPtr.Zero;Pin peer=null;bool exitAttempted=false;
            try{
                bool ok=ShellExecuteExW(ref args);child=args.process;Check(ok&&child!=IntPtr.Zero);
                phase=Phase.child_pin;Pin observed=Observe(child,m.Image,true,self.Sid);Check(Pair(self,observed));peer=observed;
                phase=Phase.handshake;pipe=Exchange(m,child,self,peer);
                phase=Phase.exit;exitAttempted=true;Check(ObserveExit(child,peer));
                return 0;
            }finally{
                // Close channel before any failure-path wait to release the peer.
                // One retained-handle wait only; no forced termination or retry.
                try{if(pipe!=IntPtr.Zero)Check(CloseHandle(pipe));}
                finally{if(child!=IntPtr.Zero){
                    try{if(!exitAttempted){
                        try{ObserveExit(child,peer);}catch(Exception){childExit="unconfirmed";}
                    }}finally{Check(CloseHandle(child));}
                }}
            }
        }
    }
    static int Child(string[] args){
        using(FixtureW2Manifest m=FixtureW2Manifest.Open(args[2])){
            Check(m.Run==args[1]);phase=Phase.identity;
            Pin self=Observe(GetCurrentProcess(),m.Image,true,args[5]);
            uint pid=UInt32.Parse(args[3],CultureInfo.InvariantCulture);
            ulong birth=UInt64.Parse(args[4],CultureInfo.InvariantCulture);
            IntPtr parent=OpenProcess(QuerySync,false,pid),pipe=IntPtr.Zero;Check(parent!=IntPtr.Zero);
            try{
                Pin peer=Observe(parent,m.Image,false,self.Sid);
                Check(peer.Pid==pid&&peer.Birth==birth&&Pair(peer,self));
                phase=Phase.handshake;pipe=Exchange(m,parent,self,peer);
                phase=Phase.observation;Verify(parent,self,peer);
                FixtureElevatedTelemetry.Observe(peer.Sid);
                Verify(parent,self,peer);
                return 0;
            }finally{try{if(pipe!=IntPtr.Zero)Check(CloseHandle(pipe));}finally{Check(CloseHandle(parent));}}
        }
    }
    public static int Main(string[] args){
        if(!ValidArgs(args))return 2;
        try{
            int result=args[0]=="w2-parent"?Parent(args[1]):Child(args);
            if(args[0]=="w2-parent")Console.WriteLine("W2_CONTROL_PASS dispatch=false inventory=false numerical_evidence=false");
            return result;
        }catch(Exception){Console.Error.WriteLine("W2 HOLD phase="+phase+(childExit=="not_observed"?"":" child_exit="+childExit));return args[0]=="w2-child"?(int)phase:1;}
    }
}
