// Source-only independent elevated-controller observer; no Main, launch,
// process termination, account/SCM mutation, UAC, or authority. Controller
// supplies independently pinned normal-parent identity from authenticated bridge,
// candidate child pin, and independently reviewed staged binary hash.
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

internal sealed class ObservedPositiveChild : IDisposable {
    const uint QuerySync=0x101000;
    [StructLayout(LayoutKind.Sequential)]struct FT {public uint lo,hi;public ulong Value{get{return((ulong)hi<<32)|lo;}}}
    [StructLayout(LayoutKind.Sequential)]struct FI {public uint attrs;public FT created,accessed,written;public uint volume,high,low,links,indexHigh,indexLow;}
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]struct ProcessEntry {
        public uint size,usage,pid;public UIntPtr heap;public uint module,threads,parentPid;public int priority;public uint flags;
        [MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)]public string executable;
    }
    [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr OpenProcess(uint a,bool inherit,uint pid);
    [DllImport("kernel32.dll",SetLastError=true)]static extern uint GetProcessId(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetProcessTimes(IntPtr h,out FT c,out FT e,out FT k,out FT u);
    [DllImport("kernel32.dll",SetLastError=true)]static extern uint WaitForSingleObject(IntPtr h,uint ms);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetExitCodeProcess(IntPtr h,out uint code);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr GetCurrentThread();
    [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr CreateToolhelp32Snapshot(uint flags,uint pid);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool Process32FirstW(IntPtr snapshot,ref ProcessEntry entry);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool Process32NextW(IntPtr snapshot,ref ProcessEntry entry);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool QueryFullProcessImageNameW(IntPtr h,uint flags,StringBuilder name,ref uint size);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetFileInformationByHandle(SafeFileHandle h,out FI info);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenProcessToken(IntPtr h,uint access,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenThreadToken(IntPtr h,uint access,bool self,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool GetTokenInformation(IntPtr token,uint kind,IntPtr data,uint size,out uint needed);
    readonly uint parentPid,pid;readonly ulong parentBirth,birth;readonly string sid,image;
    readonly FileStream imageLease;IntPtr parent,child;
    bool disposed,ack,exitVerified,abortExitVerified;int phases;
    static void Check(bool condition,string error){if(!condition)throw new InvalidOperationException(error);}
    static void Native(bool condition){if(!condition)throw new Win32Exception(Marshal.GetLastWin32Error());}
    static string UserSid(string candidate){
        Check(candidate!=null&&candidate.Length<=80&&Regex.IsMatch(candidate,@"\AS-1-5-21-(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*)){3}\z")&&new SecurityIdentifier(candidate).Value==candidate,"invalid standard user SID");
        return candidate;
    }
    static string ExactImage(string run){
        string basePath=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        Check(Regex.IsMatch(basePath,@"\A[A-Za-z]:\\")&&new DriveInfo(Path.GetPathRoot(basePath)).DriveType==DriveType.Fixed,"fixed local ProgramData required");
        string root=Path.Combine(basePath,"AIOSGovernorFixture-"+run),image=Path.Combine(root,"fixture.exe");
        Check(Path.GetFullPath(image)==image,"canonical fixture image required");
        for(DirectoryInfo dir=new DirectoryInfo(root);dir!=null;dir=dir.Parent){
            using(SafeFileHandle h=CreateFileW(dir.FullName,0x80,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){
                Native(!h.IsInvalid);FI d;Native(GetFileInformationByHandle(h,out d));Check((d.attrs&0x410)==0x10,"non-reparse image ancestor required");
            }
        }
        return image;
    }
    static FileStream LockImage(string path,string expected){
        SafeFileHandle h=CreateFileW(path,0x80000000,1,IntPtr.Zero,3,0x00200080,IntPtr.Zero);
        if(h.IsInvalid){int err=Marshal.GetLastWin32Error();h.Dispose();throw new Win32Exception(err);}
        try{
            FI f;Native(GetFileInformationByHandle(h,out f));Check((f.attrs&0x410)==0&&f.links==1&&f.high==0&&f.low>0&&f.low<=4194304,"direct bounded single-link image required");
            FileStream stream=new FileStream(h,FileAccess.Read);
            try{using(SHA256 sha=SHA256.Create())Check(BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","").ToLowerInvariant()==expected,"staged image hash mismatch");stream.Position=0;return stream;}
            catch{stream.Dispose();throw;}
        }catch{h.Dispose();throw;}
    }
    static void NoThreadToken(){
        IntPtr token;if(OpenThreadToken(GetCurrentThread(),8,true,out token)){CloseHandle(token);throw new InvalidOperationException("controller observer impersonating");}
        Check(Marshal.GetLastWin32Error()==1008,"controller thread token absence uncertain");
    }
    static ulong Birth(IntPtr process,uint expected,bool live){
        FT c=new FT(),e=new FT(),k=new FT(),u=new FT();
        Check(GetProcessId(process)==expected&&GetProcessTimes(process,out c,out e,out k,out u)&&c.Value!=0&&WaitForSingleObject(process,0)==(live?258u:0u),"process creation/lifetime unavailable");
        return c.Value;
    }
    static uint TokenUInt(IntPtr token,uint kind){
        IntPtr data=Marshal.AllocHGlobal(4);
        try{uint size;Native(GetTokenInformation(token,kind,data,4,out size));Check(size==4,"token scalar size invalid");return unchecked((uint)Marshal.ReadInt32(data));}
        finally{Marshal.FreeHGlobal(data);}
    }
    static uint IntegrityRid(IntPtr token){
        uint size;bool result=GetTokenInformation(token,25,IntPtr.Zero,0,out size);
        Check(!result&&Marshal.GetLastWin32Error()==122&&size>=IntPtr.Size+8&&size<=4096,"token integrity size invalid");
        IntPtr data=Marshal.AllocHGlobal((int)size);
        try{
            uint used;Native(GetTokenInformation(token,25,data,size,out used));
            Check(used<=size&&used>=IntPtr.Size+8,"token integrity length invalid");
            IntPtr p=Marshal.ReadIntPtr(data);long off=p.ToInt64()-data.ToInt64();
            Check(off>=IntPtr.Size+4&&off<=used-12,"integrity SID pointer invalid");
            Check(Marshal.ReadByte(p,0)==1&&Marshal.ReadByte(p,1)==1,"integrity SID structure invalid");
            for(int i=2;i<7;i++)Check(Marshal.ReadByte(p,i)==0,"integrity SID authority invalid");
            Check(Marshal.ReadByte(p,7)==16,"integrity SID authority invalid");return unchecked((uint)Marshal.ReadInt32(p,8));
        }finally{Marshal.FreeHGlobal(data);}
    }
    static void VerifyStandard(IntPtr h,string sid){
        IntPtr token;Native(OpenProcessToken(h,8,out token));
        try{
            Check(TokenUInt(token,20)==0&&IntegrityRid(token)==8192,"non-elevated medium primary token required");
            using(WindowsIdentity id=new WindowsIdentity(token)){
                Check(id.User!=null&&id.User.Value==sid&&!new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator),"standard user token mismatch");
            }
        }finally{CloseHandle(token);}
    }
    void VerifyParentSnapshot(){
        // Kernel snapshot parent PID is a supplementary observation, not an
        // authority or a substitute for retained parent and child identities.
        IntPtr snapshot=CreateToolhelp32Snapshot(2,0);Native(snapshot!=IntPtr.Zero&&snapshot!=new IntPtr(-1));
        try{
            ProcessEntry entry=new ProcessEntry();entry.size=(uint)Marshal.SizeOf(typeof(ProcessEntry));Native(Process32FirstW(snapshot,ref entry));
            int seen=0,total=0;
            while(true){
                Check(++total<=65536&&!String.IsNullOrEmpty(entry.executable),"incomplete process snapshot");
                if(entry.pid==pid){
                    Check(++seen==1&&entry.parentPid==parentPid&&String.Equals(entry.executable,"fixture.exe",StringComparison.OrdinalIgnoreCase),"positive parent/image observation mismatch");
                }
                entry.size=(uint)Marshal.SizeOf(typeof(ProcessEntry));
                if(!Process32NextW(snapshot,ref entry)){Check(Marshal.GetLastWin32Error()==18,"process snapshot enumeration incomplete");break;}
            }
            Check(seen==1,"positive child absent from process snapshot");
        }finally{CloseHandle(snapshot);}
    }
    ObservedPositiveChild(string run,uint expectedParentPid,ulong expectedParentBirth,string expectedClientSid,uint candidatePid,ulong candidateBirth,string binaryHash){
        Check(run!=null&&Regex.IsMatch(run,@"\A[0-9a-f]{32}\z")&&binaryHash!=null&&Regex.IsMatch(binaryHash,@"\A[0-9a-f]{64}\z"),"exact run and binary hash required");
        Check(expectedParentPid!=0&&candidatePid!=0&&expectedParentPid!=candidatePid&&expectedParentBirth!=0&&candidateBirth>=expectedParentBirth,"invalid independent parent/child pins");
        parentPid=expectedParentPid;parentBirth=expectedParentBirth;pid=candidatePid;birth=candidateBirth;sid=UserSid(expectedClientSid);
        NoThreadToken();image=ExactImage(run);imageLease=LockImage(image,binaryHash);
        try{
            parent=OpenProcess(QuerySync,false,parentPid);Native(parent!=IntPtr.Zero);
            try{
                child=OpenProcess(QuerySync,false,pid);Native(child!=IntPtr.Zero);
                try{VerifyLive();}
                catch{CloseHandle(child);child=IntPtr.Zero;throw;}
            }catch{CloseHandle(parent);parent=IntPtr.Zero;throw;}
        }catch{imageLease.Dispose();throw;}
    }
    public static ObservedPositiveChild OpenPinned(string run,uint expectedParentPid,ulong expectedParentBirth,string expectedClientSid,uint candidatePid,ulong candidateBirth,string reviewedBinarySHA256){
        return new ObservedPositiveChild(run,expectedParentPid,expectedParentBirth,expectedClientSid,candidatePid,candidateBirth,reviewedBinarySHA256);
    }
    public void VerifyLive(){
        Check(!disposed&&!exitVerified&&child!=IntPtr.Zero&&parent!=IntPtr.Zero,"positive observation unavailable");
        NoThreadToken();
        Check(Birth(parent,parentPid,true)==parentBirth&&Birth(child,pid,true)==birth,"positive parent/child identity changed");
        VerifyStandard(parent,sid);VerifyStandard(child,sid);
        uint n=4096;StringBuilder path=new StringBuilder((int)n);Native(QueryFullProcessImageNameW(child,0,path,ref n));
        Check(n>0&&n<4096&&String.Equals(path.ToString(),image,StringComparison.OrdinalIgnoreCase),"positive child image mismatch");
        VerifyParentSnapshot();
        Check(Birth(parent,parentPid,true)==parentBirth&&Birth(child,pid,true)==birth,"positive parent/child identity changed");
    }
    public void MarkVerifiedPhase(string phase){
        // Caller separately validates exact HOLD receipt and GO event evidence.
        Check(!ack&&((phases==0&&phase=="before")||(phases==1&&phase=="after")),"positive phase ordering invalid");
        VerifyLive();phases++;
    }
    public void BeforeControllerAck(){
        Check(!ack&&phases==2,"positive phases incomplete or ACK already prepared");VerifyLive();ack=true;
    }
    public void VerifyExitAfterAck(){
        // Caller signals actual exact ACK event after BeforeControllerAck.
        Check(!disposed&&ack&&!exitVerified,"positive ACK/exit state invalid");
        NoThreadToken();
        Check(WaitForSingleObject(child,5000)==0&&Birth(child,pid,false)==birth,"positive child exit not verified");
        uint code;Native(GetExitCodeProcess(child,out code));Check(code==0,"positive child exit not successful");
        Check(Birth(parent,parentPid,true)==parentBirth,"normal parent identity changed after positive exit");
        VerifyStandard(parent,sid);Check(Birth(parent,parentPid,true)==parentBirth,"normal parent identity changed");
        exitVerified=true;
    }
    public bool ExitVerified {get{return exitVerified;}}
    public bool AbortExitVerified {get{return abortExitVerified;}}
    public uint VerifyAbortExitAfterClosingBridge(FixtureElevationBridge bridge){
        // Closing the owned controller transport lets the normal parent fail
        // its pending fixed read and close its own kill-on-close Job. Never
        // terminate a process or assume the parent Job action succeeded.
        Check(!disposed&&!abortExitVerified&&child!=IntPtr.Zero&&parent!=IntPtr.Zero&&bridge!=null,"positive abort observation unavailable");
        NoThreadToken();bridge.Dispose();
        Check(WaitForSingleObject(child,15000)==0&&Birth(child,pid,false)==birth,"positive abort exit not independently verified");
        uint code;Native(GetExitCodeProcess(child,out code));
        Check(Birth(child,pid,false)==birth,"positive abort identity changed");
        // Any actual exit code is an abort observation only, never a successful
        // exchange or proof of job cleanup. Retained handle excludes PID reuse.
        abortExitVerified=true;return code;
    }
    public void Dispose(){
        if(disposed)return;disposed=true;
        if(child!=IntPtr.Zero){CloseHandle(child);child=IntPtr.Zero;}
        if(parent!=IntPtr.Zero){CloseHandle(parent);parent=IntPtr.Zero;}
        imageLease.Dispose(); // Handle-only, never stops or kills any process.
    }
}
