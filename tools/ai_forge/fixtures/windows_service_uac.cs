// Source-only helper for one independently reviewed disposable fixture.
// No Main, SCM, account, model, arbitrary process or command execution.
// Caller owns approval and cleanup; this helper does not authorize dispatch.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

internal sealed class FixtureUacLaunch : IDisposable {
    const uint QuerySync=0x101000;
    [StructLayout(LayoutKind.Sequential)] struct FT {public uint low,high;public ulong Value{get{return((ulong)high<<32)|low;}}}
    [StructLayout(LayoutKind.Sequential)] struct FI{public uint attrs;public FT create,access,write;public uint volume,high,low,links,indexHigh,indexLow;}
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct SEI {
        public int size;public uint mask;public IntPtr window;
        [MarshalAs(UnmanagedType.LPWStr)]public string verb;
        [MarshalAs(UnmanagedType.LPWStr)]public string file;
        [MarshalAs(UnmanagedType.LPWStr)]public string parameters;
        [MarshalAs(UnmanagedType.LPWStr)]public string directory;
        public int show;public IntPtr instance,idList;
        [MarshalAs(UnmanagedType.LPWStr)]public string cls;
        public IntPtr key;public uint hotKey;public IntPtr iconOrMonitor,process;
    }
    [DllImport("shell32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool ShellExecuteExW(ref SEI info);
    [DllImport("kernel32.dll")]static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")]static extern IntPtr GetCurrentThread();
    [DllImport("kernel32.dll",SetLastError=true)]static extern uint GetProcessId(IntPtr handle);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetProcessTimes(IntPtr handle,out FT c,out FT e,out FT k,out FT u);
    [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr OpenProcess(uint rights,bool inherit,uint pid);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll",SetLastError=true)]static extern uint WaitForSingleObject(IntPtr handle,uint milliseconds);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetExitCodeProcess(IntPtr handle,out uint code);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool QueryFullProcessImageNameW(IntPtr handle,uint flags,StringBuilder name,ref uint length);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetFileInformationByHandle(SafeFileHandle h,out FI i);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenProcessToken(IntPtr h,uint access,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenThreadToken(IntPtr h,uint access,bool self,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool GetTokenInformation(IntPtr token,uint kind,IntPtr buffer,uint length,out uint returned);

    readonly List<SafeFileHandle> ancestors=new List<SafeFileHandle>();
    FileStream imageLease;
    IntPtr otherProcess;
    readonly string run,store,controllerHash,fixtureHash,image;
    readonly bool elevated;
    FixtureElevationBridge.Pin parent,controller;
    bool attempted,disposed;
    static void Check(bool ok,string reason){if(!ok)throw new InvalidOperationException(reason);}
    static void Native(bool ok){if(!ok)throw new Win32Exception(Marshal.GetLastWin32Error());}
    static bool Run(string s){return s!=null&&Regex.IsMatch(s,@"\A[0-9a-f]{32}\z");}
    static bool Digest(string s){return s!=null&&Regex.IsMatch(s,@"\A[0-9a-f]{64}\z");}
    static string N(ulong n){return n.ToString(CultureInfo.InvariantCulture);}
    static uint Pid(string s){uint n;Check(UInt32.TryParse(s,NumberStyles.None,CultureInfo.InvariantCulture,out n)&&n>0&&N(n)==s,"invalid parent PID");return n;}
    static ulong Birth(string s){ulong n;Check(UInt64.TryParse(s,NumberStyles.None,CultureInfo.InvariantCulture,out n)&&n>0&&N(n)==s,"invalid parent birth");return n;}
    static string Sid(string s){Check(s!=null&&s.Length<=80&&Regex.IsMatch(s,@"\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z")&&new SecurityIdentifier(s).Value==s,"canonical local user SID required");return s;}
    static void NoThreadToken(){
        IntPtr token;if(OpenThreadToken(GetCurrentThread(),8,true,out token)){CloseHandle(token);throw new InvalidOperationException("thread impersonation rejected");}
        Check(Marshal.GetLastWin32Error()==1008,"thread token absence uncertain");
    }
    static uint TokenUInt(IntPtr token,uint kind){
        IntPtr p=Marshal.AllocHGlobal(4);
        try{uint size;Native(GetTokenInformation(token,kind,p,4,out size));Check(size==4,"token scalar unavailable");return unchecked((uint)Marshal.ReadInt32(p));}
        finally{Marshal.FreeHGlobal(p);}
    }
    static uint Integrity(IntPtr token){
        uint length;Check(!GetTokenInformation(token,25,IntPtr.Zero,0,out length)&&Marshal.GetLastWin32Error()==122&&length>=IntPtr.Size+12&&length<=4096,"integrity size unknown");
        IntPtr p=Marshal.AllocHGlobal((int)length);
        try{uint used;Native(GetTokenInformation(token,25,p,length,out used));Check(used>=IntPtr.Size+12&&used<=length,"integrity bounds");
            IntPtr sid=Marshal.ReadIntPtr(p);long off=sid.ToInt64()-p.ToInt64();
            Check(off>=IntPtr.Size+4&&off<=used-12&&Marshal.ReadByte(sid,0)==1&&Marshal.ReadByte(sid,1)==1,"integrity SID bounds/shape");
            for(int i=2;i<7;i++)Check(Marshal.ReadByte(sid,i)==0,"integrity authority mismatch");
            Check(Marshal.ReadByte(sid,7)==16,"integrity authority mismatch");return unchecked((uint)Marshal.ReadInt32(sid,8));
        }finally{Marshal.FreeHGlobal(p);}
    }
    static ulong ProcessBirth(IntPtr h,uint pid,bool live){
        FT c=new FT(),e=new FT(),k=new FT(),u=new FT();
        Check(pid>0&&GetProcessId(h)==pid&&GetProcessTimes(h,out c,out e,out k,out u)&&c.Value>0&&WaitForSingleObject(h,0)==(live?258u:0u),"process identity/lifetime unavailable");
        return c.Value;
    }
    static string ProcessImage(IntPtr h){
        uint length=4096;StringBuilder path=new StringBuilder((int)length);
        Native(QueryFullProcessImageNameW(h,0,path,ref length));Check(length>0&&length<4096,"process image unavailable");return path.ToString();
    }
    static FixtureElevationBridge.Pin Observe(IntPtr h,string expectedImage,string expectedHash,bool high,string expectedSid){
        uint pid=GetProcessId(h);ulong birth=ProcessBirth(h,pid,true);
        Check(String.Equals(ProcessImage(h),expectedImage,StringComparison.OrdinalIgnoreCase),"actual process image differs from reviewed dual-role EXE");
        IntPtr token;Native(OpenProcessToken(h,8,out token));string sid;
        try{
            Check(TokenUInt(token,20)==(high?1u:0u)&&TokenUInt(token,18)==(high?2u:3u)&&Integrity(token)==(high?12288u:8192u),"same-account split-token medium/high required");
            using(WindowsIdentity id=new WindowsIdentity(token)){
                Check(id.User!=null&&new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator)==high,"unexpected process admin role");
                sid=Sid(id.User.Value);Check(expectedSid==null||sid==expectedSid,"alternate-account elevation rejected");
            }
        }finally{CloseHandle(token);}
        Check(ProcessBirth(h,pid,true)==birth,"process identity changed");
        return new FixtureElevationBridge.Pin(pid,birth,sid,expectedImage,expectedHash,high);
    }
    static void Same(FixtureElevationBridge.Pin a,FixtureElevationBridge.Pin b){
        Check(a!=null&&b!=null&&a.Pid==b.Pid&&a.Birth==b.Birth&&a.Sid==b.Sid&&a.Image==b.Image&&a.Sha256==b.Sha256&&a.Elevated==b.Elevated,"retained process identity changed");
    }
    void LockOwnImage(){
        // Must be compiled into the fixed dual-role executable, not imported by
        // a generic script host. Reject DLL and mutable external invocation.
        Check(image==Path.GetFullPath(image)&&Regex.IsMatch(image,@"\A[A-Za-z]:\\")&&!image.Substring(2).Contains(":")&&
            String.Equals(Path.GetExtension(image),".exe",StringComparison.OrdinalIgnoreCase)&&new DriveInfo(Path.GetPathRoot(image)).DriveType==DriveType.Fixed&&
            String.Equals(Assembly.GetExecutingAssembly().Location,image,StringComparison.OrdinalIgnoreCase),"exact local dual-role executable required");
        Stack<string> stack=new Stack<string>();
        for(DirectoryInfo d=new FileInfo(image).Directory;d!=null;d=d.Parent)stack.Push(d.FullName);
        // Root-to-leaf, no delete sharing: prevent replacement of any ancestor
        // after checking it, without excluding ordinary read/write operations.
        while(stack.Count>0){
            SafeFileHandle h=CreateFileW(stack.Pop(),0x80,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
            try{FI i;Native(!h.IsInvalid);Native(GetFileInformationByHandle(h,out i));Check((i.attrs&0x410)==0x10,"non-reparse image ancestor required");ancestors.Add(h);}
            catch{h.Dispose();throw;}
        }
        SafeFileHandle file=CreateFileW(image,0x80000000,1,IntPtr.Zero,3,0x00200080,IntPtr.Zero);
        try{
            FI info;Native(!file.IsInvalid);Native(GetFileInformationByHandle(file,out info));
            Check((info.attrs&0x410)==0&&info.links==1&&info.high==0&&info.low>0&&info.low<=64*1024*1024,"bounded direct single-link reviewed image required");
            imageLease=new FileStream(file,FileAccess.Read);
            using(SHA256 sha=SHA256.Create())Check(BitConverter.ToString(sha.ComputeHash(imageLease)).Replace("-","").ToLowerInvariant()==controllerHash,"reviewed dual-role image digest mismatch");
            imageLease.Position=0;
        }catch{file.Dispose();throw;}
    }
    FixtureUacLaunch(string r,string s,string hash,string fixture,bool high){
        Check(Run(r)&&Run(s)&&r!=s&&Digest(hash)&&Digest(fixture),"invalid independent run/store/artifact pins");
        run=r;store=s;controllerHash=hash;fixtureHash=fixture;elevated=high;
        NoThreadToken();image=ProcessImage(GetCurrentProcess());
        try{LockOwnImage();if(high)controller=Observe(GetCurrentProcess(),image,controllerHash,true,null);else parent=Observe(GetCurrentProcess(),image,controllerHash,false,null);}
        catch{Dispose();throw;}
    }
    internal static FixtureUacLaunch PrepareNormal(string run,string store,string independentlyExpectedControllerSha256,string independentlyExpectedFixtureSha256){
        return new FixtureUacLaunch(run,store,independentlyExpectedControllerSha256,independentlyExpectedFixtureSha256,false);
    }
    internal static FixtureUacLaunch AttachElevated(string[] args,string independentlyExpectedControllerSha256,string independentlyExpectedFixtureSha256){
        // No arbitrary arguments, paths, commands or alternate account.
        Check(args!=null&&args.Length==8&&args[0]=="controller"&&args[3]==independentlyExpectedControllerSha256&&args[4]==independentlyExpectedFixtureSha256,"exact independently expected elevated argument pins required");
        uint parentPid=Pid(args[5]);ulong parentBirth=Birth(args[6]);string parentSid=Sid(args[7]);
        FixtureUacLaunch owner=new FixtureUacLaunch(args[1],args[2],independentlyExpectedControllerSha256,independentlyExpectedFixtureSha256,true);
        try{
            Check(owner.controller.Sid==parentSid&&owner.controller.Pid!=parentPid,"same-account UAC identity mismatch");
            owner.otherProcess=OpenProcess(QuerySync,false,parentPid);Native(owner.otherProcess!=IntPtr.Zero);
            owner.parent=Observe(owner.otherProcess,owner.image,owner.controllerHash,false,parentSid);
            Check(owner.parent.Pid==parentPid&&owner.parent.Birth==parentBirth,"normal parent identity mismatch");
            owner.VerifyLive();return owner;
        }catch{owner.Dispose();throw;}
    }
    internal string RunId {get{return run;}}
    internal string StoreId {get{return store;}}
    internal string ExpectedFixtureSha256 {get{return fixtureHash;}}
    internal FixtureElevationBridge.Pin ParentPin {get{Check(!disposed&&parent!=null,"normal parent pin unavailable");return parent;}}
    internal FixtureElevationBridge.Pin ControllerPin {get{Check(!disposed&&controller!=null,"elevated controller pin unavailable");return controller;}}
    internal void LaunchApprovedController(){
        Check(!disposed&&!elevated&&!attempted&&otherProcess==IntPtr.Zero&&Environment.GetEnvironmentVariable("AIOS_GOVERNOR_UAC_FIXTURE")==run,"explicit one-run UAC opt-in required");
        NoThreadToken();Same(parent,Observe(GetCurrentProcess(),image,controllerHash,false,parent.Sid));
        Check(imageLease!=null&&imageLease.CanRead,"reviewed image lease unavailable");attempted=true;
        // Exact runas target is the already retained, hash-pinned current EXE.
        // Operator can cancel; no retry or UAC bypass. ShellExecuteEx's consent
        // wait is controlled by Windows/operator, not an unattended timer.
        SEI info=new SEI{size=Marshal.SizeOf(typeof(SEI)),mask=0x40|0x100,verb="runas",file=image,directory=Path.GetDirectoryName(image),
            parameters="controller "+run+" "+store+" "+controllerHash+" "+fixtureHash+" "+N(parent.Pid)+" "+N(parent.Birth)+" "+parent.Sid,show=0};
        bool ok=ShellExecuteExW(ref info);int error=Marshal.GetLastWin32Error();
        otherProcess=info.process; // retain authoritative handle even on a failed post-launch check
        if(!ok)throw new Win32Exception(error);
        Check(otherProcess!=IntPtr.Zero,"UAC returned no authoritative process handle");
        controller=Observe(otherProcess,image,controllerHash,true,parent.Sid);
        Check(controller.Pid!=parent.Pid,"elevated and normal PIDs collide");VerifyLive();
    }
    internal void VerifyLive(){
        Check(!disposed&&parent!=null&&controller!=null&&otherProcess!=IntPtr.Zero,"cross-elevation identities unavailable");
        NoThreadToken();
        Same(parent,Observe(elevated?otherProcess:GetCurrentProcess(),image,controllerHash,false,parent.Sid));
        Same(controller,Observe(elevated?GetCurrentProcess():otherProcess,image,controllerHash,true,parent.Sid));
    }
    internal uint WaitControllerExit(uint milliseconds){
        Check(!disposed&&!elevated&&attempted&&controller!=null&&otherProcess!=IntPtr.Zero&&milliseconds>0&&milliseconds<=180000,"bounded authoritative controller wait required");
        Check(WaitForSingleObject(otherProcess,milliseconds)==0&&ProcessBirth(otherProcess,controller.Pid,false)==controller.Birth,"controller exit not independently verified");
        uint code;Native(GetExitCodeProcess(otherProcess,out code));return code;
    }
    public void Dispose(){
        if(disposed)return;disposed=true;
        if(otherProcess!=IntPtr.Zero){CloseHandle(otherProcess);otherProcess=IntPtr.Zero;}
        if(imageLease!=null){imageLease.Dispose();imageLease=null;}
        for(int i=ancestors.Count-1;i>=0;i--)ancestors[i].Dispose();ancestors.Clear();
        // Handle release never claims process/service/account termination.
    }
}
