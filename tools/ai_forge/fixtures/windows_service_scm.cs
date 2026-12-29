// SOURCE-ONLY disposable SCM primitive. No Main, no automatic execution.
// Not a complete controller: no user/event/positive launcher, resource admission,
// approval, or evidence receipt. Fresh elevated process must independently
// verify staged ACLs, source/binary hash, trusted SID pins and cleanup ownership.
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32.SafeHandles;

internal sealed class OwnedFixtureService : IDisposable {
    const uint OwnProcess=0x10, Demand=3, ErrorNormal=1, Stopped=1, Running=4;
    const uint QueryConfig=1, QueryStatus=4, Start=0x10, Stop=0x20, Delete=0x10000;
    const uint ProcessQuerySync=0x101000;
    sealed class ScmHandle : SafeHandleZeroOrMinusOneIsInvalid {
        public ScmHandle():base(true){}
        protected override bool ReleaseHandle(){return CloseServiceHandle(handle);}
    }
    [StructLayout(LayoutKind.Sequential)] struct Status {
        public uint type,state,controls,win32Error,serviceError,checkpoint,waitHint,pid,flags;
    }
    [StructLayout(LayoutKind.Sequential)] struct BasicStatus {
        public uint type,state,controls,win32Error,serviceError,checkpoint,waitHint;
    }
    [StructLayout(LayoutKind.Sequential)] struct Config {
        public uint type,start,error; public IntPtr binary,group; public uint tag;
        public IntPtr dependencies,account,display;
    }
    [StructLayout(LayoutKind.Sequential)] struct FT {
        public uint lo,hi; public ulong Value {get{return ((ulong)hi<<32)|lo;}}
    }
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct ProcessEntry {
        public uint size,usage,pid; public UIntPtr defaultHeap;
        public uint moduleId,threads,parentPid; public int priority; public uint flags;
        [MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)] public string executable;
    }
    [StructLayout(LayoutKind.Sequential)] struct FileInfoNative {
        public uint attrs; public FT created,accessed,written;
        public uint volume,sizeHigh,sizeLow,links,indexHigh,indexLow;
    }
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern ScmHandle OpenSCManagerW(string machine,string database,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern ScmHandle CreateServiceW(ScmHandle manager,string name,string display,uint access,uint type,uint start,uint error,
        string binary,string group,IntPtr tag,string depend,string account,string password);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern ScmHandle OpenServiceW(ScmHandle manager,string name,uint access);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool CloseServiceHandle(IntPtr h);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool DeleteService(ScmHandle service);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool StartServiceW(ScmHandle service,uint argc,IntPtr argv);
    [DllImport("advapi32.dll",SetLastError=true)]
    static extern bool ControlService(ScmHandle service,uint control,out BasicStatus status);
    [DllImport("advapi32.dll",SetLastError=true)]
    static extern bool QueryServiceStatusEx(ScmHandle service,uint level,out Status status,uint size,out uint needed);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool QueryServiceConfigW(ScmHandle service,IntPtr buffer,uint size,out uint needed);
    [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr CreateToolhelp32Snapshot(uint flags,uint pid);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool Process32FirstW(IntPtr snapshot,ref ProcessEntry entry);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool Process32NextW(IntPtr snapshot,ref ProcessEntry entry);
    [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint access,bool inherit,uint pid);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)] static extern uint GetProcessId(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetProcessTimes(IntPtr h,out FT c,out FT e,out FT k,out FT u);
    [DllImport("kernel32.dll",SetLastError=true)] static extern uint WaitForSingleObject(IntPtr h,uint ms);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool QueryFullProcessImageNameW(IntPtr h,uint flags,StringBuilder name,ref uint size);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr h,uint access,out IntPtr t);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr attrs,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h,out FileInfoNative info);

    readonly string name,account,sid,image,command,hash;
    readonly FileStream binaryLease; readonly ScmHandle manager;
    ScmHandle service; IntPtr process;
    uint pid; ulong birth;
    bool started,pinned,stopAttempted,deleted,disposed;
    static void Check(bool condition,string message){if(!condition)throw new InvalidOperationException(message);}
    static void Native(bool condition){if(!condition)throw new Win32Exception(Marshal.GetLastWin32Error());}
    static string CanonicalSid(string text,bool service) {
        string pattern=service?@"\AS-1-5-80-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)\z":
            @"\AS-1-5-21-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)\z";
        Check(text!=null && text.Length<=80 && Regex.IsMatch(text,pattern) && new SecurityIdentifier(text).Value==text,"invalid SID");
        Check(text!="S-1-5-80-0-0-0-0-0","shared service SID forbidden"); return text;
    }
    static string Hex(byte[] bytes){return BitConverter.ToString(bytes).Replace("-","").ToLowerInvariant();}
    static string ServiceSid(string name) {
        byte[] digest;
        using(SHA1 sha=SHA1.Create()) digest=sha.ComputeHash(Encoding.Unicode.GetBytes(name.ToUpperInvariant()));
        string sid="S-1-5-80";
        for(int i=0;i<5;i++){
            int p=i*4;
            uint n=(uint)digest[p]|((uint)digest[p+1]<<8)|((uint)digest[p+2]<<16)|((uint)digest[p+3]<<24);
            sid+="-"+n.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        return sid;
    }
    static string ExactImage(string name) {
        string basePath=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        Check(Regex.IsMatch(basePath,@"\A[A-Za-z]:\\") && !basePath.Contains("\"") && !basePath.Contains("\n") && !basePath.Contains("\r"),"fixed ProgramData required");
        string root=Path.Combine(basePath,name);
        for(DirectoryInfo d=new DirectoryInfo(root);d!=null;d=d.Parent)
            Check(d.Exists && (d.Attributes&FileAttributes.ReparsePoint)==0,"direct fixture directory required");
        string binary=Path.Combine(root,"fixture.exe");
        Check(Path.GetFullPath(binary)==binary && new DriveInfo(Path.GetPathRoot(binary)).DriveType==DriveType.Fixed,"fixed canonical image required");
        return binary;
    }
    static FileStream LockImage(string path,string expected) {
        SafeFileHandle handle=CreateFileW(path,0x80000000,1,IntPtr.Zero,3,0x00200080,IntPtr.Zero);
        if(handle.IsInvalid){int err=Marshal.GetLastWin32Error();handle.Dispose();throw new Win32Exception(err);}
        try{
            FileInfoNative info;Native(GetFileInformationByHandle(handle,out info));
            Check((info.attrs&0x410)==0 && info.links==1 && info.sizeHigh==0 && info.sizeLow>0 && info.sizeLow<=4194304,"direct bounded single-link image required");
            FileStream stream=new FileStream(handle,FileAccess.Read);
            try{using(SHA256 sha=SHA256.Create())Check(Hex(sha.ComputeHash(stream))==expected,"image digest mismatch");stream.Position=0;return stream;}
            catch{stream.Dispose();throw;}
        }catch{handle.Dispose();throw;}
    }
    OwnedFixtureService(string run,string storeId,string broker,string client,string denied,string sha256) {
        Check(run!=null && storeId!=null && Regex.IsMatch(run,@"\A[0-9a-f]{32}\z") && Regex.IsMatch(storeId,@"\A[0-9a-f]{32}\z") && run!=storeId,"invalid run/store pins");
        Check(sha256!=null && Regex.IsMatch(sha256,@"\A[0-9a-f]{64}\z"),"exact digest required");
        name="AIOSGovernorFixture-"+run;account=@"NT SERVICE\"+name;
        sid=CanonicalSid(broker,true);
        Check(sid==ServiceSid(name),"dedicated SID not bound to exact fixture name");
        Check(CanonicalSid(client,false)!=CanonicalSid(denied,false),"distinct user pins required");
        hash=sha256; image=ExactImage(name);
        command="\""+image+"\" service "+run+" "+storeId+" "+sid+" "+client+" "+denied;
        binaryLease=LockImage(image,hash);
        try{
            manager=OpenSCManagerW(null,null,3); // CONNECT | CREATE_SERVICE
            if(manager.IsInvalid){int err=Marshal.GetLastWin32Error();manager.Dispose();throw new Win32Exception(err);}
            try{
                // Only newly created exact name; collision does not reopen or
                // mutate any existing service. No change-config permission.
                service=CreateServiceW(manager,name,name,QueryConfig|QueryStatus|Start|Stop|Delete,OwnProcess,Demand,ErrorNormal,
                    command,null,IntPtr.Zero,null,account,null); // virtual account; NULL password
                if(service.IsInvalid){int err=Marshal.GetLastWin32Error();service.Dispose();service=null;throw new Win32Exception(err);}
                // Do not hide a partial provisioning failure. Constructor only
                // creates; caller gets owned handle even before verification.
            }catch{manager.Dispose();throw;}
        }catch{binaryLease.Dispose();throw;}
    }
    public static OwnedFixtureService CreateOwned(string run,string storeId,string brokerSid,string clientSid,string deniedSid,string reviewedBinarySHA256) {
        // Explicit call only. Separate controller must pass approved run/bound
        // source+binary evidence and resource guards; no self-authorization.
        return new OwnedFixtureService(run,storeId,brokerSid,clientSid,deniedSid,reviewedBinarySHA256);
    }
    static string BoundedString(IntPtr buffer,uint size,IntPtr pointer,bool emptyOK) {
        long offset=pointer.ToInt64()-buffer.ToInt64();
        Check(pointer!=IntPtr.Zero && offset>=Marshal.SizeOf(typeof(Config)) && offset<=size-2 && offset%2==0,"configuration pointer outside buffer");
        int max=Math.Min(4096,checked((int)((size-offset)/2)));
        for(int i=0;i<max;i++)if(Marshal.ReadInt16(pointer,i*2)==0){
            Check(i!=0||emptyOK,"empty required SCM string");
            return Marshal.PtrToStringUni(pointer,i);
        }
        throw new InvalidOperationException("unterminated SCM string");
    }
    void VerifyConfig() {
        Check(!disposed && !deleted && service!=null && !service.IsInvalid,"owned service handle missing");
        uint size;
        bool probe=QueryServiceConfigW(service,IntPtr.Zero,0,out size);
        Check(!probe && Marshal.GetLastWin32Error()==122 && size>=Marshal.SizeOf(typeof(Config))+2 && size<=8192,"unexpected SCM config size");
        IntPtr data=Marshal.AllocHGlobal(checked((int)size));
        try{
            uint needed;Native(QueryServiceConfigW(service,data,size,out needed));
            Config c=(Config)Marshal.PtrToStructure(data,typeof(Config));
            Check(c.type==OwnProcess && c.start==Demand && c.error==ErrorNormal && c.tag==0,"unexpected SCM configuration");
            Check(BoundedString(data,size,c.binary,false)==command && BoundedString(data,size,c.account,false)==account && BoundedString(data,size,c.display,false)==name,"SCM identity/image changed");
            Check(c.group==IntPtr.Zero || BoundedString(data,size,c.group,true)=="","unexpected load group");
            Check(c.dependencies==IntPtr.Zero || BoundedString(data,size,c.dependencies,true)=="","unexpected dependencies");
        }finally{Marshal.FreeHGlobal(data);}
    }
    Status ReadStatus(){
        Status status;uint needed;
        Native(QueryServiceStatusEx(service,0,out status,(uint)Marshal.SizeOf(typeof(Status)),out needed));
        Check(status.type==OwnProcess && status.flags==0,"unexpected SCM status identity");return status;
    }
    public void VerifyProvisioned() {
        VerifyConfig();
        Check(((SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier))).Value==sid,"SCM virtual account SID mismatch");
        Status s=ReadStatus();Check(s.state==Stopped && s.pid==0,"new service not stopped");
    }
    static ulong ObserveBirth(IntPtr h,uint expectedPid,bool live) {
        FT c=new FT(),e=new FT(),k=new FT(),u=new FT();Check(GetProcessId(h)==expectedPid && GetProcessTimes(h,out c,out e,out k,out u) && c.Value!=0,"process identity unavailable");
        Check(WaitForSingleObject(h,0)==(live?258u:0u),"unexpected process lifetime");return c.Value;
    }
    void VerifyProcess(){
        Check(process!=IntPtr.Zero && pid!=0 && birth!=0 && ObserveBirth(process,pid,true)==birth,"service process pin missing or changed");
        uint n=4096;StringBuilder path=new StringBuilder((int)n);
        Native(QueryFullProcessImageNameW(process,0,path,ref n));
        Check(String.Equals(path.ToString(),image,StringComparison.OrdinalIgnoreCase),"actual process image mismatch");
        IntPtr token;Native(OpenProcessToken(process,8,out token));
        try{using(WindowsIdentity id=new WindowsIdentity(token)){Check(id.User!=null && id.User.Value==sid,"actual service TokenUser mismatch");}}
        finally{CloseHandle(token);}
        Status s=ReadStatus();Check(s.state==Running && s.pid==pid && ObserveBirth(process,pid,true)==birth,"service process/SCM changed");
        VerifyConfig();
    }
    public void StartAndPin(){
        Check(!started,"start was already attempted");
        VerifyProvisioned();
        started=true; // no retry on failed start
        Native(StartServiceW(service,0,IntPtr.Zero));
        Stopwatch clock=Stopwatch.StartNew();
        while(clock.ElapsedMilliseconds<15000){
            Status s=ReadStatus();
            if(s.state==Running){
                Check(s.pid!=0,"empty service PID");
                // PROCESS_DUP_HANDLE is needed only for the fixed, verified
                // service's metadata handles, never for a general process.
                pid=s.pid;process=OpenProcess(ProcessQuerySync|0x40,false,pid);
                Native(process!=IntPtr.Zero);birth=ObserveBirth(process,pid,true);VerifyProcess();pinned=true;return;
            }
            Check(s.state==2,"service did not become running");
            Thread.Sleep(50);
        }
        throw new TimeoutException("service start observation timed out");
    }
    public uint PinnedPid {get{Check(pinned,"service process not verified");VerifyProcess();return pid;}}
    public ulong PinnedBirth {get{Check(pinned,"service process not verified");VerifyProcess();return birth;}}
    public WindowsServiceStoreObserver.Observation[] InspectStore(string run,IntPtr directory,IntPtr sqlite,IntPtr journal){
        Check(pinned&&name=="AIOSGovernorFixture-"+run,"service store run mismatch");VerifyProcess();
        WindowsServiceStoreObserver.Observation[] observed=WindowsServiceStoreObserver.Inspect(process,run,sid,directory,sqlite,journal);
        VerifyProcess();return observed;
    }
    void RequireNoFixtureImage() {
        // Independent, bounded kernel process snapshot. Do not query or stop
        // arbitrary unrelated process names. Any ambiguous matching image
        // candidate is HOLD, including a process disappearing mid-observation.
        IntPtr snapshot=CreateToolhelp32Snapshot(2,0);
        Native(snapshot!=IntPtr.Zero && snapshot!=new IntPtr(-1));
        try{
            ProcessEntry entry=new ProcessEntry();entry.size=(uint)Marshal.SizeOf(typeof(ProcessEntry));
            Native(Process32FirstW(snapshot,ref entry));
            int count=0;
            while(true){
                Check(++count<=65536 && !String.IsNullOrEmpty(entry.executable),"incomplete process snapshot");
                if(String.Equals(entry.executable,Path.GetFileName(image),StringComparison.OrdinalIgnoreCase)){
                    Check(entry.pid!=0,"invalid matching process PID");
                    IntPtr candidate=OpenProcess(ProcessQuerySync,false,entry.pid);
                    Native(candidate!=IntPtr.Zero);
                    try{
                        ulong first=ObserveBirth(candidate,entry.pid,true);
                        uint n=4096;StringBuilder path=new StringBuilder((int)n);
                        Native(QueryFullProcessImageNameW(candidate,0,path,ref n));
                        Check(n>0 && n<4096 && ObserveBirth(candidate,entry.pid,true)==first,"matching process observation changed");
                        Check(!String.Equals(path.ToString(),image,StringComparison.OrdinalIgnoreCase),"fixture-image process is still running");
                    }finally{CloseHandle(candidate);}
                }
                entry.size=(uint)Marshal.SizeOf(typeof(ProcessEntry));
                if(!Process32NextW(snapshot,ref entry)){
                    Check(Marshal.GetLastWin32Error()==18,"process snapshot enumeration incomplete");
                    break;
                }
            }
        }finally{CloseHandle(snapshot);}
    }
    void RequireStopped() {
        VerifyConfig();Status status=ReadStatus();
        Check(status.state==Stopped && status.pid==0,"owned service not proven stopped");
    }
    // Configuration is independently re-read during status-only reconciliation.
    // Never use a fresh PID as a replacement for the retained verified process.
    Status ReobserveStopState(){
        VerifyConfig();Status status=ReadStatus();
        if(status.state==Stopped)Check(status.pid==0,"SCM STOPPED still reports a PID");
        else if(pinned){
            Check((status.state==Running||status.state==3)&&status.pid==pid,"owned service stop identity/state changed");
        }else{
            // The start may have failed before a process pin was established.
            // Any viable start/running/stop-pending state is observation-only:
            // never send STOP or target a PID without a verified retained pin.
            Check(started&&(status.state==2||status.state==Running||status.state==3),"unexpected unpinned service lifecycle");
        }
        return status;
    }
    public void StopAndDeleteOwned(){
        Status status=ReobserveStopState();
        bool awaitSelfStop=!pinned&&status.state!=Stopped;
        if(pinned&&status.state==Running&&!stopAttempted){
            // Observe the exact live service once immediately before sending
            // STOP. It may self-stop between the observations. If so, inspect
            // exact SCM state and retained process exit, never issue a retry.
            bool ready=false;
            try{VerifyProcess();ready=true;}
            catch(InvalidOperationException){
                status=ReobserveStopState();
                if(status.state==Running)throw;
            }
            catch(Win32Exception){
                status=ReobserveStopState();
                if(status.state==Running)throw;
            }
            if(ready){
                stopAttempted=true;
                BasicStatus ignored;
                bool stopped=ControlService(service,1,out ignored);
                int error=Marshal.GetLastWin32Error();
                if(!stopped){
                    // ERROR_SERVICE_CANNOT_ACCEPT_CTRL / ERROR_SERVICE_NOT_ACTIVE
                    // can race the fixed worker's self-stop. No additional STOP,
                    // no process termination, and no success from errno alone.
                    if(error!=1061&&error!=1062)throw new Win32Exception(error);
                    status=ReobserveStopState();awaitSelfStop=status.state!=Stopped;
                }else{status=ReobserveStopState();}
            }
        }
        // The fixture's own worker has a 120s lifetime. Allow one finite
        // status-only reconciliation interval after an unpinned start or
        // rejected STOP (including SCM scheduling/stop margin). No service
        // restart or forced termination. Normal acknowledged STOP stays 15s.
        int maximumWait=awaitSelfStop?135000:15000;
        Stopwatch clock=Stopwatch.StartNew();
        while(status.state!=Stopped&&clock.ElapsedMilliseconds<maximumWait){
            Thread.Sleep(100);status=ReobserveStopState();
        }
        Check(status.state==Stopped&&status.pid==0,"service did not self-stop or acknowledge STOP; cleanup HOLD");
        if(pinned){
            Check(WaitForSingleObject(process,5000)==0&&ObserveBirth(process,pid,false)==birth,"owned process exit not proven");
        }else{
            // Failed startup without a pin does not automatically strand a
            // confirmed stopped service. Require repeated independent image
            // absence and exact SCM STOPPED/PID0/config observations.
            RequireStopped();RequireNoFixtureImage();
            RequireStopped();RequireNoFixtureImage();
        }
        RequireStopped();
        Native(DeleteService(service));deleted=true;service.Dispose();service=null;
        Stopwatch cleanup=Stopwatch.StartNew();
        while(cleanup.ElapsedMilliseconds<5000){
            using(ScmHandle found=OpenServiceW(manager,name,QueryConfig)){
                if(found.IsInvalid){
                    int err=Marshal.GetLastWin32Error();
                    if(err==1060)return;
                    Check(err==1072,"service absence query uncertain");
                }
            }
            Thread.Sleep(50);
        }
        throw new TimeoutException("exact service absence not proven");
    }
    public void Dispose(){
        if(disposed)return;disposed=true;
        // Handle cleanup only; no implicit stop/delete, no false absence.
        if(process!=IntPtr.Zero){CloseHandle(process);process=IntPtr.Zero;}
        if(service!=null)service.Dispose();
        manager.Dispose();binaryLease.Dispose();
    }
}
