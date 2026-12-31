// SOURCE-ONLY W3-C narrow SCM adapter draft. No entrypoint, no invocation.
// Requires a separately approved W3-C controller, retained W3-B stage pins,
// and authenticated resource/peer preflight. Never bind StartService or
// ControlService, never run a workload, never treat a pure result as approval.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using C=FixtureW3CNeverStartedService;
using J=W3CNeverStartedJournalDraft;

internal sealed class W3CStoppedServiceDraft : IDisposable {
    // There is no concrete authenticated W3-C lifecycle entry or independently
    // approved fresh retained-stage run. Reject even fake journal/guard inputs
    // before native reads or mutation; do not activate from this source patch.
    internal const bool NativeActivationEnabled=false;
    sealed class ScmHandle:SafeHandleZeroOrMinusOneIsInvalid {
        public ScmHandle():base(true){}
        protected override bool ReleaseHandle(){return CloseServiceHandle(handle);}
    }
    [StructLayout(LayoutKind.Sequential)]internal struct Basic {
        public uint type,state,controls,win32Error,serviceError,checkpoint,waitHint;
    }
    [StructLayout(LayoutKind.Sequential)]internal struct Extended {
        public uint type,state,controls,win32Error,serviceError,checkpoint,waitHint,pid,flags;
    }
    [StructLayout(LayoutKind.Sequential)]struct Config {
        public uint type,start,error;public IntPtr binary,group;public uint tag;public IntPtr dependencies,account,display;
    }
    [StructLayout(LayoutKind.Sequential)]struct FT {public uint lo,hi;public ulong Value{get{return((ulong)hi<<32)|lo;}}}
    [StructLayout(LayoutKind.Sequential)]struct FI {
        public uint attrs;public FT created,accessed,written;public uint volume,high,low,links,indexHigh,indexLow;
    }
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]struct ProcessEntry {
        public uint size,usage,pid;public UIntPtr heap;public uint module,threads,parentPid;public int priority;public uint flags;
        [MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)]public string executable;
    }
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern ScmHandle OpenSCManagerW(string machine,string database,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern ScmHandle CreateServiceW(ScmHandle manager,string name,string display,uint access,uint type,uint start,uint error,
        string binary,string group,IntPtr tag,string depend,string account,string password);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern ScmHandle OpenServiceW(ScmHandle manager,string name,uint access);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool CloseServiceHandle(IntPtr h);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool DeleteService(ScmHandle service);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool QueryServiceStatus(ScmHandle service,out Basic status);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool QueryServiceStatusEx(ScmHandle service,uint level,out Extended status,uint size,out uint needed);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool QueryServiceConfigW(ScmHandle service,IntPtr buffer,uint size,out uint needed);
    [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr GetCurrentThread();
    [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenThreadToken(IntPtr h,uint access,bool self,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenProcessToken(IntPtr h,uint access,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool GetTokenInformation(IntPtr token,uint kind,out uint value,uint length,out uint returned);
    [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr CreateToolhelp32Snapshot(uint flags,uint pid);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool Process32FirstW(IntPtr snapshot,ref ProcessEntry entry);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool Process32NextW(IntPtr snapshot,ref ProcessEntry entry);
    [DllImport("kernel32.dll",SetLastError=true)]static extern uint GetProcessId(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetProcessTimes(IntPtr h,out FT c,out FT e,out FT k,out FT u);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr attrs,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetFileInformationByHandle(SafeFileHandle h,out FI info);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,StringBuilder name,uint size,uint flags);
    [DllImport("advapi32.dll")]static extern uint GetSecurityInfo(IntPtr handle,uint kind,uint info,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl,out IntPtr descriptor);
    [DllImport("advapi32.dll")]static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("kernel32.dll")]static extern IntPtr LocalFree(IntPtr p);

    readonly string run,store,programData,broker,client,denied,hash,rootId,imageId;
    readonly string root,image,rootAcl,imageAcl,name,account,command;
    readonly Action requireApprovedPeerAndResources;
    readonly J.Binding binding;readonly J journal;
    sealed class StageAncestorPin : IDisposable {
        internal readonly string Path,Identity;internal readonly SafeFileHandle Handle;
        internal StageAncestorPin(string path,string identity,SafeFileHandle h){Path=path;Identity=identity;Handle=h;}
        public void Dispose(){Handle.Dispose();}
    }
    readonly List<StageAncestorPin> ancestors=new List<StageAncestorPin>();
    FileStream binary;
    ScmHandle manager,service;
    C.Pins pins; C.Scenario scenario=new C.Scenario();
    bool createAttempted,deleteAttempted,serviceClosed,disposed;
    static void Check(bool ok,string reason){if(!ok)throw new InvalidOperationException(reason);}
    static void Native(bool ok){if(!ok)throw new Win32Exception(Marshal.GetLastWin32Error());}
    static bool Run(string s){return s!=null&&Regex.IsMatch(s,@"\A[0-9a-f]{32}\z")&&s!=new String('0',32);}
    static bool Digest(string s){return s!=null&&Regex.IsMatch(s,@"\A[0-9a-f]{64}\z");}
    static bool UserSid(string s){
        if(s==null||s.Length>80||!Regex.IsMatch(s,@"\AS-1-5-21-(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*)){3}\z"))return false;
        try{return new SecurityIdentifier(s).Value==s;}catch(ArgumentException){return false;}
    }
    internal static bool IdentityPin(string s){
        return s!=null&&Regex.IsMatch(s,@"\A[0-9a-f]{8}:[0-9a-f]{16}:[0-9a-f]{16}\z")&&
            s.Substring(9,16)!=new String('0',16)&&s.Substring(26,16)!=new String('0',16);
    }
    internal static bool NeverStartedStatusMatches(Basic b,Extended x){
        return b.type==C.OwnProcess&&b.state==C.Stopped&&b.controls==0&&b.win32Error==C.NeverStarted&&b.serviceError==0&&b.checkpoint==0&&b.waitHint==0&&
            x.type==C.OwnProcess&&x.state==C.Stopped&&x.controls==0&&(x.win32Error==0||x.win32Error==C.NeverStarted)&&x.serviceError==0&&x.checkpoint==0&&x.waitHint==0&&x.pid==0&&x.flags==0;
    }
    static void NoThread(){
        IntPtr token;if(OpenThreadToken(GetCurrentThread(),8,true,out token)){CloseHandle(token);throw new InvalidOperationException("impersonating controller rejected");}
        Check(Marshal.GetLastWin32Error()==1008,"controller thread token absence uncertain");
    }
    void RequireElevated(){
        NoThread();Check(Environment.GetEnvironmentVariable("AIOS_GOVERNOR_W3C_SERVICE_FIXTURE")==run,"separate W3-C opt-in required");
        FixtureElevatedTelemetry.RequireCurrentHigh(binding.Client);
        FT c=new FT(),exited=new FT(),k=new FT(),u=new FT();IntPtr self=GetCurrentProcess();
        Check(GetProcessId(self)==binding.ControllerPid&&GetProcessTimes(self,out c,out exited,out k,out u)&&c.Value==binding.ControllerBirth,"authenticated controller identity changed");
        IntPtr token;Native(OpenProcessToken(GetCurrentProcess(),8,out token));
        try{uint e,n;Native(GetTokenInformation(token,20,out e,4,out n));Check(n==4&&e==1&&FixtureTokenGroups.HasEnabledAdministrator(token),"elevated controller required");}
        finally{CloseHandle(token);}
    }
    static string Identity(SafeFileHandle h,bool directory,bool requireSingle){
        FI i;Native(GetFileInformationByHandle(h,out i));
        Check((i.attrs&0x400)==0&&((i.attrs&0x10)!=0)==directory&&(!requireSingle||i.links==1)&&(i.indexHigh!=0||i.indexLow!=0)&&i.created.Value!=0,"direct object identity unavailable");
        return String.Format(CultureInfo.InvariantCulture,"{0:x8}:{1:x8}{2:x8}:{3:x8}{4:x8}",i.volume,i.indexHigh,i.indexLow,i.created.hi,i.created.lo);
    }
    internal static bool ExactDirectPath(string expected,string observed){
        if(expected==null||observed==null||expected.Length>4096||!Regex.IsMatch(expected,@"\A[A-Za-z]:\\(?:[^\\]+(?:\\[^\\]+)*)?\z")||
            expected.Substring(2).Contains(":")||expected.IndexOfAny(new[]{'"','<','>','|','?','*','/','\0'})>=0)return false;
        foreach(char ch in expected)if(ch<32)return false;
        foreach(string part in expected.Substring(3).Split('\\'))if(part=="."||part==".."||part.EndsWith(".")||part.EndsWith(" "))return false;
        return String.Equals(observed,@"\\?\"+expected,StringComparison.OrdinalIgnoreCase);
    }
    static void DirectPath(SafeFileHandle h,string expected){var path=new StringBuilder(4096);
        uint n=GetFinalPathNameByHandleW(h,path,4096,0);Check(n>0&&n<4096&&ExactDirectPath(expected,path.ToString()),"direct retained stage path differs");}
    static string Ace(GenericAce a){byte[] b=new byte[a.BinaryLength];a.GetBinaryForm(b,0);return Convert.ToBase64String(b);}
    static void ExactAcl(SafeFileHandle h,string expected){
        IntPtr sd;uint error=GetSecurityInfo(h.DangerousGetHandle(),1,5,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,out sd);
        if(error!=0)throw new Win32Exception((int)error);
        Check(sd!=IntPtr.Zero,"ACL descriptor unavailable");
        try{
            uint n=GetSecurityDescriptorLength(sd);Check(n>=20&&n<=65536,"ACL size invalid");
            byte[] data=new byte[(int)n];Marshal.Copy(sd,data,0,data.Length);
            RawSecurityDescriptor a=new RawSecurityDescriptor(data,0),b=new RawSecurityDescriptor(expected);
            Check(a.Owner!=null&&a.Owner.Equals(b.Owner)&&(a.ControlFlags&ControlFlags.DiscretionaryAclProtected)!=0&&a.DiscretionaryAcl!=null&&a.DiscretionaryAcl.Count==b.DiscretionaryAcl.Count,"owner/DACL mismatch");
            var first=new List<string>();var second=new List<string>();
            foreach(GenericAce x in a.DiscretionaryAcl)first.Add(Ace(x));foreach(GenericAce x in b.DiscretionaryAcl)second.Add(Ace(x));
            first.Sort(StringComparer.Ordinal);second.Sort(StringComparer.Ordinal);
            Check(String.Join("|",first.ToArray())==String.Join("|",second.ToArray()),"exact stage DACL mismatch");
        }finally{LocalFree(sd);}
    }
    void CheckAncestor(SafeFileHandle h,string path,string expected){
        Check(h!=null&&!h.IsInvalid&&!h.IsClosed&&Identity(h,true,false)==expected,"stage ancestor identity changed");DirectPath(h,path);
        if(path==root){Check(expected==rootId,"stage root pin mismatch");ExactAcl(h,rootAcl);}
        else W3BProtectedBoundaryDraft.RequireW3CTrustedAncestor(h);
    }
    SafeFileHandle OpenAncestor(string path){
        // Root-first traversal of only the canonical system ProgramData chain.
        // Retained no-delete sharing, direct identification and trusted ACLs
        // guard each ancestor before accessing the next fixed descendant.
        SafeFileHandle h=CreateFileW(path,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
        if(h.IsInvalid){int error=Marshal.GetLastWin32Error();h.Dispose();throw new Win32Exception(error);}return h;
    }
    void CheckStageImage(SafeFileHandle h){
        Check(h!=null&&!h.IsInvalid&&!h.IsClosed&&Identity(h,false,true)==imageId,"stage image identity changed");DirectPath(h,image);ExactAcl(h,imageAcl);
    }
    SafeFileHandle OpenStageImage(){
        SafeFileHandle h=CreateFileW(image,0x80000000,1,IntPtr.Zero,3,0x00200080,IntPtr.Zero);
        if(h.IsInvalid){int error=Marshal.GetLastWin32Error();h.Dispose();throw new Win32Exception(error);}return h;
    }
    void LockStage(){
        Stack<string> stack=new Stack<string>();for(DirectoryInfo d=new DirectoryInfo(root);d!=null;d=d.Parent)stack.Push(d.FullName);
        while(stack.Count>0){
            string path=stack.Pop();SafeFileHandle h=OpenAncestor(path);
            try{string observed=Identity(h,true,false);CheckAncestor(h,path,observed);ancestors.Add(new StageAncestorPin(path,observed,h));}
            catch{h.Dispose();throw;}
        }
        SafeFileHandle file=OpenStageImage();
        try{
            CheckStageImage(file);binary=new FileStream(file,FileAccess.Read);
            Check(binary.Length>0&&binary.Length<=4194304,"fixture binary size invalid");
            using(SHA256 sha=SHA256.Create())Check(BitConverter.ToString(sha.ComputeHash(binary)).Replace("-","").ToLowerInvariant()==hash,"W3-B image digest mismatch");
            binary.Position=0;VerifyLease();
        }catch{file.Dispose();throw;}
    }
    void VerifyLease(){
        Check(!disposed&&binary!=null&&binary.CanRead&&ancestors.Count>0&&ancestors[ancestors.Count-1].Path==root,"retained stage lease missing");
        Check(W3BProtectedBoundaryDraft.RequireW3CCommonRoot()==programData,"canonical system ProgramData changed");
        foreach(StageAncestorPin pin in ancestors){
            CheckAncestor(pin.Handle,pin.Path,pin.Identity);
            using(SafeFileHandle named=OpenAncestor(pin.Path))CheckAncestor(named,pin.Path,pin.Identity);
        }
        CheckStageImage(binary.SafeFileHandle);
        // Same named direct object and immutable retained read lease deny
        // write/delete sharing; no arbitrary process path or repeated hashing.
        using(SafeFileHandle named=OpenStageImage())CheckStageImage(named);
        foreach(StageAncestorPin pin in ancestors)CheckAncestor(pin.Handle,pin.Path,pin.Identity);
        CheckStageImage(binary.SafeFileHandle);
    }
    W3CStoppedServiceDraft(string r,string s,string expectedBroker,string expectedClient,string expectedDenied,string expectedRootIdentity,string expectedImageIdentity,string expectedHash,Action guard,J.Binding expected,J durable){
        Check(expected!=null&&durable!=null&&durable.IsBoundTo(expected),"exact durable journal binding required");binding=expected;journal=durable;
        Check(Run(r)&&Run(s)&&r!=s&&Digest(expectedHash)&&IdentityPin(expectedRootIdentity)&&IdentityPin(expectedImageIdentity)&&guard!=null,"independent W3-C pins required");
        Check(C.ServiceSid(r)==expectedBroker&&UserSid(expectedClient)&&UserSid(expectedDenied)&&expectedClient!=expectedDenied,"principal pins mismatch");
        run=r;store=s;broker=expectedBroker;client=expectedClient;denied=expectedDenied;rootId=expectedRootIdentity;imageId=expectedImageIdentity;hash=expectedHash;requireApprovedPeerAndResources=guard;
        programData=W3BProtectedBoundaryDraft.RequireW3CCommonRoot();
        Check(programData==binding.Common,"controller ProgramData pin differs");
        name="AIOSGovernorFixture-"+run;root=Path.Combine(programData,name);image=Path.Combine(root,"fixture.exe");account=@"NT SERVICE\"+name;
        command="\""+image+"\" service "+run+" "+store+" "+broker+" "+client+" "+denied;
        rootAcl="O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x001200ad;;;"+broker+")(A;;0x001000a0;;;"+client+")(A;;0x001000a0;;;"+denied+")";
        imageAcl="O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;"+broker+")(A;;FRFX;;;"+client+")(A;;FRFX;;;"+denied+")";
        try{RequireElevated();requireApprovedPeerAndResources();LockStage();manager=OpenSCManagerW(null,null,C.ManagerCreateAccess);Native(!manager.IsInvalid);}
        catch{Dispose();throw;}
    }
    internal static W3CStoppedServiceDraft Prepare(J.Binding expected,J durable,Action requireApprovedPeerAndResources){
        Check(NativeActivationEnabled,"W3-C concrete native controller and independent retained stage evidence unavailable");
        Check(expected!=null&&durable!=null&&durable.IsBoundTo(expected),"exact durable journal binding required");
        return new W3CStoppedServiceDraft(expected.Run,expected.StoreId,expected.Broker,expected.Client,expected.Denied,
            expected.RootIdentity,expected.ImageIdentity,expected.BinaryHash,requireApprovedPeerAndResources,expected,durable);
    }
    static void CensusBudget(Stopwatch clock){Check(C.WithinAbsenceDeadline(clock.ElapsedMilliseconds),"candidate census elapsed budget exceeded");}
    static void CaptureBudget(Stopwatch total,Stopwatch capture){CensusBudget(total);Check(C.WithinCandidateCaptureDeadline(capture.ElapsedMilliseconds),"candidate capture elapsed budget exceeded");}
    static int CaptureEmptyCandidateNames(Stopwatch total){
        CensusBudget(total);var capture=Stopwatch.StartNew();int count=0;
        IntPtr snap=CreateToolhelp32Snapshot(2,0);Native(snap!=IntPtr.Zero&&snap!=new IntPtr(-1));
        try{
            ProcessEntry e=new ProcessEntry();e.size=(uint)Marshal.SizeOf(typeof(ProcessEntry));Native(Process32FirstW(snap,ref e));
            while(true){
                CaptureBudget(total,capture);Check(++count<=65536&&!String.IsNullOrEmpty(e.executable),"process snapshot incomplete");
                // No safe local NTFS + direct ancestor relative-handle adapter
                // for arbitrary candidate paths exists yet. Even an unrelated
                // fixture.exe must HOLD BEFORE opening its process or file.
                Check(!C.CandidateName(e.executable),"fixture candidate present; path disambiguation unsupported");
                e.size=(uint)Marshal.SizeOf(typeof(ProcessEntry));
                if(!Process32NextW(snap,ref e)){Check(Marshal.GetLastWin32Error()==18,"process snapshot enumeration incomplete");break;}
            }
        }finally{Native(CloseHandle(snap));}
        // Synchronous Win32 calls may block; these elapsed bounds reject late
        // returns after verified snapshot closure, not hard wall-clock limits.
        CaptureBudget(total,capture);return 0;
    }
    C.Census Census(){
        Stopwatch total=Stopwatch.StartNew();VerifyLease();
        int first=CaptureEmptyCandidateNames(total),second=CaptureEmptyCandidateNames(total);
        Check(C.EmptyCandidatePair(first,second),"candidate empty pair incomplete");
        VerifyLease();CensusBudget(total);
        // Two complete empty candidate-name snapshots; no claim that renamed
        // images, nonempty candidates, or total host inventory were verified.
        return new C.Census{Complete=true,Image=image,ImageIdentity=imageId,Candidates=0,Inspected=0,MatchingProcesses=0};
    }
    static void CloseQueryHandle(ScmHandle h){
        // Never retry an uncertain close, including on the query-only path.
        try{
            if(!h.IsInvalid&&!h.IsClosed){
                bool closed=CloseServiceHandle(h.DangerousGetHandle());int error=Marshal.GetLastWin32Error();
                h.SetHandleAsInvalid();if(!closed)throw new Win32Exception(error);
            }
        }finally{h.Dispose();}
    }
    static ScmHandle OpenQueryManager(){
        ScmHandle query=OpenSCManagerW(null,null,C.ManagerQueryAccess);int error=Marshal.GetLastWin32Error();
        if(query.IsInvalid){query.Dispose();throw new Win32Exception(error);}
        return query;
    }
    int OpenError(ScmHandle query){
        Check(query!=null&&!query.IsInvalid&&!query.IsClosed&&!Object.ReferenceEquals(query,manager),"independent query-only SCM handle required");
        ScmHandle probe=OpenServiceW(query,name,C.AbsenceQueryAccess);int error=Marshal.GetLastWin32Error();
        try{Check(probe.IsInvalid,"fixture service exists");return error;}
        finally{CloseQueryHandle(probe);}
    }
    static bool ExactAbsentError(int error){return C.ExactAbsence(C.ManagerQueryAccess,C.AbsenceQueryAccess,false,error);}
    void RequireFreshAbsenceProbe(){
        Stopwatch clock=Stopwatch.StartNew();ScmHandle query=OpenQueryManager();
        try{Check(ExactAbsentError(OpenError(query)),"service appeared before exclusive create");}
        finally{CloseQueryHandle(query);}
        // A slow close must not turn a stale absence into fresh admission.
        // The concrete authenticated peer/resource guard is mandatory again
        // immediately before CreateServiceW; it remains a native prerequisite.
        VerifyLease();RequireElevated();requireApprovedPeerAndResources();RequireElevated();VerifyLease();
        Check(C.WithinAbsenceDeadline(clock.ElapsedMilliseconds),"precreate absence deadline elapsed");
    }
    C.Absence ObserveAbsent(int sequence,bool afterDelete){
        Stopwatch clock=Stopwatch.StartNew();VerifyLease();ScmHandle query=OpenQueryManager();
        C.Census census;
        try{
            while(true){
                int error=OpenError(query);
                Check(C.WithinAbsenceDeadline(clock.ElapsedMilliseconds),"exact service absence deadline elapsed");
                if(ExactAbsentError(error))break;
                Check(afterDelete&&error==1072,"exact service absence not established");
                Thread.Sleep(50);
            }
            census=Census();
            Check(ExactAbsentError(OpenError(query))&&C.WithinAbsenceDeadline(clock.ElapsedMilliseconds),"service appeared or absence deadline elapsed");
        }finally{CloseQueryHandle(query);}
        // Include CloseServiceHandle and final retained lease checks in the
        // same measured window; do not return a stale observation.
        VerifyLease();Check(C.WithinAbsenceDeadline(clock.ElapsedMilliseconds),"absence deadline elapsed after close/lease verification");
        return new C.Absence{Sequence=sequence,Run=run,Name=name,ManagerAccess=C.ManagerQueryAccess,QueryAccess=C.AbsenceQueryAccess,OpenError=C.ServiceDoesNotExist,HandleReturned=false,ImageLeaseHeld=true,Images=census};
    }
    internal static string BoundedString(IntPtr data,uint size,IntPtr ptr,bool optional,bool multi){
        if(ptr==IntPtr.Zero){Check(optional,"required SCM string missing");return "";}
        long offset=ptr.ToInt64()-data.ToInt64();
        Check(offset>=Marshal.SizeOf(typeof(Config))&&offset<=size-2&&offset%2==0,"SCM pointer outside buffer");
        int max=Math.Min(4096,checked((int)((size-offset)/2)));
        for(int i=0;i<max;i++)if(Marshal.ReadInt16(ptr,i*2)==0){
            if(multi){Check(i==0&&max>=2&&Marshal.ReadInt16(ptr,2)==0,"unexpected SCM dependencies");return "";}
            Check(i>0||optional,"empty required SCM string");return Marshal.PtrToStringUni(ptr,i);
        }
        throw new InvalidOperationException("SCM string unterminated");
    }
    void RequireOwnedHandle(){
        Check(!disposed&&pins!=null&&service!=null&&!service.IsInvalid&&!service.IsClosed&&!serviceClosed&&
            C.ExactOwnedHandle(pins.OwnedHandle,unchecked((ulong)service.DangerousGetHandle().ToInt64())),"retained owned service handle missing or changed");
    }
    Config ReadVerifiedConfig(out string resolved,out string display,out string binaryPath,out string serviceAccount,out string group,out string dependencies){
        RequireOwnedHandle();VerifyLease();
        uint size;bool probe=QueryServiceConfigW(service,IntPtr.Zero,0,out size);
        Check(!probe&&Marshal.GetLastWin32Error()==122&&size>=Marshal.SizeOf(typeof(Config))+2&&size<=8192,"SCM config size invalid");
        IntPtr data=Marshal.AllocHGlobal((int)size);Config cfg;
        try{
            uint ignored;Native(QueryServiceConfigW(service,data,size,out ignored));cfg=(Config)Marshal.PtrToStructure(data,typeof(Config));
            display=BoundedString(data,size,cfg.display,false,false);binaryPath=BoundedString(data,size,cfg.binary,false,false);serviceAccount=BoundedString(data,size,cfg.account,false,false);
            group=BoundedString(data,size,cfg.group,true,false);dependencies=BoundedString(data,size,cfg.dependencies,true,true);
            Check(cfg.type==C.OwnProcess&&cfg.start==C.DemandStart&&cfg.error==C.ErrorNormal&&cfg.tag==0&&display==name&&binaryPath==command&&serviceAccount==account&&group==""&&dependencies=="","exact SCM configuration changed");
            resolved=((SecurityIdentifier)new NTAccount(serviceAccount).Translate(typeof(SecurityIdentifier))).Value;Check(resolved==broker,"virtual service SID mismatch");
            return cfg;
        }finally{Marshal.FreeHGlobal(data);}
    }
    void ReverifyConfig(){
        string resolved,display,binaryPath,serviceAccount,group,dependencies;
        ReadVerifiedConfig(out resolved,out display,out binaryPath,out serviceAccount,out group,out dependencies);
    }
    C.Snapshot Snapshot(int sequence){
        string resolved,display,binaryPath,serviceAccount,group,dependencies;
        Config cfg=ReadVerifiedConfig(out resolved,out display,out binaryPath,out serviceAccount,out group,out dependencies);
        Basic b;Extended x;uint needed;
        Native(QueryServiceStatus(service,out b));Native(QueryServiceStatusEx(service,0,out x,(uint)Marshal.SizeOf(typeof(Extended)),out needed));
        Check(NeverStartedStatusMatches(b,x),"never-started STOPPED/PID0 evidence missing");
        C.Census census=Census();ReverifyConfig();
        Basic b2;Extended x2;Native(QueryServiceStatus(service,out b2));Native(QueryServiceStatusEx(service,0,out x2,(uint)Marshal.SizeOf(typeof(Extended)),out needed));
        Check(NeverStartedStatusMatches(b2,x2),"never-started status changed during observation");
        VerifyLease();
        return new C.Snapshot{Sequence=sequence,Run=run,Name=name,Display=display,Command=binaryPath,Account=serviceAccount,ResolvedSid=resolved,Group=group,Dependencies=dependencies,
            ImageHash=hash,ImageIdentity=imageId,Handle=pins.OwnedHandle,Type=cfg.type,Start=cfg.start,ErrorControl=cfg.error,Tag=cfg.tag,StatusType=x.type,State=x.state,Pid=x.pid,Flags=x.flags,
            Controls=x.controls,ServiceError=x.serviceError,Checkpoint=x.checkpoint,WaitHint=x.waitHint,NeverStartedStatusCode=(int)b.win32Error,
            ConfigQuerySucceeded=true,StatusQuerySucceeded=true,NeverStartedQuerySucceeded=true,RetainedOwnedHandle=true,ImageLeaseHeld=true,DirectSingleLinkImage=true,Images=census};
    }
    internal void CreateOwned(){
        Check(!disposed&&!createAttempted,"create already attempted");RequireElevated();requireApprovedPeerAndResources();
        scenario.Before=ObserveAbsent(0,false);journal.RecordCreateIntent(scenario.Before);
        journal.VerifyReadyForCreate(delegate{return ObserveAbsent(0,false);});requireApprovedPeerAndResources();RequireElevated();VerifyLease();
        RequireFreshAbsenceProbe();createAttempted=true;
        scenario.ManagerAccess=C.ManagerCreateAccess;scenario.ServiceAccess=C.ServiceCreateAccess;scenario.CreateAttempts=1;
        scenario.StartAttempts=0;scenario.StopAttempts=0;scenario.ChangeConfigAttempts=0;scenario.ProcessLaunches=0;scenario.ModelCalls=0;
        // Exact fresh service creation. A collision never reopens an existing service.
        service=CreateServiceW(manager,name,name,C.ServiceCreateAccess,C.OwnProcess,C.DemandStart,C.ErrorNormal,command,null,IntPtr.Zero,null,account,null);
        Native(!service.IsInvalid);ulong pin=unchecked((ulong)service.DangerousGetHandle().ToInt64());Check(pin!=0&&pin!=UInt64.MaxValue,"owned handle pin unavailable");
        pins=new C.Pins(run,store,programData,hash,imageId,broker,client,denied,pin);
        scenario.CreatedHandle=pin;scenario.CreatedNew=true;scenario.NullVirtualAccountPassword=true;
        journal.RecordReturnedOwnedHandle(pin);
        // Caller retains this object even if the following verification throws.
        scenario.Registered=Snapshot(1);journal.RecordRegistered(scenario.Registered);
    }
    internal C.Result DeleteNeverStarted(){
        Check(!disposed&&createAttempted&&!deleteAttempted&&pins!=null&&service!=null&&!service.IsInvalid,"retained owned stopped service required");RequireElevated();
        // Cleanup is limited to this exact verified handle. Resource HOLD does
        // not authorize skipping cleanup, nor attempting a process stop.
        scenario.BeforeDelete=Snapshot(2);journal.RecordDeleteIntent(scenario.BeforeDelete);
        journal.VerifyReadyForDelete(delegate{return Snapshot(2);});RequireElevated();RequireOwnedHandle();deleteAttempted=true;scenario.DeleteAttempts=1;scenario.DeletedHandle=pins.OwnedHandle;
        Native(DeleteService(service));scenario.DeleteSucceeded=true;
        Exception journalFailure=null;try{journal.RecordDeleteReturned(pins.OwnedHandle,true);}catch(Exception e){journalFailure=e;}
        IntPtr raw=service.DangerousGetHandle();bool closed=CloseServiceHandle(raw);int closeError=Marshal.GetLastWin32Error();
        // Do not retry an uncertain close on a potentially reused handle.
        service.SetHandleAsInvalid();service.Dispose();service=null;if(!closed){if(journalFailure!=null)throw new AggregateException(journalFailure,new Win32Exception(closeError));throw new Win32Exception(closeError);}serviceClosed=true;
        if(journalFailure!=null)throw new InvalidOperationException("Delete returned but durable receipt incomplete; HOLD",journalFailure);
        scenario.ServiceHandleClosedBeforeAbsence=true;scenario.After=ObserveAbsent(3,true);
        journal.RecordClosedAndAbsent(true,scenario.After);
        ReleaseStage();scenario.LeaseReleasedAfterAbsence=true;
        string finalHash=journal.Finalize(scenario);Check(journal.VerifyFinal()==finalHash,"SCM journal final readback differs");
        // Pure comparison of the captured observations; caller separately
        // archives actual native evidence and verifies W3-B/account cleanup.
        return C.Evaluate(pins,scenario);
    }
    void ReleaseStage(){
        if(binary!=null){binary.Dispose();binary=null;}
        for(int i=ancestors.Count-1;i>=0;i--)ancestors[i].Dispose();ancestors.Clear();
    }
    public void Dispose(){
        if(disposed)return;disposed=true;
        // Handle-only, never implicit delete or guessed cleanup after failure.
        if(service!=null)service.Dispose();if(manager!=null)manager.Dispose();ReleaseStage();
    }
}
