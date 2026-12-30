// Source-only account component adapter. No Main, elevation, service creation,
// model dispatch, task execution, or authority. Future reviewed launcher must
// establish and retain the independent parent/controller/manifest pins.
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.RegularExpressions;

internal static class FixtureW3AccountAdapterGuards {
    static bool Sid(string value){
        if(value==null||value.Length>80||!Regex.IsMatch(value,@"\AS-1-5-21-(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*)){3}\z"))return false;
        try{return new SecurityIdentifier(value).Value==value;}catch(ArgumentException){return false;}
    }
    internal static bool ControllerMatches(uint expectedPid,ulong expectedBirth,string expectedSid,
        uint pid,ulong birth,string sid,bool high){
        return expectedPid>0&&expectedBirth>0&&Sid(expectedSid)&&pid==expectedPid&&birth==expectedBirth&&sid==expectedSid&&high;
    }
    internal static bool PathAbsenceMatches(uint attrs,int error){return attrs==UInt32.MaxValue&&error==2;}
    internal static bool AbsenceMatches(uint accountStatus,int serviceError,uint[] pathAttributes,int[] pathErrors){
        if(accountStatus!=2221||serviceError!=1060||pathAttributes==null||pathErrors==null||pathAttributes.Length!=4||pathErrors.Length!=4)return false;
        for(int i=0;i<4;i++)if(!PathAbsenceMatches(pathAttributes[i],pathErrors[i]))return false;
        return true;
    }
}

internal sealed class FixtureW3AccountAdapter : FixtureW3AccountControl.Operations {
    [StructLayout(LayoutKind.Sequential)] struct FT{public uint low,high;public ulong Value{get{return ((ulong)high<<32)|low;}}}
    [DllImport("kernel32.dll",SetLastError=true)]static extern uint GetProcessId(IntPtr process);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetProcessTimes(IntPtr process,out FT create,out FT exit,out FT kernel,out FT user);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern uint GetFileAttributesW(string path);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool WaitNamedPipeW(string name,uint timeout);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern IntPtr OpenSCManagerW(string machine,string database,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern IntPtr OpenServiceW(IntPtr scm,string service,uint access);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("netapi32.dll",CharSet=CharSet.Unicode)]static extern uint NetUserGetInfo(string server,string account,uint level,out IntPtr buffer);
    [DllImport("netapi32.dll")]static extern uint NetApiBufferFree(IntPtr buffer);

    readonly string run,controllerSid;
    readonly uint controllerPid;
    readonly ulong controllerBirth;
    readonly Action requireAuthenticatedPeer;
    readonly ServiceFixtureWatchdog watchdog;
    RecoveryRootDraft recovery;
    DisposableDeniedAccount account;
    RecoveryRootDraft.VerifiedAccountArchive archive;
    string deniedSid;
    bool removed;
    internal sealed class Result{
        internal readonly FixtureW3AccountControl.Result Control;
        internal readonly bool HandlesClosed,Complete,AuthorizesDispatch=false,InventoryVerified=false;
        internal Result(FixtureW3AccountControl.Result control,bool handlesClosed){
            Control=control;HandlesClosed=handlesClosed;Complete=control!=null&&control.Complete&&handlesClosed;
        }
    }
    static void Check(bool ok,string reason){if(!ok)throw new InvalidOperationException(reason);}
    FixtureW3AccountAdapter(string r,string sid,uint pid,ulong birth,Action peer,ServiceFixtureWatchdog monitor){
        Check(Regex.IsMatch(r??"",@"\A[0-9a-f]{32}\z")&&r!=new String('0',32)&&peer!=null&&monitor!=null&&
            FixtureW3AccountAdapterGuards.ControllerMatches(pid,birth,sid,pid,birth,sid,true),"reviewed controller binding required");
        run=r;controllerSid=sid;controllerPid=pid;controllerBirth=birth;requireAuthenticatedPeer=peer;watchdog=monitor;
    }
    // This is a component, not a launch authorization. The future caller must
    // own the authentic peer verification, watchdog lifetime, and human opt-in.
    // No production caller is wired. No retry; partial journals are retained.
    internal static Result Execute(string run,string sid,uint pid,ulong birth,Action requireAuthenticatedPeer,ServiceFixtureWatchdog watchdog){
        var adapter=new FixtureW3AccountAdapter(run,sid,pid,birth,requireAuthenticatedPeer,watchdog);
        FixtureW3AccountControl.Result result=null;bool closed=true;
        try{result=FixtureW3AccountControl.Run(adapter);}
        finally{
            if(adapter.account!=null)try{adapter.account.Dispose();}catch(Exception){closed=false;}
            if(adapter.recovery!=null)try{adapter.recovery.Dispose();}catch(Exception){closed=false;}
        }
        return new Result(result,closed);
    }
    void RequireController(){
        Check(Environment.GetEnvironmentVariable("AIOS_GOVERNOR_ACCOUNT_FIXTURE")==run,"explicit approved run opt-in required");
        FixtureElevatedTelemetry.RequireCurrentHigh(controllerSid);
        using(Process self=Process.GetCurrentProcess())using(WindowsIdentity identity=WindowsIdentity.GetCurrent()){
            FT created,exit,kernel,user;
            Check(GetProcessTimes(self.Handle,out created,out exit,out kernel,out user)&&
                FixtureW3AccountAdapterGuards.ControllerMatches(controllerPid,controllerBirth,controllerSid,
                    GetProcessId(self.Handle),created.Value,identity.User==null?null:identity.User.Value,true),"controller identity changed");
        }
    }
    string CommonRoot(){
        string path=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        Check(Regex.IsMatch(path??"",@"\A[A-Za-z]:\\")&&!path.StartsWith(@"\\"),"invalid fixed data root");
        string windows=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string drive=Path.GetPathRoot(windows);
        Check(!String.IsNullOrEmpty(drive)&&String.Equals(path,Path.GetFullPath(path),StringComparison.OrdinalIgnoreCase)&&
            String.Equals(path,Path.Combine(drive,"ProgramData"),StringComparison.OrdinalIgnoreCase),"noncanonical ProgramData rejected");
        var disk=new DriveInfo(drive);
        Check(disk.DriveType==DriveType.Fixed&&disk.DriveFormat=="NTFS","fixed NTFS root required");
        for(DirectoryInfo d=new DirectoryInfo(path);d!=null;d=d.Parent)
            Check((d.Attributes&(FileAttributes.Directory|FileAttributes.ReparsePoint))==FileAttributes.Directory,"unsafe fixed data root ancestor");
        return path;
    }
    uint AccountStatus(){
        IntPtr buffer;uint status=NetUserGetInfo(null,"AGF"+run.Substring(0,16),1,out buffer);
        if(buffer!=IntPtr.Zero)Check(NetApiBufferFree(buffer)==0,"SAM buffer release failed");
        return status;
    }
    int ServiceError(){
        IntPtr scm=OpenSCManagerW(null,null,1);Check(scm!=IntPtr.Zero,"SCM query unavailable");
        try{
            IntPtr service=OpenServiceW(scm,"AIOSGovernorFixture-"+run,4);int error=Marshal.GetLastWin32Error();
            if(service!=IntPtr.Zero){Check(CloseServiceHandle(service),"SCM handle release failed");return 0;}
            return error;
        }finally{Check(CloseServiceHandle(scm),"SCM manager release failed");}
    }
    void RequirePathAbsent(string prefix){
        uint attrs=GetFileAttributesW(Path.Combine(CommonRoot(),prefix+run));int error=Marshal.GetLastWin32Error();
        Check(FixtureW3AccountAdapterGuards.PathAbsenceMatches(attrs,error),"exact fixture root absence unverified");
    }
    void RequireForbiddenAbsent(){
        Check(ServiceError()==1060,"exact SCM absence unverified");
        Check(!WaitNamedPipeW(@"\\.\pipe\aios-governor-service-"+run,1)&&Marshal.GetLastWin32Error()==2,"exact service pipe absence unverified");
        RequirePathAbsent("AIOSGovernorFixture-");RequirePathAbsent("AIOSGovernorServiceEvidence-");
    }
    void RequireAccountAbsent(){Check(AccountStatus()==2221,"exact account absence unverified");}
    void RequireJournal(){
        Check(recovery!=null&&!recovery.SourceRemoved&&DisposableDeniedAccount.ObserveJournalIdentity(run)==recovery.JournalIdentity,"retained journal identity changed");
    }
    public void RequireFreshPreflight(){
        RequireController();requireAuthenticatedPeer();watchdog.RequireHealthy();ServiceHostGuard.RequireFreshSetup();
        if(recovery==null){
            string[] prefixes={"AIOSGovernorFixture-","AIOSGovernorServiceEvidence-","AIOSGovernorAccountJournal-","AIOSGovernorAccountEvidence-"};
            uint[] attrs=new uint[4];int[] errors=new int[4];string common=CommonRoot();
            for(int i=0;i<4;i++){attrs[i]=GetFileAttributesW(Path.Combine(common,prefixes[i]+run));errors[i]=Marshal.GetLastWin32Error();}
            Check(FixtureW3AccountAdapterGuards.AbsenceMatches(AccountStatus(),ServiceError(),attrs,errors),"initial fixture collision or absence unknown");
            RequireForbiddenAbsent();
        }else{
            RequireForbiddenAbsent();RequireAccountAbsent();RequirePathAbsent("AIOSGovernorAccountEvidence-");RequireJournal();
        }
        requireAuthenticatedPeer();RequireController();watchdog.RequireHealthy();
    }
    public void CreateRecoveryRoot(){recovery=RecoveryRootDraft.Create(run);}
    public void CreateAccount(){
        account=DisposableDeniedAccount.Create(run,recovery.JournalIdentity);
        deniedSid=account.Sid;
    }
    public void VerifyAccount(){
        RequireController();RequireJournal();RequireForbiddenAbsent();
        Check(deniedSid!=controllerSid,"disposable account must differ from controller");
        account.VerifyUnlaunchedAccount(deniedSid,recovery.JournalIdentity);
    }
    public void VerifyNoLaunchAndRecordCleanup(){
        // Exact owned cleanup may proceed after resource/peer loss, but never
        // after ambiguous ownership or a launch attempt. No generic recovery.
        VerifyAccount();
        account.CleanupOwnedProcess();
        Check(account.ProcessCleanupVerified&&account.Pid==0&&account.Birth==0,"account-only cleanup not verified");
    }
    public void RemoveOwnedAccount(){
        RequireController();RequireJournal();RequireForbiddenAbsent();
        Check(account!=null&&account.Sid==deniedSid&&deniedSid!=controllerSid&&account.ProcessCleanupVerified&&account.Pid==0&&account.Birth==0,"exact account cleanup required");
        account.RemoveVerifiedAccount();
        Check(account.AccountRemoved,"exact owned account removal unverified");
        removed=true;
        var owned=account;account=null;owned.Dispose();
    }
    public void VerifyAccountAndFixtureAbsent(){
        RequireController();Check(removed,"owned removal not recorded");RequireAccountAbsent();RequireForbiddenAbsent();RequireJournal();
        RequirePathAbsent("AIOSGovernorAccountEvidence-");
    }
    public void ArchiveExactAccountOnly(){
        Check(removed&&account==null,"account lease must be released");
        archive=recovery.ArchiveCompleteAndCleanup(deniedSid,controllerPid,controllerBirth,0,0);
    }
    public void VerifyArchiveAndSourceAbsent(){
        RequireController();requireAuthenticatedPeer();watchdog.RequireHealthy();
        Check(archive!=null&&recovery.SourceRemoved,"account-only archive missing");
        archive.VerifyAccountOnlyFor(run,deniedSid,controllerPid,controllerBirth);
        RequireAccountAbsent();RequireForbiddenAbsent();RequirePathAbsent("AIOSGovernorAccountJournal-");
        requireAuthenticatedPeer();RequireController();watchdog.RequireHealthy();
    }
}
