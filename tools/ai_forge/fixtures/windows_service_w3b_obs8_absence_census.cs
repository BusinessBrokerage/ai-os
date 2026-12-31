// Independent exact-run read-only OBS8 census, not part of actor/bootstrap.
// No process launch, account/service mutation, cleanup, takeover or dispatch.
// Candidate basenames only; no claim about renamed images or host job census.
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
using Microsoft.Win32.SafeHandles;

internal static class Obs8AbsenceCensus {
    const ulong MiB=1048576;
    const int TotalBudgetMs=5000,CensusBudgetMs=2000;
    static readonly IntPtr Invalid=new IntPtr(-1);
    internal const string Prestage="obs8-prestage-absence",Postrun="obs8-postrun-absence-retained";
    static readonly string[] Names={"startup-bootstrap.exe","stage-control.exe","fixture.exe","controller.exe","telemetry.exe","account-control.exe"};
    static readonly string[] DataPrefixes={"AIOSGovernorFixture-","AIOSGovernorServiceEvidence-","AIOSGovernorAccountJournal-","AIOSGovernorAccountEvidence-","AIOSGovernorStageEvidence-","AIOSGovernorStageJournal-","AIOSGovernorSCMJournal-","AIOSGovernorStartupJournal-","AIOSGovernorStartupTemp-"};
    static readonly string[] LegacyProgramPrefixes={"AIOSGovernorLaunch-","AIOSGovernorW2-","AIOSGovernorW3A-","AIOSGovernorW3B-","AIOSGovernorStartupTemp-"};
    static readonly string[] Artifacts={"approved-run.txt","stage-control.exe","fixture.exe","startup-bootstrap.exe"};
    [StructLayout(LayoutKind.Sequential)]struct FT {public uint Low,High;internal ulong Value{get{return((ulong)High<<32)|Low;}}}
    [StructLayout(LayoutKind.Sequential)]struct MemoryStatus {public uint Length,Load;public ulong Total,Available,CommitTotal,CommitAvailable,VirtualTotal,VirtualAvailable,VirtualExtended;}
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]struct ProcessEntry {public uint Size,Usage,Pid;public UIntPtr Heap;public uint Module,Threads,ParentPid;public int Priority;public uint Flags;[MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)]public string Exe;}
    [StructLayout(LayoutKind.Sequential)]struct FileInfo {public uint Attrs;public FT Create,Access,Write;public uint Volume,High,Low,Links,IndexHigh,IndexLow;}
    [DllImport("kernel32.dll",SetLastError=true)][return:MarshalAs(UnmanagedType.Bool)]static extern bool GlobalMemoryStatusEx(ref MemoryStatus data);
    [DllImport("kernel32.dll")]static extern IntPtr GetCurrentThread();
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr CreateToolhelp32Snapshot(uint flags,uint pid);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)][return:MarshalAs(UnmanagedType.Bool)]static extern bool Process32FirstW(IntPtr snapshot,ref ProcessEntry entry);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)][return:MarshalAs(UnmanagedType.Bool)]static extern bool Process32NextW(IntPtr snapshot,ref ProcessEntry entry);
    [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr OpenProcess(uint access,bool inherit,uint pid);
    [DllImport("kernel32.dll",SetLastError=true)]static extern uint GetProcessId(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetProcessTimes(IntPtr h,out FT c,out FT e,out FT k,out FT u);
    [DllImport("kernel32.dll",SetLastError=true)]static extern uint WaitForSingleObject(IntPtr h,uint ms);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]static extern bool QueryFullProcessImageNameW(IntPtr h,uint flags,StringBuilder name,ref uint length);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]static extern bool WaitNamedPipeW(string name,uint timeout);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]static extern uint GetFileAttributesW(string name);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetFileInformationByHandle(SafeFileHandle h,out FileInfo i);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,StringBuilder name,uint size,uint flags);
    [DllImport("netapi32.dll",CharSet=CharSet.Unicode)]static extern uint NetUserGetInfo(string server,string name,uint level,out IntPtr value);
    [DllImport("netapi32.dll")]static extern uint NetApiBufferFree(IntPtr value);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]static extern IntPtr OpenSCManagerW(string machine,string database,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]static extern IntPtr OpenServiceW(IntPtr scm,string name,uint access);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool CloseServiceHandle(IntPtr h);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenThreadToken(IntPtr h,uint access,bool self,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenProcessToken(IntPtr process,uint access,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool GetTokenInformation(IntPtr token,uint kind,IntPtr data,uint size,out uint used);
    [DllImport("advapi32.dll")]static extern uint GetSecurityInfo(IntPtr handle,uint kind,uint info,out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr sd);
    [DllImport("advapi32.dll")]static extern uint GetSecurityDescriptorLength(IntPtr sd);
    [DllImport("kernel32.dll")]static extern IntPtr LocalFree(IntPtr p);

    static void Check(bool yes){if(!yes)throw new InvalidOperationException("exact run census HOLD");}
    static bool Good(IntPtr h){return h!=IntPtr.Zero&&h!=Invalid;}
    static bool Eq(string a,string b){return String.Equals(a,b,StringComparison.OrdinalIgnoreCase);}
    internal static bool ValidRun(string run){return run!=null&&Regex.IsMatch(run,@"\A[0-9a-f]{32}\z")&&run!=new string('0',32);}
    internal static bool Mode(string[] args){return args!=null&&args.Length==2&&(args[0]==Prestage||args[0]==Postrun)&&ValidRun(args[1]);}
    internal static bool ExactAbsence(uint attrs,int error){return attrs==UInt32.MaxValue&&error==2;}
    internal static bool ExactAbsentFacts(uint sam,int scm,int[] pipes){return sam==2221&&scm==1060&&pipes!=null&&pipes.Length==3&&pipes[0]==2&&pipes[1]==2&&pipes[2]==2;}
    internal static bool CandidateName(string name){foreach(string n in Names)if(Eq(n,name))return true;return false;}
    internal static bool CanonicalImage(string path,string basename){
        if(path==null||path.Length>4096||!Regex.IsMatch(path,@"\A[A-Za-z]:\\")||path.Substring(2).Contains(":"))return false;
        try{return Eq(Path.GetFullPath(path),path)&&Eq(Path.GetFileName(path),basename)&&CandidateName(basename);}catch(ArgumentException){return false;}catch(NotSupportedException){return false;}}
    internal sealed class Scope {
        internal readonly string Run,Program,Common,Launch,Temp;
        internal readonly string[] HistoricalRoots,RunRoots,Pipes;
        internal Scope(string run,string program,string common){
            Check(ValidRun(run)&&Regex.IsMatch(program??"",@"\A[A-Za-z]:\\Program Files\z")&&Regex.IsMatch(common??"",@"\A[A-Za-z]:\\ProgramData\z")&&Eq(Path.GetPathRoot(program),Path.GetPathRoot(common)));
            Run=run;Program=program;Common=common;Launch=Path.Combine(program,"AIOSGovernorW3BOBS8-"+run);Temp=Path.Combine(program,"AIOSGovernorW3BOBS8Temp-"+run);
            var historical=new List<string>();foreach(string prefix in DataPrefixes)historical.Add(Path.Combine(common,prefix+run));foreach(string prefix in LegacyProgramPrefixes)historical.Add(Path.Combine(program,prefix+run));HistoricalRoots=historical.ToArray();
            historical.Add(Launch);historical.Add(Temp);RunRoots=historical.ToArray();
            Pipes=new[]{@"\\.\pipe\aios-w3b-obs8-actor-"+run,@"\\.\pipe\aios-w3b-obs8-high-"+run,@"\\.\pipe\aios-governor-service-"+run};
        }
        // Exact run directory boundary plus exact known candidate basename. No
        // renamed executable or other historical run may be claimed absent.
        internal bool IsRunImage(string path,string basename){Check(CanonicalImage(path,basename));string dir=Path.GetDirectoryName(path);foreach(string root in RunRoots)if(Eq(root,dir)||dir.StartsWith(root+"\\",StringComparison.OrdinalIgnoreCase))return true;return false;}
    }
    internal sealed class Identity {
        internal readonly uint Pid;internal readonly ulong Birth;internal readonly string Path,Name,FileId;
        internal Identity(uint pid,ulong birth,string path,string name,string fileId){Check(pid>0&&birth>0&&CanonicalImage(path,name)&&Regex.IsMatch(fileId??"",@"\A[0-9a-f]{8}:[0-9a-f]{16}\z"));Pid=pid;Birth=birth;Path=path;Name=name;FileId=fileId;}
        internal bool Same(Identity other){return other!=null&&Pid==other.Pid&&Birth==other.Birth&&Eq(Path,other.Path)&&Eq(Name,other.Name)&&FileId==other.FileId;}
    }
    internal static bool SameCensus(IDictionary<uint,Identity> a,IDictionary<uint,Identity> b){
        if(a==null||b==null||a.Count!=b.Count)return false;foreach(var row in a){Identity other;if(row.Value==null||row.Key!=row.Value.Pid||!b.TryGetValue(row.Key,out other)||!row.Value.Same(other))return false;}return true;}
    static void Budget(Stopwatch clock){Check(clock.ElapsedMilliseconds<TotalBudgetMs);}
    static void Ram(){MemoryStatus data=new MemoryStatus();data.Length=(uint)Marshal.SizeOf(typeof(MemoryStatus));Check(GlobalMemoryStatusEx(ref data)&&data.Total>=8192*MiB&&data.Available<=data.Total&&data.CommitTotal>0&&data.CommitAvailable<=data.CommitTotal&&data.Load<=100&&data.Total-data.Available<=12732*MiB&&data.Available>=768*MiB&&data.CommitAvailable>=768*MiB);}
    static uint Scalar(IntPtr token,uint kind){IntPtr p=Marshal.AllocHGlobal(4);try{uint used;Check(GetTokenInformation(token,kind,p,4,out used)&&used==4);return unchecked((uint)Marshal.ReadInt32(p));}finally{Marshal.FreeHGlobal(p);}}
    static uint Integrity(IntPtr token){uint size;Check(!GetTokenInformation(token,25,IntPtr.Zero,0,out size)&&Marshal.GetLastWin32Error()==122&&size>=IntPtr.Size+12&&size<=4096);IntPtr p=Marshal.AllocHGlobal((int)size);
        try{uint used;Check(GetTokenInformation(token,25,p,size,out used)&&used<=size);return FixtureTokenGroups.ParseIntegrity(p,used);}finally{Marshal.FreeHGlobal(p);}}
    static void MediumRole(){IntPtr token;if(OpenThreadToken(GetCurrentThread(),8,true,out token)){CloseHandle(token);Check(false);}Check(Marshal.GetLastWin32Error()==1008);
        using(Process self=Process.GetCurrentProcess()){Check(IntPtr.Size==8&&self.SessionId>0&&OpenProcessToken(self.Handle,8,out token));try{using(WindowsIdentity id=new WindowsIdentity(token)){Check(id.User!=null&&Regex.IsMatch(id.User.Value,@"\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z")&&Scalar(token,8)==1&&Scalar(token,20)==0&&Scalar(token,18)==3&&Scalar(token,12)==(uint)self.SessionId&&Integrity(token)==8192&&!FixtureTokenGroups.HasEnabledAdministrator(token));}}finally{Check(CloseHandle(token));}}}
    static Scope NativeScope(string run){string root=Path.GetPathRoot(Environment.SystemDirectory);Check(!String.IsNullOrEmpty(root)&&Eq(Environment.SystemDirectory,Path.Combine(root,@"Windows\System32"))&&new DriveInfo(root).DriveType==DriveType.Fixed&&new DriveInfo(root).DriveFormat=="NTFS");
        string program=Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),common=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        Check(Eq(program,Path.Combine(root,"Program Files"))&&Eq(common,Path.Combine(root,"ProgramData")));InspectDirect(root,true,false);InspectDirect(program,true,false);InspectDirect(common,true,false);return new Scope(run,program,common);}
    static RawSecurityDescriptor Security(SafeFileHandle h){IntPtr owner,group,dacl,sacl,descriptor;Check(GetSecurityInfo(h.DangerousGetHandle(),1,5,out owner,out group,out dacl,out sacl,out descriptor)==0&&descriptor!=IntPtr.Zero);try{uint size=GetSecurityDescriptorLength(descriptor);Check(size>=20&&size<=65536);byte[] bytes=new byte[(int)size];Marshal.Copy(descriptor,bytes,0,bytes.Length);return new RawSecurityDescriptor(bytes,0);}finally{Check(LocalFree(descriptor)==IntPtr.Zero);}}
    static bool ProtectedAcl(RawSecurityDescriptor raw){if(raw==null||raw.Owner==null||raw.Owner.Value!="S-1-5-32-544"||(raw.ControlFlags&ControlFlags.DiscretionaryAclProtected)==0||raw.DiscretionaryAcl==null||raw.DiscretionaryAcl.Count!=3)return false;
        bool admins=false,system=false,users=false;foreach(GenericAce generic in raw.DiscretionaryAcl){CommonAce ace=generic as CommonAce;if(ace==null||ace.IsCallback||ace.AceType!=AceType.AccessAllowed||ace.AceFlags!=AceFlags.None||ace.SecurityIdentifier==null)return false;
            string sid=ace.SecurityIdentifier.Value;if(sid=="S-1-5-32-544"&&!admins&&ace.AccessMask==0x1f01ff)admins=true;else if(sid=="S-1-5-18"&&!system&&ace.AccessMask==0x1f01ff)system=true;else if(sid=="S-1-5-32-545"&&!users&&ace.AccessMask==0x1200a9)users=true;else return false;}return admins&&system&&users;}
    static string InspectDirect(string path,bool directory,bool protectedAcl){using(SafeFileHandle h=CreateFileW(path,0x20080,directory?3u:1u,IntPtr.Zero,3,0x00200000u|(directory?0x02000000u:0),IntPtr.Zero)){Check(h!=null&&!h.IsInvalid);FileInfo data;Check(GetFileInformationByHandle(h,out data)&&(data.Attrs&0x400)==0&&((data.Attrs&0x10)!=0)==directory&&(directory||data.Links==1)&&(data.IndexHigh!=0||data.IndexLow!=0));
            var finalName=new StringBuilder(4096);uint n=GetFinalPathNameByHandleW(h,finalName,4096,0);Check(n>0&&n<4096&&Eq(finalName.ToString(),@"\\?\"+path));if(protectedAcl)Check(ProtectedAcl(Security(h)));
            return data.Volume.ToString("x8",CultureInfo.InvariantCulture)+":"+data.IndexHigh.ToString("x8",CultureInfo.InvariantCulture)+data.IndexLow.ToString("x8",CultureInfo.InvariantCulture);}}
    static void Absent(string path){uint attrs=GetFileAttributesW(path);int error=Marshal.GetLastWin32Error();Check(ExactAbsence(attrs,error));}
    static Dictionary<string,string> Roots(Scope s,bool retained,Stopwatch clock){var ids=new Dictionary<string,string>(StringComparer.Ordinal);string drive=Path.GetPathRoot(s.Program);ids.Add(drive,InspectDirect(drive,true,false));ids.Add(s.Program,InspectDirect(s.Program,true,false));ids.Add(s.Common,InspectDirect(s.Common,true,false));foreach(string root in s.HistoricalRoots){Budget(clock);Absent(root);}
        if(!retained){Absent(s.Launch);Absent(s.Temp);return ids;}
        ids.Add(s.Launch,InspectDirect(s.Launch,true,true));ids.Add(s.Temp,InspectDirect(s.Temp,true,true));
        var names=new HashSet<string>(Artifacts,StringComparer.Ordinal);foreach(string file in Directory.EnumerateFileSystemEntries(s.Launch)){Check(names.Remove(Path.GetFileName(file)));Budget(clock);ids.Add(file,InspectDirect(file,false,true));}Check(names.Count==0);
        using(var entries=Directory.EnumerateFileSystemEntries(s.Temp).GetEnumerator())Check(!entries.MoveNext());
        return ids;
    }
    static bool SameRoots(Dictionary<string,string> a,Dictionary<string,string> b){if(a.Count!=b.Count)return false;foreach(var row in a){string other;if(!b.TryGetValue(row.Key,out other)||row.Value!=other)return false;}return true;}
    static void NonProcessFacts(Scope s,Stopwatch clock){Budget(clock);IntPtr net;uint account=NetUserGetInfo(null,"AGF"+s.Run.Substring(0,16),1,out net);if(net!=IntPtr.Zero)Check(NetApiBufferFree(net)==0);Budget(clock);
        IntPtr scm=OpenSCManagerW(null,null,1);Check(scm!=IntPtr.Zero);int service;try{IntPtr h=OpenServiceW(scm,"AIOSGovernorFixture-"+s.Run,4);int error=Marshal.GetLastWin32Error();if(h!=IntPtr.Zero){Check(CloseServiceHandle(h));service=0;}else service=error;}finally{Check(CloseServiceHandle(scm));}
        int[] pipes=new int[3];for(int i=0;i<pipes.Length;i++){Budget(clock);bool found=WaitNamedPipeW(s.Pipes[i],1);int error=Marshal.GetLastWin32Error();pipes[i]=found?0:error;}Check(ExactAbsentFacts(account,service,pipes));Budget(clock);}
    static ulong Birth(IntPtr h,uint pid){FT c=new FT(),e=new FT(),k=new FT(),u=new FT();Check(Good(h)&&GetProcessId(h)==pid&&GetProcessTimes(h,out c,out e,out k,out u)&&c.Value!=0&&WaitForSingleObject(h,0)==258);return c.Value;}
    static Identity Observe(IntPtr h,uint pid,string basename){ulong birth=Birth(h,pid);var path=new StringBuilder(4096);uint size=4096;Check(QueryFullProcessImageNameW(h,0,path,ref size)&&size>0&&size<4096&&Birth(h,pid)==birth);string image=path.ToString();Check(CanonicalImage(image,basename));string directId=InspectDirect(image,false,false);Check(Birth(h,pid)==birth);return new Identity(pid,birth,image,basename,directId);}
    sealed class Census : IDisposable {
        internal readonly Dictionary<uint,Identity> Facts=new Dictionary<uint,Identity>();readonly Dictionary<uint,IntPtr> handles=new Dictionary<uint,IntPtr>();
        internal void Add(uint pid,string name,Scope s){Check(!handles.ContainsKey(pid));IntPtr h=OpenProcess(0x101000,false,pid);Check(Good(h));bool kept=false;try{Identity row=Observe(h,pid,name);Check(!s.IsRunImage(row.Path,row.Name));Facts.Add(pid,row);handles.Add(pid,h);kept=true;}finally{if(!kept)Check(CloseHandle(h));}}
        internal void Recheck(Stopwatch clock){foreach(var row in Facts){Budget(clock);Check(row.Value.Same(Observe(handles[row.Key],row.Key,row.Value.Name)));}}
        public void Dispose(){bool ok=true;foreach(IntPtr h in handles.Values){if(!CloseHandle(h))ok=false;}handles.Clear();Check(ok);}
    }
    static Census Capture(Scope s,Stopwatch total){Budget(total);IntPtr snapshot=CreateToolhelp32Snapshot(2,0);Check(Good(snapshot));var result=new Census();bool complete=false;var clock=Stopwatch.StartNew();
        try{try{var e=new ProcessEntry{Size=(uint)Marshal.SizeOf(typeof(ProcessEntry))};Check(Process32FirstW(snapshot,ref e));int count=0;
                while(true){Budget(total);Check(++count<=65536&&clock.ElapsedMilliseconds<CensusBudgetMs&&!String.IsNullOrEmpty(e.Exe));if(CandidateName(e.Exe))result.Add(e.Pid,e.Exe,s);
                    e.Size=(uint)Marshal.SizeOf(typeof(ProcessEntry));if(!Process32NextW(snapshot,ref e)){Check(Marshal.GetLastWin32Error()==18);break;}}
            }finally{Check(CloseHandle(snapshot));}Check(clock.ElapsedMilliseconds<CensusBudgetMs);result.Recheck(total);Check(clock.ElapsedMilliseconds<CensusBudgetMs);complete=true;return result;
        }finally{if(!complete)result.Dispose();}}
    internal static int Main(string[] args){if(!Mode(args))return 2;try{var clock=Stopwatch.StartNew();MediumRole();Ram();Budget(clock);var s=NativeScope(args[1]);bool retained=args[0]==Postrun;int candidates;
            NonProcessFacts(s,clock);var roots=Roots(s,retained,clock);
            using(var first=Capture(s,clock)){NonProcessFacts(s,clock);var secondRoots=Roots(s,retained,clock);using(var second=Capture(s,clock)){Check(SameCensus(first.Facts,second.Facts)&&SameRoots(roots,secondRoots));NonProcessFacts(s,clock);first.Recheck(clock);second.Recheck(clock);Check(SameRoots(secondRoots,Roots(s,retained,clock)));Ram();MediumRole();Budget(clock);candidates=first.Facts.Count;}}
            Budget(clock);Console.WriteLine("{\"schema\":1,\"run\":\""+s.Run+"\",\"scope\":\""+args[0]+"\",\"exact_run_census_observed\":true,\"candidate_images\":"+candidates.ToString(CultureInfo.InvariantCulture)+",\"run_processes\":0,\"three_scoped_pipes_absent\":true,\"exact_account_service_absent\":true,\"historical_roots_absent\":true,\"dedicated_roots_retained\":"+(retained?"true":"false")+",\"artifact_digests_verified\":false,\"medium_role_verified\":true,\"ram_guard_passed\":true,\"elapsed_ms\":"+clock.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture)+",\"inventory_verified\":false,\"authorizes_dispatch\":false,\"decision\":\"HOLD\"}");return 0;
        }catch(Exception){Console.WriteLine("{\"exact_run_census_observed\":false,\"inventory_verified\":false,\"authorizes_dispatch\":false,\"decision\":\"HOLD\"}");return 47;}}
}
