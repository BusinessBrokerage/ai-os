// Source-only primitive for one separately authorized disposable denied account.
// No entry point; an independently reviewed elevated controller owns invocation.
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Collections.Generic;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

public sealed class DisposableDeniedAccount : IDisposable {
    const uint QuerySync=0x101000, TokenQuery=8, UsersInfo=0, MoreData=234;
    const uint UserNotFound=2221, MemberInAlias=1378, JobMemory=64*1024*1024;
    static readonly IntPtr Invalid=new IntPtr(-1);
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct User1 { public string name; public IntPtr password; public uint passwordAge,priv; public string home,comment; public uint flags; public string script; }
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct User23 {public string name,fullName,comment;public uint flags;public IntPtr sid;}
    [StructLayout(LayoutKind.Sequential)] struct Group0 {public IntPtr sid;}
    [StructLayout(LayoutKind.Sequential)] struct SA {public int size;public IntPtr sd;public int inherit;}
    [StructLayout(LayoutKind.Sequential)] struct FT {public uint low,high;public ulong Value{get{return ((ulong)high<<32)|low;}}}
    [StructLayout(LayoutKind.Sequential)] struct FileInfoNative {public uint attributes;public FT create,access,write;public uint volume,sizeHigh,sizeLow,links,indexHigh,indexLow;}
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct Startup {public int cb;public string reserved,desktop,title;public uint x,y,xSize,ySize,xCount,yCount,fill,flags;public ushort show,reserved2;public IntPtr reservedPtr,input,output,error;}
    [StructLayout(LayoutKind.Sequential)] struct ProcessInfo {public IntPtr process,thread;public uint pid,tid;}
    [StructLayout(LayoutKind.Sequential)] struct BasicLimits {public long processTime,jobTime;public uint flags;public UIntPtr minWS,maxWS;public uint activeLimit;public UIntPtr affinity;public uint priority,scheduling;}
    [StructLayout(LayoutKind.Sequential)] struct IoCounters {public ulong readOps,writeOps,otherOps,readBytes,writeBytes,otherBytes;}
    [StructLayout(LayoutKind.Sequential)] struct ExtendedLimits {public BasicLimits basic;public IoCounters io;public UIntPtr processMemory,jobMemory,peakProcess,peakJob;}
    [StructLayout(LayoutKind.Sequential)] struct Accounting {public long totalUser,totalKernel,periodUser,periodKernel;public uint faults,total,active,terminated;}
    [DllImport("netapi32.dll",CharSet=CharSet.Unicode)] static extern uint NetUserAdd(string server,uint level,ref User1 info,out uint badParameter);
    [DllImport("netapi32.dll",CharSet=CharSet.Unicode)] static extern uint NetUserGetInfo(string server,string user,uint level,out IntPtr buffer);
    [DllImport("netapi32.dll",CharSet=CharSet.Unicode)] static extern uint NetUserDel(string server,string user);
    [DllImport("netapi32.dll",CharSet=CharSet.Unicode)] static extern uint NetLocalGroupAddMembers(string server,string group,uint level,ref Group0 member,uint count);
    [DllImport("netapi32.dll",CharSet=CharSet.Unicode)] static extern uint NetUserGetLocalGroups(string server,string user,uint level,uint flags,out IntPtr buffer,uint maximum,out uint entries,out uint total);
    [DllImport("netapi32.dll")] static extern uint NetApiBufferFree(IntPtr buffer);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool LookupAccountNameW(string system,string account,byte[] sid,ref uint sidSize,StringBuilder domain,ref uint domainSize,out int use);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateProcessWithLogonW(string user,string domain,IntPtr password,uint logonFlags,string application,StringBuilder command,uint flags,IntPtr environment,string currentDirectory,ref Startup startup,out ProcessInfo info);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr h,uint access,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetTokenInformation(IntPtr token,uint kind,out uint value,uint length,out uint returned);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)] static extern uint GetProcessId(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetProcessTimes(IntPtr h,out FT create,out FT exit,out FT kernel,out FT user);
    [DllImport("kernel32.dll",SetLastError=true)] static extern uint WaitForSingleObject(IntPtr h,uint milliseconds);
    [DllImport("kernel32.dll",SetLastError=true)] static extern uint ResumeThread(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool TerminateProcess(IntPtr h,uint code);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateJobObjectW(IntPtr attributes,string name);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job,int kind,ref ExtendedLimits limits,uint size);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool QueryInformationJobObject(IntPtr job,int kind,out Accounting accounting,uint size,out uint returned);
    [DllImport("kernel32.dll",EntryPoint="QueryInformationJobObject",SetLastError=true)] static extern bool QueryJobLimits(IntPtr job,int kind,out ExtendedLimits limits,uint size,out uint returned);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool TerminateJobObject(IntPtr job,uint code);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr process,out uint code);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool CreatePipe(out IntPtr read,out IntPtr write,ref SA sa,uint size);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetHandleInformation(IntPtr h,uint mask,uint flags);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool PeekNamedPipe(IntPtr h,IntPtr buffer,uint size,IntPtr read,out uint available,IntPtr left);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool ReadFile(IntPtr h,byte[] buffer,uint size,out uint read,IntPtr overlap);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateFileW(string path,uint access,uint share,ref SA sa,uint disposition,uint flags,IntPtr template);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool IsValidSid(IntPtr sid);
    [DllImport("advapi32.dll")] static extern uint GetLengthSid(IntPtr sid);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string s,uint version,out IntPtr sd,out uint size);
    [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(IntPtr handle,uint kind,uint info,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl,out IntPtr descriptor);
    [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,EntryPoint="CreateFileW",SetLastError=true)] static extern IntPtr OpenObject(string path,uint access,uint share,IntPtr sa,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(IntPtr h,out FileInfoNative info);

    readonly string run,name,comment,users;
    RecoveryJournal journal;
    bool sidPinned,cleanupRecorded;
    SecureString password;
    string sid;
    bool accountCreated,accountRemoved,usersProvisioned,jobAssigned,launched,resumed,processCreated,cleanupAttempted,processCleanupVerified;
    IntPtr process,thread,job,outputRead;
    uint pid;
    ulong birth;
    public string Name {get{return name;}} public string Sid {get{return sid;}} public uint Pid {get{return pid;}} public ulong Birth {get{return birth;}}
    public bool AccountRemoved {get{return accountRemoved;}} public bool ProcessCleanupVerified {get{return processCleanupVerified;}}
    static void Check(bool ok,string reason){if(!ok)throw new InvalidOperationException(reason);}
    static bool Run(string s){return s!=null&&Regex.IsMatch(s,"\\A[0-9a-f]{32}\\z");}
    // Fixed run-scoped admin-only journal, independent of the later staged
    // service tree (its ACL needs the denied SID, not yet available).
    static string JournalRoot(string run){Check(Run(run),"invalid journal run");string baseDir=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);Check(Regex.IsMatch(baseDir,"\\A[A-Za-z]:\\\\")&&!baseDir.StartsWith(@"\\"),"invalid journal root");return Path.Combine(baseDir,"AIOSGovernorAccountJournal-"+run);}
    const string JournalDirAcl="O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    const string JournalFileAcl="O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
    static string ObjectIdentity(IntPtr handle,bool directory){FileInfoNative fi;Check(GetFileInformationByHandle(handle,out fi)&&(fi.attributes&0x400)==0&&((fi.attributes&0x10)!=0)==directory&&(directory||fi.links==1),"journal object identity unavailable");ulong index=((ulong)fi.indexHigh<<32)|fi.indexLow;Check(index!=0,"journal file ID unavailable");return fi.volume.ToString("x8",CultureInfo.InvariantCulture)+":"+index.ToString("x16",CultureInfo.InvariantCulture);}
    static string AceKey(GenericAce ace){byte[] b=new byte[ace.BinaryLength];ace.GetBinaryForm(b,0);return Convert.ToBase64String(b);}
    static void CheckJournalAcl(IntPtr handle,string expected){IntPtr descriptor;Check(GetSecurityInfo(handle,1,5,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,out descriptor)==0&&descriptor!=IntPtr.Zero,"journal ACL unavailable");try{uint size=GetSecurityDescriptorLength(descriptor);Check(size>0&&size<=65536,"journal ACL size invalid");byte[] b=new byte[size];Marshal.Copy(descriptor,b,0,b.Length);RawSecurityDescriptor actual=new RawSecurityDescriptor(b,0),wanted=new RawSecurityDescriptor(expected);Check(actual.Owner!=null&&actual.Owner.Equals(wanted.Owner)&&(actual.ControlFlags&ControlFlags.DiscretionaryAclProtected)!=0&&actual.DiscretionaryAcl!=null&&actual.DiscretionaryAcl.Count==wanted.DiscretionaryAcl.Count,"journal owner/DACL mismatch");List<string> a=new List<string>(),w=new List<string>();foreach(GenericAce ace in actual.DiscretionaryAcl)a.Add(AceKey(ace));foreach(GenericAce ace in wanted.DiscretionaryAcl)w.Add(AceKey(ace));a.Sort(StringComparer.Ordinal);w.Sort(StringComparer.Ordinal);Check(String.Join("|",a.ToArray())==String.Join("|",w.ToArray()),"journal exact DACL mismatch");}finally{LocalFree(descriptor);}}
    static IntPtr OpenJournalDirectory(string run){string path=JournalRoot(run);CheckAncestors(path);IntPtr handle=OpenObject(path,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);Check(handle!=Invalid&&handle!=IntPtr.Zero,"journal directory unavailable");try{CheckJournalAcl(handle,JournalDirAcl);ObjectIdentity(handle,true);return handle;}catch{CloseHandle(handle);throw;}}
    // Read-only observation for the controller's independently retained pin.
    public static string ObserveJournalIdentity(string run){IntPtr h=OpenJournalDirectory(run);try{return ObjectIdentity(h,true);}finally{CloseHandle(h);}}
    // Pure state/schema guard for the bounded append-only fixture receipts.
    // This is not a recovery authorization; an unpinned account remains HOLD.
    internal static bool ValidReceiptTransition(string previous,string previousSid,uint previousPid,ulong previousBirth,string next,string nextSid,uint nextPid,ulong nextBirth){
        bool localSid=nextSid!=null&&nextSid.Length<=80&&Regex.IsMatch(nextSid,"\\AS-1-5-21-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)\\z");
        if(localSid){uint value;string[] parts=nextSid.Split('-');for(int i=4;i<parts.Length;i++)if(!UInt32.TryParse(parts[i],NumberStyles.None,CultureInfo.InvariantCulture,out value))return false;}
        bool empty=nextSid==null&&nextPid==0&&nextBirth==0;
        if(previous==null)return previousSid==null&&previousPid==0&&previousBirth==0&&next=="account-intent"&&empty;
        if(previous=="account-intent")return previousSid==null&&previousPid==0&&previousBirth==0&&next=="account-added"&&empty;
        if(previous=="account-added")return previousSid==null&&previousPid==0&&previousBirth==0&&next=="account-pinned"&&localSid&&nextPid==0&&nextBirth==0;
        if(!localSid||previousSid!=nextSid)return false;
        if(previous=="account-pinned")return previousPid==0&&previousBirth==0&&(next=="launch-intent"||next=="process-cleaned")&&nextPid==0&&nextBirth==0;
        if(previous=="launch-intent")return previousPid==0&&previousBirth==0&&((next=="launch-pinned"&&nextPid>0&&nextBirth>0)||(next=="process-cleaned"&&nextPid==0&&nextBirth==0));
        if(previous=="launch-pinned")return previousPid>0&&previousBirth>0&&next=="process-cleaned"&&nextPid==previousPid&&nextBirth==previousBirth;
        if(previous=="process-cleaned")return (previousPid==0)==(previousBirth==0)&&next=="account-remove-intent"&&nextPid==previousPid&&nextBirth==previousBirth;
        if(previous=="account-remove-intent")return (previousPid==0)==(previousBirth==0)&&next=="account-removed"&&nextPid==previousPid&&nextBirth==previousBirth;
        return false;
    }
    // Account-only archive acceptance is distinct from a failed launch with no
    // PID. Keep the same canonical receipt validator for all callers.
    internal static bool ValidAccountOnlyReceiptAt(int index,string expectedSid,string state,string sid,uint pid,ulong birth){
        string[] order={"account-intent","account-added","account-pinned","process-cleaned","account-remove-intent","account-removed"};
        if(index<0||index>=order.Length||expectedSid==null||state!=order[index]||pid!=0||birth!=0||sid!=(index<2?null:expectedSid))return false;
        return ValidReceiptTransition(index==0?null:order[index-1],index<3?null:expectedSid,0,0,state,sid,pid,birth);
    }
    sealed class RecoveryJournal : IDisposable {
        readonly string run,path,identity;IntPtr directory;readonly Dictionary<string,string> files=new Dictionary<string,string>();string state,lastSid;uint lastPid;ulong lastBirth;internal readonly uint ControllerPid;internal readonly ulong ControllerBirth;
        internal RecoveryJournal(string r,string expected){run=r;path=JournalRoot(r);Check(Regex.IsMatch(expected??"","\\A[0-9a-f]{8}:[0-9a-f]{16}\\z"),"explicit journal identity pin required");directory=OpenJournalDirectory(r);try{identity=ObjectIdentity(directory,true);Check(identity==expected&&Directory.GetFileSystemEntries(path).Length==0,"journal pin mismatch or existing recovery evidence");using(Process self=Process.GetCurrentProcess()){ControllerPid=(uint)self.Id;FT c=new FT(),e=new FT(),k=new FT(),u=new FT();Check(GetProcessId(self.Handle)==ControllerPid&&GetProcessTimes(self.Handle,out c,out e,out k,out u)&&c.Value!=0,"controller identity unavailable");ControllerBirth=c.Value;}}catch{CloseHandle(directory);directory=IntPtr.Zero;throw;}}
        internal void Verify(){Check(directory!=IntPtr.Zero&&ObjectIdentity(directory,true)==identity,"retained journal identity changed");CheckJournalAcl(directory,JournalDirAcl);IntPtr named=OpenJournalDirectory(run);try{Check(ObjectIdentity(named,true)==identity,"journal path replaced");}finally{CloseHandle(named);}string[] entries=Directory.GetFileSystemEntries(path);Check(entries.Length==files.Count,"unexpected or missing journal receipts");foreach(string entry in entries){string filename=Path.GetFileName(entry);string pin;Check(files.TryGetValue(filename,out pin),"unknown journal receipt");IntPtr handle=OpenObject(entry,0x80020080,1,IntPtr.Zero,3,0x00200000,IntPtr.Zero);Check(handle!=Invalid&&handle!=IntPtr.Zero,"journal receipt unavailable");using(FileStream f=new FileStream(new SafeFileHandle(handle,true),FileAccess.Read)){CheckJournalAcl(handle,JournalFileAcl);Check(f.Length>0&&f.Length<=4096&&ObjectIdentity(handle,false)+":"+Hash(f)==pin,"journal receipt identity/content changed");}}}
        internal void VerifyUnlaunchedPin(string expectedSid,string expectedIdentity){
            Check(identity==expectedIdentity&&state=="account-pinned"&&lastSid==expectedSid&&lastPid==0&&lastBirth==0&&
                files.Count==3&&files.ContainsKey("account-intent.json")&&files.ContainsKey("account-added.json")&&files.ContainsKey("account-pinned.json"),"unlaunched account ownership journal mismatch");
            using(Process self=Process.GetCurrentProcess()){
                FT c=new FT(),e=new FT(),k=new FT(),u=new FT();
                Check(GetProcessId(self.Handle)==ControllerPid&&GetProcessTimes(self.Handle,out c,out e,out k,out u)&&c.Value==ControllerBirth,"journal controller identity changed");
            }
            Verify();
        }
        internal void Write(string state,string body,string nextSid,uint nextPid,ulong nextBirth){Verify();Check(ValidReceiptTransition(this.state,lastSid,lastPid,lastBirth,state,nextSid,nextPid,nextBirth),"invalid journal state transition");Check(Regex.IsMatch(state,"\\A(account-intent|account-added|account-pinned|launch-intent|launch-pinned|process-cleaned|account-remove-intent|account-removed)\\z"),"unknown journal state");string name=state+".json";Check(!files.ContainsKey(name),"duplicate journal state");byte[] bytes=Encoding.UTF8.GetBytes(body+"\n");Check(bytes.Length>0&&bytes.Length<=4096,"journal receipt exceeds bound");IntPtr sd;uint size;Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(JournalFileAcl,1,out sd,out size),"journal receipt ACL unavailable");IntPtr handle=Invalid;try{SA sa=new SA{size=Marshal.SizeOf(typeof(SA)),sd=sd,inherit=0};handle=CreateFileW(Path.Combine(path,name),0xc0020080,1,ref sa,1,0x80000000|0x00200000,IntPtr.Zero);Check(handle!=Invalid&&handle!=IntPtr.Zero,"exclusive journal receipt creation failed");using(FileStream f=new FileStream(new SafeFileHandle(handle,true),FileAccess.ReadWrite)){CheckJournalAcl(handle,JournalFileAcl);string pin=ObjectIdentity(handle,false);f.Write(bytes,0,bytes.Length);f.Flush(true);f.Position=0;files.Add(name,pin+":"+Hash(f));}handle=Invalid;}finally{LocalFree(sd);}Verify();this.state=state;lastSid=nextSid;lastPid=nextPid;lastBirth=nextBirth;}
        internal string Identity{get{return identity;}}
        public void Dispose(){if(directory!=IntPtr.Zero){CloseHandle(directory);directory=IntPtr.Zero;}}
    }
    static string Quote(string text){Check(text!=null&&Regex.IsMatch(text,"\\A[A-Za-z0-9._: -]+\\z"),"invalid journal field");return "\""+text+"\"";}
    void Record(string state){Check(journal!=null,"protected recovery journal required");string body="{\"schema\":1,\"run\":"+Quote(run)+",\"name\":"+Quote(name)+",\"comment\":"+Quote(comment)+",\"machine\":"+Quote(Environment.MachineName)+",\"journal_identity\":"+Quote(journal.Identity)+",\"controller_pid\":"+journal.ControllerPid.ToString(CultureInfo.InvariantCulture)+",\"controller_birth_filetime\":"+journal.ControllerBirth.ToString(CultureInfo.InvariantCulture)+",\"state\":"+Quote(state)+",\"sid\":"+(sidPinned||state=="account-pinned"?Quote(sid):"null")+",\"pid\":"+pid.ToString(CultureInfo.InvariantCulture)+",\"birth_filetime\":"+birth.ToString(CultureInfo.InvariantCulture)+",\"authorizes_dispatch\":false}";journal.Write(state,body,sidPinned||state=="account-pinned"?sid:null,pid,birth);}
    string DirectSamSid(){IntPtr b;uint rc=NetUserGetInfo(null,name,23,out b);Check(rc==0&&b!=IntPtr.Zero,"direct local SAM SID unavailable");try{User23 info=(User23)Marshal.PtrToStructure(b,typeof(User23));Check(info.name==name&&info.comment==comment&&(info.flags&0x200)!=0&&info.sid!=IntPtr.Zero&&IsValidSid(info.sid),"direct SAM identity mismatch");uint n=GetLengthSid(info.sid);Check(n>=8&&n<=68,"SAM SID length invalid");byte[] bytes=new byte[n];Marshal.Copy(info.sid,bytes,0,bytes.Length);return new SecurityIdentifier(bytes,0).Value;}finally{NetApiBufferFree(b);}}
    static string UsersName(){string value=new SecurityIdentifier("S-1-5-32-545").Translate(typeof(NTAccount)).Value;int split=value.LastIndexOf('\\');Check(split>0&&split+1<value.Length,"local Users name unavailable");return value.Substring(split+1);}
    static SecureString NewPassword(){byte[] random=new byte[32];const string alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%_-+";SecureString value=new SecureString();try{using(RandomNumberGenerator rng=RandomNumberGenerator.Create())rng.GetBytes(random);value.AppendChar('A');value.AppendChar('a');value.AppendChar('1');value.AppendChar('!');foreach(byte b in random)value.AppendChar(alphabet[b%alphabet.Length]);value.MakeReadOnly();return value;}catch{value.Dispose();throw;}finally{Array.Clear(random,0,random.Length);}}
    DisposableDeniedAccount(string r){run=r;name="AGF"+r.Substring(0,16);comment="AIOS disposable fixture "+r;users=UsersName();password=NewPassword();}
    static string LookupLocalSid(string user){
        string account=Environment.MachineName+"\\"+user;uint size=0,ds=0;int use;
        Check(!LookupAccountNameW(null,account,null,ref size,null,ref ds,out use)&&Marshal.GetLastWin32Error()==122&&size>=8&&size<=68&&ds>0&&ds<=256,"local SID sizing unavailable");byte[] raw=new byte[size];StringBuilder domain=new StringBuilder((int)ds);
        Check(LookupAccountNameW(null,account,raw,ref size,domain,ref ds,out use)&&use==1&&String.Equals(domain.ToString(),Environment.MachineName,StringComparison.OrdinalIgnoreCase),"exact local SID unavailable");return new SecurityIdentifier(raw,0).Value;
    }
    static User1 ReadUser(string user){IntPtr b;uint rc=NetUserGetInfo(null,user,1,out b);Check(rc==0&&b!=IntPtr.Zero,"local user metadata unavailable");try{return (User1)Marshal.PtrToStructure(b,typeof(User1));}finally{NetApiBufferFree(b);}}
    // A freshly created local SAM account with no groups can report privilege 0.
    // Never interpret that state as a usable standard account.
    internal static bool AccountMembershipMatches(uint privilege,string[] groups,string usersName,bool allowUnassigned){
        if(groups==null||String.IsNullOrEmpty(usersName))return false;
        if(groups.Length==0)return allowUnassigned&&privilege==0;
        return privilege==1&&groups.Length==1&&String.Equals(groups[0],usersName,StringComparison.OrdinalIgnoreCase);
    }
    void CheckAccountIdentity(){Check(accountCreated&&!accountRemoved&&sidPinned&&sid!=null&&LookupLocalSid(name)==sid&&DirectSamSid()==sid,"owned account SID mismatch");}
    string[] CheckAccount(bool allowUnassigned=false){
        CheckAccountIdentity();User1 info=ReadUser(name);
        Check(String.Equals(info.name,name,StringComparison.OrdinalIgnoreCase)&&info.comment==comment&&(info.flags&0x200)!=0&&(info.flags&2)==0,"owned account metadata mismatch");
        string[] groups=Groups();Check(AccountMembershipMatches(info.priv,groups,users,allowUnassigned),"owned account privilege/group state mismatch");
        CheckAccountIdentity();return groups;
    }
    string[] Groups(){IntPtr b;uint count,total;uint rc=NetUserGetLocalGroups(null,name,UsersInfo,1,out b,4096,out count,out total);try{Check(rc==0&&count==total&&count<=32&&(count==0||b!=IntPtr.Zero),"local group inventory unavailable");string[] g=new string[count];for(int i=0;i<g.Length;i++){IntPtr p=Marshal.ReadIntPtr(b,i*IntPtr.Size);Check(p!=IntPtr.Zero,"local group entry unavailable");g[i]=Marshal.PtrToStringUni(p);}return g;}finally{if(b!=IntPtr.Zero)NetApiBufferFree(b);}}
    void EnsureUsersOnly(){
        Check(!usersProvisioned&&!launched&&!processCreated,"invalid account provisioning state");
        journal.Verify();string[] groups=CheckAccount(true);
        if(groups.Length==0){
            SecurityIdentifier id=new SecurityIdentifier(sid);byte[] raw=new byte[id.BinaryLength];id.GetBinaryForm(raw,0);IntPtr p=Marshal.AllocHGlobal(raw.Length);
            try{Marshal.Copy(raw,0,p,raw.Length);Group0 member=new Group0{sid=p};uint rc=NetLocalGroupAddMembers(null,users,0,ref member,1);Check(rc==0||rc==MemberInAlias,"local Users membership failed");}
            finally{Marshal.FreeHGlobal(p);}
        }
        CheckAccount();usersProvisioned=true;
    }
    void CheckNoProfile(){
        // Profile metadata only, not profile contents. Reject inaccessible or
        // unexpected state rather than loading/removing any profile.
        using(RegistryKey hklm=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64))
        using(RegistryKey profiles=hklm.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",false)){
            Check(profiles!=null,"profile metadata unavailable");object configured=profiles.GetValue("ProfilesDirectory",null,RegistryValueOptions.DoNotExpandEnvironmentNames);
            Check(configured is string,"profile directory unavailable");string directory=Environment.ExpandEnvironmentVariables((string)configured);
            Check(Regex.IsMatch(directory,"\\A[A-Za-z]:\\\\")&&!directory.StartsWith(@"\\"),"invalid local profile directory");
            directory=Path.GetFullPath(directory);CheckAncestors(directory);
            Check(Directory.GetFileSystemEntries(directory,name+"*",SearchOption.TopDirectoryOnly).Length==0,"fixture profile path already exists");
            if(sid!=null)using(RegistryKey existing=profiles.OpenSubKey(sid,false)){Check(existing==null,"fixture profile registration exists");}
        }
        if(sid!=null)using(RegistryKey usersKey=RegistryKey.OpenBaseKey(RegistryHive.Users,RegistryView.Registry64)){
            using(RegistryKey hive=usersKey.OpenSubKey(sid,false)){Check(hive==null,"fixture user hive loaded");}
            using(RegistryKey classes=usersKey.OpenSubKey(sid+"_Classes",false)){Check(classes==null,"fixture user classes hive loaded");}
        }
    }
    public static DisposableDeniedAccount Create(string run,string expectedJournalIdentity){Check(Run(run)&&Environment.GetEnvironmentVariable("AIOS_GOVERNOR_ACCOUNT_FIXTURE")==run,"explicit fixture account run opt-in required");using(WindowsIdentity current=WindowsIdentity.GetCurrent()){Check(new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator),"elevated reviewed controller required");}DisposableDeniedAccount a=new DisposableDeniedAccount(run);
        try{a.journal=new RecoveryJournal(run,expectedJournalIdentity);IntPtr check;uint exists=NetUserGetInfo(null,a.name,1,out check);if(check!=IntPtr.Zero)NetApiBufferFree(check);Check(exists==UserNotFound,"fixture account already exists or unavailable");a.CheckNoProfile();a.Record("account-intent");IntPtr plain=Marshal.SecureStringToGlobalAllocUnicode(a.password);try{User1 info=new User1{name=a.name,password=plain,priv=1,comment=a.comment,flags=0x201};uint bad;Check(NetUserAdd(null,1,ref info,out bad)==0,"fixture account creation failed");a.accountCreated=true;}finally{Marshal.ZeroFreeGlobalAllocUnicode(plain);}a.Record("account-added");a.sid=a.DirectSamSid();Check(a.sid==LookupLocalSid(a.name),"independent account SID mismatch");a.Record("account-pinned");a.sidPinned=true;a.EnsureUsersOnly();a.CheckNoProfile();return a;}
        catch{try{if(a.accountCreated&&a.sidPinned){a.CleanupOwnedProcess();a.RemoveVerifiedAccount();}}finally{a.password.Dispose();a.password=null;if(a.journal!=null){a.journal.Dispose();a.journal=null;}}throw;}
    }
    static string Root(string run){Check(Run(run),"invalid fixture run");string baseDir=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);Check(Regex.IsMatch(baseDir,"\\A[A-Za-z]:\\\\")&&!baseDir.StartsWith(@"\\"),"invalid local data path");return Path.Combine(baseDir,"AIOSGovernorFixture-"+run);}
    static void CheckAncestors(string path){for(DirectoryInfo d=new DirectoryInfo(path);d!=null;d=d.Parent)Check((d.Attributes&(FileAttributes.Directory|FileAttributes.ReparsePoint))==FileAttributes.Directory,"unsafe fixture executable ancestor");}
    static string Hash(FileStream f){using(SHA256 hash=SHA256.Create()){return BitConverter.ToString(hash.ComputeHash(f)).Replace("-","").ToLowerInvariant();}}
    void ObserveOwned(){Check(process!=IntPtr.Zero&&pid>0&&GetProcessId(process)==pid&&WaitForSingleObject(process,0)==258,"owned denied process unavailable");FT c=new FT(),e=new FT(),k=new FT(),u=new FT();Check(GetProcessTimes(process,out c,out e,out k,out u)&&c.Value>0&&(birth==0||birth==c.Value),"owned denied process birth mismatch");IntPtr token;Check(OpenProcessToken(process,TokenQuery,out token),"denied token unavailable");try{using(WindowsIdentity id=new WindowsIdentity(token)){Check(id.User!=null&&id.User.Value==sid&&!FixtureTokenGroups.HasEnabledAdministrator(token),"denied token is not exact standard account");}uint elev,size;Check(GetTokenInformation(token,20,out elev,4,out size)&&size==4&&elev==0,"denied token elevation mismatch");}finally{CloseHandle(token);}birth=c.Value;Check(GetProcessId(process)==pid&&WaitForSingleObject(process,0)==258,"owned denied process changed");}
    void RequireUnlaunchedState(){
        Check(accountCreated&&!accountRemoved&&sidPinned&&journal!=null&&password!=null&&!launched&&!resumed&&!jobAssigned&&!processCreated&&
            !cleanupAttempted&&!processCleanupVerified&&!cleanupRecorded&&pid==0&&birth==0&&process==IntPtr.Zero&&thread==IntPtr.Zero&&job==IntPtr.Zero&&outputRead==IntPtr.Zero,"account-only lifecycle is not unlaunched");
    }
    // W3-A observation only: validate the retained, independently pinned
    // account before cleanup, without invoking EnsureUsersOnly (may mutate).
    public void VerifyUnlaunchedAccount(string expectedSid,string expectedJournalIdentity){
        Check(ValidReceiptTransition("account-added",null,0,0,"account-pinned",expectedSid,0,0)&&sid==expectedSid&&
            Regex.IsMatch(expectedJournalIdentity??"","\\A[0-9a-f]{8}:[0-9a-f]{16}\\z"),"independent account/journal pin required");
        RequireUnlaunchedState();
        journal.VerifyUnlaunchedPin(expectedSid,expectedJournalIdentity);
        Check(usersProvisioned,"account provisioning incomplete");CheckAccount();
        CheckNoProfile();
        // Bracket all observations with a second identity, group, profile and
        // retained receipt check. This proves no authority or host inventory.
        CheckAccount();
        CheckNoProfile();journal.VerifyUnlaunchedPin(expectedSid,expectedJournalIdentity);RequireUnlaunchedState();
    }
    public void LaunchDenied(string expectedSha256){Check(!launched&&!accountRemoved&&password!=null&&Regex.IsMatch(expectedSha256??"","\\A[0-9a-f]{64}\\z"),"invalid one-shot denied launch request");Check(sidPinned&&journal!=null,"durable account SID pin required");journal.Verify();Check(usersProvisioned,"account provisioning incomplete");CheckAccount();CheckNoProfile();Record("launch-intent");launched=true;string root=Root(run),exe=Path.Combine(root,"fixture.exe");CheckAncestors(root);Check((File.GetAttributes(exe)&(FileAttributes.Directory|FileAttributes.ReparsePoint))==0,"unsafe fixture executable");
        IntPtr write=IntPtr.Zero,input=IntPtr.Zero,environment=IntPtr.Zero,plain=IntPtr.Zero;try{using(FileStream binary=new FileStream(exe,FileMode.Open,FileAccess.Read,FileShare.Read)){FileInfoNative fi;Check(GetFileInformationByHandle(binary.SafeFileHandle.DangerousGetHandle(),out fi)&&fi.links==1&&(fi.attributes&(0x400|0x10))==0&&binary.Length>0&&binary.Length<=16*1024*1024&&Hash(binary)==expectedSha256,"fixture executable pin mismatch");
            job=CreateJobObjectW(IntPtr.Zero,null);Check(job!=IntPtr.Zero,"private job unavailable");ExtendedLimits limits=new ExtendedLimits();limits.basic.flags=0x2000|0x8|0x200;limits.basic.activeLimit=1;limits.jobMemory=new UIntPtr(JobMemory);Check(SetInformationJobObject(job,9,ref limits,(uint)Marshal.SizeOf(typeof(ExtendedLimits))),"private job limits failed");ExtendedLimits observed;uint limitBytes;Check(QueryJobLimits(job,9,out observed,(uint)Marshal.SizeOf(typeof(ExtendedLimits)),out limitBytes)&&observed.basic.flags==limits.basic.flags&&observed.basic.activeLimit==1&&observed.jobMemory.ToUInt64()==JobMemory,"private job limits not observed");
            SA sa=new SA{size=Marshal.SizeOf(typeof(SA)),inherit=1};Check(CreatePipe(out outputRead,out write,ref sa,4096)&&SetHandleInformation(outputRead,1,0),"private output pipe unavailable");input=CreateFileW("NUL",0x80000000,3,ref sa,3,0,IntPtr.Zero);Check(input!=Invalid&&input!=IntPtr.Zero,"private input unavailable");
            Startup startup=new Startup{cb=Marshal.SizeOf(typeof(Startup)),flags=0x100,input=input,output=write,error=write};string windows=Environment.GetFolderPath(Environment.SpecialFolder.Windows);Check(!String.IsNullOrEmpty(windows),"Windows path unavailable");environment=Marshal.StringToHGlobalUni("PATH="+Path.Combine(windows,"System32")+"\0SystemRoot="+windows+"\0WINDIR="+windows+"\0\0");plain=Marshal.SecureStringToGlobalAllocUnicode(password);ProcessInfo pi;StringBuilder command=new StringBuilder("\""+exe+"\" denied "+run+" "+sid);
            Check(CreateProcessWithLogonW(name,Environment.MachineName,plain,0,exe,command,4|0x400|0x08000000,environment,root,ref startup,out pi),"denied suspended process creation failed");processCreated=true;process=pi.process;thread=pi.thread;pid=pi.pid;Check(process!=IntPtr.Zero&&thread!=IntPtr.Zero&&pid!=0,"denied process handles unavailable");Check(AssignProcessToJobObject(job,process),"denied process job placement failed");jobAssigned=true;Accounting accounting;uint accountingBytes;Check(QueryInformationJobObject(job,1,out accounting,(uint)Marshal.SizeOf(typeof(Accounting)),out accountingBytes)&&accounting.active==1,"private job membership unavailable");ObserveOwned();Record("launch-pinned");
        }}catch{CleanupProcess();throw;}finally{if(plain!=IntPtr.Zero)Marshal.ZeroFreeGlobalAllocUnicode(plain);if(environment!=IntPtr.Zero)Marshal.FreeHGlobal(environment);if(input!=IntPtr.Zero&&input!=Invalid)CloseHandle(input);if(write!=IntPtr.Zero)CloseHandle(write);password.Dispose();password=null;}}
    public void Resume(){Check(launched&&jobAssigned&&!resumed&&thread!=IntPtr.Zero,"invalid denied resume request");ObserveOwned();CheckNoProfile();Check(ResumeThread(thread)==1,"denied process suspend count mismatch");resumed=true;CloseHandle(thread);thread=IntPtr.Zero;}
    public string ReadReceipt(int timeoutMilliseconds){Check(resumed&&outputRead!=IntPtr.Zero&&timeoutMilliseconds>0&&timeoutMilliseconds<=30000,"invalid denied receipt deadline");Stopwatch sw=Stopwatch.StartNew();using(MemoryStream output=new MemoryStream()){byte[] b=new byte[1024];while(sw.ElapsedMilliseconds<timeoutMilliseconds){uint available;bool ok=PeekNamedPipe(outputRead,IntPtr.Zero,0,IntPtr.Zero,out available,IntPtr.Zero);if(!ok){Check(Marshal.GetLastWin32Error()==109,"denied output unavailable");break;}if(available>0){uint read=0;Check(output.Length+available<=4096&&ReadFile(outputRead,b,Math.Min(available,(uint)b.Length),out read,IntPtr.Zero)&&read>0,"denied output exceeded bound");output.Write(b,0,(int)read);continue;}if(WaitForSingleObject(process,0)==0)break;Thread.Sleep(10);}Check(WaitForSingleObject(process,0)==0,"denied process receipt timed out");uint code;Check(GetExitCodeProcess(process,out code)&&code==0&&output.Length>0&&output.Length<=4096,"denied receipt or exit failed");return new UTF8Encoding(false,true).GetString(output.ToArray());}}
    void CleanupProcess(){if(processCleanupVerified)return;Check(!cleanupAttempted,"previous owned denied process cleanup unverified");cleanupAttempted=true;bool ok=!processCreated||process!=IntPtr.Zero;try{if(process!=IntPtr.Zero){if(jobAssigned){if(WaitForSingleObject(process,0)!=0)ok=TerminateJobObject(job,1)&&ok;}else{if(WaitForSingleObject(process,0)!=0)ok=TerminateProcess(process,1)&&ok;}ok=(WaitForSingleObject(process,5000)==0)&&ok;}if(jobAssigned){Accounting a;uint returned;ok=QueryInformationJobObject(job,1,out a,(uint)Marshal.SizeOf(typeof(Accounting)),out returned)&&a.active==0&&ok;}}finally{if(thread!=IntPtr.Zero){CloseHandle(thread);thread=IntPtr.Zero;}if(process!=IntPtr.Zero){CloseHandle(process);process=IntPtr.Zero;}if(job!=IntPtr.Zero){CloseHandle(job);job=IntPtr.Zero;}if(outputRead!=IntPtr.Zero){CloseHandle(outputRead);outputRead=IntPtr.Zero;}}processCleanupVerified=ok;Check(ok,"owned denied process cleanup unverified");}
    public void CleanupOwnedProcess(){CleanupProcess();Check(!processCreated||(pid>0&&birth>0),"owned denied process identity was never pinned");if(sidPinned&&!cleanupRecorded){Record("process-cleaned");cleanupRecorded=true;}}
    public void RemoveVerifiedAccount(){Check(processCleanupVerified&&cleanupRecorded&&sidPinned&&journal!=null,"explicit durable cleanup required before account removal");journal.Verify();bool allowUnassigned=!usersProvisioned&&!launched&&!processCreated&&pid==0&&birth==0;CheckAccount(allowUnassigned);CheckNoProfile();Record("account-remove-intent");CheckAccount(allowUnassigned);CheckNoProfile();Check(DirectSamSid()==sid,"SAM SID changed before removal");Check(NetUserDel(null,name)==0,"owned fixture account removal failed");IntPtr p;uint rc=NetUserGetInfo(null,name,1,out p);if(p!=IntPtr.Zero)NetApiBufferFree(p);Check(rc==UserNotFound,"fixture account absence unverified");accountRemoved=true;Record("account-removed");}
    public void Dispose(){try{CleanupProcess();Check(!accountCreated||accountRemoved,"explicit verified account removal required");}finally{if(password!=null){password.Dispose();password=null;}if(journal!=null){journal.Dispose();journal=null;}}}
}
