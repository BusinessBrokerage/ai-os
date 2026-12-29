// Source-only normal-user launcher primitive; no Main, no UAC, no SCM mutation.
// The independently approved controller creates the fixed unsignaled GO/ACK
// gates and writes immutable, ACL-verified handoff before this is called.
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

internal sealed class OwnedPositiveParent : IDisposable {
    const uint ReadAttributes=0x80, OpenExisting=3, Reparse=0x00200000, BackupSemantics=0x02000000;
    const uint QueryToken=8;
    const int MaxLine=1024, MaxOutput=2048;
    const string Admin="S-1-5-32-544", SystemSid="S-1-5-18";
    [StructLayout(LayoutKind.Sequential)] struct FT{
        public uint lo,hi; public ulong Value{get{return((ulong)hi<<32)|lo;}}
    }
    [StructLayout(LayoutKind.Sequential)] struct FileInfoNative{
        public uint attrs;public FT created,accessed,written;public uint volume,sizeHigh,sizeLow,links,indexHigh,indexLow;
    }
    [StructLayout(LayoutKind.Sequential)] struct BasicLimits{
        public long processTime,jobTime;public uint flags;public UIntPtr minWorking,maxWorking;public uint active;public UIntPtr affinity;public uint priority,scheduling;
    }
    [StructLayout(LayoutKind.Sequential)] struct IoCounters{public ulong a,b,c,d,e,f;}
    [StructLayout(LayoutKind.Sequential)] struct ExtendedLimits{
        public BasicLimits basic;public IoCounters io;public UIntPtr processMemory,jobMemory,peakProcessMemory,peakJobMemory;
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetFileInformationByHandle(SafeFileHandle h,out FileInfoNative info);
    [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr GetCurrentThread();
    [DllImport("kernel32.dll",SetLastError=true)]static extern uint GetProcessId(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetProcessTimes(IntPtr h,out FT c,out FT e,out FT k,out FT u);
    [DllImport("kernel32.dll",SetLastError=true)]static extern uint WaitForSingleObject(IntPtr h,uint ms);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool TerminateProcess(IntPtr h,uint exit);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenProcessToken(IntPtr h,uint access,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenThreadToken(IntPtr h,uint access,bool self,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool GetTokenInformation(IntPtr token,uint kind,out uint value,uint length,out uint returned);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern IntPtr CreateJobObjectW(IntPtr attrs,string name);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool SetInformationJobObject(IntPtr job,int kind,ref ExtendedLimits value,uint size);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool IsProcessInJob(IntPtr process,IntPtr job,out bool result);

    readonly string run,client,broker,root;
    readonly uint brokerPid;
    readonly ulong brokerBirth;
    readonly FileStream handoff,binary;
    readonly object sync=new object();
    readonly Queue<string> lines=new Queue<string>();
    Process child;IntPtr processHandle,job;
    uint pid;ulong birth;
    Thread stdoutThread,stderrThread;
    bool stdoutDone,stderrDone,outputInvalid,assigned,disposed,finished;
    int readPhases;
    static void Check(bool value,string message){if(!value)throw new InvalidOperationException(message);}
    static void Native(bool value){if(!value)throw new Win32Exception(Marshal.GetLastWin32Error());}
    static string N(ulong value){return value.ToString(CultureInfo.InvariantCulture);}
    static string UserSid(string candidate,bool service){
        string pattern=service?@"\AS-1-5-80-(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*)){4}\z":
            @"\AS-1-5-21-(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*)){3}\z";
        Check(candidate!=null&&candidate.Length<=80&&Regex.IsMatch(candidate,pattern)&&new SecurityIdentifier(candidate).Value==candidate,"invalid principal SID");
        Check(candidate!="S-1-5-80-0-0-0-0-0","shared service identity rejected");return candidate;
    }
    static string ExactServiceSid(string run){
        byte[] digest;using(SHA1 sha=SHA1.Create())digest=sha.ComputeHash(Encoding.Unicode.GetBytes(("AIOSGovernorFixture-"+run).ToUpperInvariant()));
        string sid="S-1-5-80";for(int i=0;i<5;i++){int j=i*4;sid+="-"+N((uint)digest[j]|((uint)digest[j+1]<<8)|((uint)digest[j+2]<<16)|((uint)digest[j+3]<<24));}return sid;
    }
    static string StandardUser(IntPtr process){
        IntPtr token;Native(OpenProcessToken(process,QueryToken,out token));
        try{
            uint elevation,returned;Native(GetTokenInformation(token,20,out elevation,4,out returned));
            Check(returned==4&&elevation==0,"positive process is elevated");
            using(WindowsIdentity identity=new WindowsIdentity(token)){
                Check(identity.User!=null&&!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator),"positive process is administrator");
                return UserSid(identity.User.Value,false);
            }
        }finally{CloseHandle(token);}
    }
    static void NoThreadToken(){
        IntPtr token;if(OpenThreadToken(GetCurrentThread(),QueryToken,true,out token)){CloseHandle(token);throw new InvalidOperationException("positive parent impersonation rejected");}
        Check(Marshal.GetLastWin32Error()==1008,"positive thread token unknown");
    }
    static void DirectDirectory(string path){
        using(SafeFileHandle handle=CreateFileW(path,ReadAttributes,7,IntPtr.Zero,OpenExisting,Reparse|BackupSemantics,IntPtr.Zero)){
            Native(!handle.IsInvalid);FileInfoNative info;Native(GetFileInformationByHandle(handle,out info));
            Check((info.attrs&0x410)==0x10,"non-reparse directory required");
        }
    }
    static FileStream OpenDirectRead(string path,int bound){
        SafeFileHandle handle=CreateFileW(path,0x80000000,1,IntPtr.Zero,OpenExisting,Reparse,IntPtr.Zero);
        if(handle.IsInvalid){int err=Marshal.GetLastWin32Error();handle.Dispose();throw new Win32Exception(err);}
        try{
            FileInfoNative info;Native(GetFileInformationByHandle(handle,out info));
            Check((info.attrs&0x410)==0&&info.links==1&&info.sizeHigh==0&&info.sizeLow>0&&info.sizeLow<=(uint)bound,"bounded direct file required");
            return new FileStream(handle,FileAccess.Read);
        }catch{handle.Dispose();throw;}
    }
    static Dictionary<string,int> ExactAcl(FileStream file){
        RawSecurityDescriptor sd=new RawSecurityDescriptor(file.GetAccessControl().GetSecurityDescriptorBinaryForm(),0);
        Check(sd.Owner!=null&&sd.Owner.Value==Admin&&(sd.ControlFlags&ControlFlags.DiscretionaryAclProtected)!=0&&sd.DiscretionaryAcl!=null,"fixture owner or DACL protection mismatch");
        Dictionary<string,int> actual=new Dictionary<string,int>();
        foreach(GenericAce generic in sd.DiscretionaryAcl){
            CommonAce ace=generic as CommonAce;
            Check(ace!=null&&ace.AceType==AceType.AccessAllowed&&ace.AceFlags==AceFlags.None&&ace.SecurityIdentifier!=null&&!actual.ContainsKey(ace.SecurityIdentifier.Value),"unexpected exact fixture ACE");
            actual.Add(ace.SecurityIdentifier.Value,ace.AccessMask);
        }
        Check(actual.ContainsKey(Admin)&&actual[Admin]==0x1f01ff&&actual.ContainsKey(SystemSid)&&actual[SystemSid]==0x1f01ff,"fixture admin/system ACL mismatch");
        return actual;
    }
    static string StrictAscii(FileStream stream,int bound){
        Check(stream.Length>0&&stream.Length<=bound,"handoff length invalid");
        byte[] bytes=new byte[(int)stream.Length];int offset=0;
        while(offset<bytes.Length){int n=stream.Read(bytes,offset,bytes.Length-offset);Check(n>0,"handoff short read");offset+=n;}
        Check(stream.ReadByte()==-1,"handoff changed");
        for(int i=0;i<bytes.Length;i++)Check(bytes[i]==10||(bytes[i]>=32&&bytes[i]<=126),"handoff must be strict ASCII");
        return Encoding.ASCII.GetString(bytes);
    }
    static uint ParsePid(string value){uint pid;Check(UInt32.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out pid)&&pid>0&&N(pid)==value,"invalid broker PID");return pid;}
    static ulong ParseBirth(string value){ulong birth;Check(UInt64.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out birth)&&birth>0&&N(birth)==value,"invalid broker creation identity");return birth;}
    static string Root(string run){
        string basePath=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        Check(Regex.IsMatch(basePath,@"\A[A-Za-z]:\\")&&new DriveInfo(Path.GetPathRoot(basePath)).DriveType==DriveType.Fixed,"fixed local ProgramData required");
        string root=Path.Combine(basePath,"AIOSGovernorFixture-"+run);
        Check(Path.GetFullPath(root)==root,"canonical fixture path required");
        for(DirectoryInfo dir=new DirectoryInfo(root);dir!=null;dir=dir.Parent)DirectDirectory(dir.FullName);
        DirectDirectory(Path.Combine(root,"control"));return root;
    }
    OwnedPositiveParent(string runId,string binaryPin){
        Check(runId!=null&&Regex.IsMatch(runId,@"\A[0-9a-f]{32}\z")&&binaryPin!=null&&Regex.IsMatch(binaryPin,@"\A[0-9a-f]{64}\z"),"explicit run and independent binary digest required");
        NoThreadToken();run=runId;client=StandardUser(GetCurrentProcess());root=Root(run);
        handoff=OpenDirectRead(Path.Combine(root,"control","positive-handoff.txt"),512);
        try{
            Dictionary<string,int> a=ExactAcl(handoff);
            Check(a.Count==3&&a.ContainsKey(client)&&a[client]==0x120089,"handoff ACL must be BA/SYSTEM full and exact client FR");
            string text=StrictAscii(handoff,512);
            Match m=Regex.Match(text,@"\A([0-9a-f]{32}) ([0-9]{1,10}) ([0-9]{1,20}) (S-1-5-80-[0-9-]+) (S-1-5-21-[0-9-]+) ([0-9a-f]{64})\n\z");
            Check(m.Success&&m.Groups[1].Value==run&&m.Groups[5].Value==client&&m.Groups[6].Value==binaryPin,"handoff run/client/digest mismatch");
            brokerPid=ParsePid(m.Groups[2].Value);brokerBirth=ParseBirth(m.Groups[3].Value);
            broker=UserSid(m.Groups[4].Value,true);Check(broker==ExactServiceSid(run),"broker SID not bound to exact run");
            binary=OpenDirectRead(Path.Combine(root,"fixture.exe"),4194304);
            try{
                Dictionary<string,int> b=ExactAcl(binary);
                Check(b.Count==5&&b.ContainsKey(client)&&b[client]==0x1200a9&&b.ContainsKey(broker)&&b[broker]==0x1200a9,"fixture image ACL mismatch");
                foreach(KeyValuePair<string,int> item in b)
                    if(item.Key!=Admin&&item.Key!=SystemSid&&item.Key!=client&&item.Key!=broker)
                        Check(UserSid(item.Key,false)!=client&&item.Value==0x1200a9,"unexpected image access");
                using(SHA256 sha=SHA256.Create()){
                    string digest=BitConverter.ToString(sha.ComputeHash(binary)).Replace("-","").ToLowerInvariant();
                    Check(digest==binaryPin,"fixture image hash mismatch");
                }
            }catch{binary.Dispose();throw;}
        }catch{handoff.Dispose();throw;}
    }
    static ulong ProcessBirth(IntPtr handle,uint expected,bool live){
        FT c=new FT(),e=new FT(),k=new FT(),u=new FT();
        Check(GetProcessId(handle)==expected&&GetProcessTimes(handle,out c,out e,out k,out u)&&c.Value!=0,"positive process identity unavailable");
        Check(WaitForSingleObject(handle,0)==(live?258u:0u),"unexpected positive process lifetime");return c.Value;
    }
    void VerifyLive(){
        Check(!disposed&&assigned&&pid!=0&&birth!=0&&ProcessBirth(processHandle,pid,true)==birth&&StandardUser(processHandle)==client&&ProcessBirth(processHandle,pid,true)==birth,"positive process pin changed");
    }
    public static OwnedPositiveParent StartPinned(string run,string independentBinarySHA256){
        OwnedPositiveParent owner=new OwnedPositiveParent(run,independentBinarySHA256);
        try{owner.Launch();return owner;}
        catch(Exception primary){try{owner.Dispose();}catch(Exception cleanup){throw new AggregateException("positive launch failed and cleanup unresolved",primary,cleanup);}throw;}
    }
    void Launch(){
        job=CreateJobObjectW(IntPtr.Zero,null);Native(job!=IntPtr.Zero);
        ExtendedLimits limits=new ExtendedLimits();limits.basic.flags=0x2008;limits.basic.active=1; // kill-on-close + one process
        Native(SetInformationJobObject(job,9,ref limits,(uint)Marshal.SizeOf(typeof(ExtendedLimits))));
        ProcessStartInfo info=new ProcessStartInfo(Path.Combine(root,"fixture.exe"),"client "+run+" "+N(brokerPid)+" "+N(brokerBirth)+" "+broker+" "+client);
        info.UseShellExecute=false;info.CreateNoWindow=true;info.WorkingDirectory=root;info.RedirectStandardOutput=true;info.RedirectStandardError=true;
        info.EnvironmentVariables.Clear();
        string systemRoot=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        info.EnvironmentVariables["SystemRoot"]=systemRoot;info.EnvironmentVariables["WINDIR"]=systemRoot;info.EnvironmentVariables["PATH"]=Environment.SystemDirectory;
        // Fixed reviewed client immediately waits on controller-created
        // unsignaled before-GO; no agent, arbitrary argument, or child launch.
        child=Process.Start(info);Check(child!=null,"positive process start failed");
        pid=checked((uint)child.Id);processHandle=child.Handle;birth=ProcessBirth(processHandle,pid,true);
        Native(AssignProcessToJobObject(job,processHandle));assigned=true;
        bool inJob;Native(IsProcessInJob(processHandle,job,out inJob));Check(inJob,"positive job membership not established");
        VerifyLive();
        stdoutThread=new Thread(ReadStdout);stdoutThread.IsBackground=true;stdoutThread.Start();
        stderrThread=new Thread(ReadStderr);stderrThread.IsBackground=true;stderrThread.Start();
    }
    void ReadStdout(){
        try{
            Stream stream=child.StandardOutput.BaseStream;StringBuilder line=new StringBuilder();int total=0,count=0;
            while(true){
                int b=stream.ReadByte();
                if(b<0){Check(line.Length==0,"unterminated positive output");break;}
                Check(++total<=MaxOutput,"positive output limit exceeded");
                if(b==10){
                    Check(++count<=2,"extra positive output");
                    string value=line.ToString();line.Length=0;
                    if(value.EndsWith("\r",StringComparison.Ordinal))value=value.Substring(0,value.Length-1);
                    Check(value.Length>0&&value.IndexOf('\r')<0,"invalid positive line ending");
                    lock(sync){lines.Enqueue(value);Monitor.PulseAll(sync);}
                }else{Check((b>=32&&b<=126)||b==13,"non-ASCII positive output");Check(line.Length<MaxLine,"positive line too large");line.Append((char)b);}
            }
        }catch{lock(sync){outputInvalid=true;Monitor.PulseAll(sync);}}
        finally{lock(sync){stdoutDone=true;Monitor.PulseAll(sync);}}
    }
    void ReadStderr(){
        try{Check(child.StandardError.BaseStream.ReadByte()==-1,"unexpected positive stderr");}
        catch{lock(sync){outputInvalid=true;Monitor.PulseAll(sync);}}
        finally{lock(sync){stderrDone=true;Monitor.PulseAll(sync);}}
    }
    static string Principal(string sid,uint pid,ulong birth){return "{\"sid\":\""+sid+"\",\"pid\":"+N(pid)+",\"birth\":"+N(birth)+"}";}
    public uint HandoffBrokerPid {get{VerifyLive();return brokerPid;}}
    public ulong HandoffBrokerBirth {get{VerifyLive();return brokerBirth;}}
    public uint PinnedPid {get{VerifyLive();return pid;}}
    public ulong PinnedBirth {get{VerifyLive();return birth;}}
    public string ReadNextPhase(){
        VerifyLive();Check(readPhases<2,"positive phases exhausted");
        string phase=readPhases==0?"before":"after",line;
        Stopwatch clock=Stopwatch.StartNew();
        lock(sync){
            while(lines.Count==0&&!outputInvalid&&!stdoutDone&&clock.ElapsedMilliseconds<10000)
                Monitor.Wait(sync,Math.Max(1,10000-(int)clock.ElapsedMilliseconds));
            Check(!outputInvalid&&lines.Count==1,"positive phase output absent/ambiguous");
            line=lines.Dequeue();
        }
        string expected="{\"run\":\""+run+"\",\"phase\":\""+phase+"\",\"client\":"+Principal(client,pid,birth)+",\"server_seen_by_client\":"+Principal(broker,brokerPid,brokerBirth)+",\"response\":\"HOLD\",\"dispatch_allowed\":false}";
        Check(line==expected,"positive response differs from fixed HOLD record");
        VerifyLive();readPhases++;return line;
    }
    public void FinishAfterControllerAck(){
        Check(!disposed&&!finished&&readPhases==2,"positive phases incomplete or already finished");
        Check(WaitForSingleObject(processHandle,5000)==0&&ProcessBirth(processHandle,pid,false)==birth,"positive exit not verified");
        Check(child.ExitCode==0,"positive process failed");
        Check(stdoutThread.Join(2000)&&stderrThread.Join(2000),"positive output completion unverified");
        lock(sync){Check(stdoutDone&&stderrDone&&!outputInvalid&&lines.Count==0,"unexpected positive output");}
        finished=true;
    }
    public void Dispose(){
        if(disposed)return;disposed=true;
        bool clean=child==null||processHandle!=IntPtr.Zero;
        try{
            // The job is exclusively owned by this positive parent. On failed
            // assignment terminate only the retained exact created process.
            if(child!=null&&!assigned&&processHandle!=IntPtr.Zero&&WaitForSingleObject(processHandle,0)==258){
                clean=pid!=0&&GetProcessId(processHandle)==pid&&TerminateProcess(processHandle,91);
            }
            if(job!=IntPtr.Zero){clean=CloseHandle(job)&&clean;job=IntPtr.Zero;}
            if(child!=null&&processHandle!=IntPtr.Zero)clean=WaitForSingleObject(processHandle,5000)==0&&clean;
            if(stdoutThread!=null)clean=stdoutThread.Join(2000)&&clean;
            if(stderrThread!=null)clean=stderrThread.Join(2000)&&clean;
        }finally{if(child!=null)child.Dispose();binary.Dispose();handoff.Dispose();}
        Check(clean,"positive owned cleanup unverified");
    }
}
